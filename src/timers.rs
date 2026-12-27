//! Compute expiry and idle stopping share the instance lock with renewal. The
//! system actor can stop compute after user grant revocation, but never delete data.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::{
    db::{Actor, Database, insert_operation, load_instance, load_operation, record_acceptance},
    domain::{IdlePolicy, StopReason},
    error::ApiError,
    idle_policy::IdleConfiguration,
    model::WorkloadProfile,
};

#[derive(Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum IdleStatus {
    Disabled,
    Inactive,
    NotReady,
    ActivityHeld,
    NoIdleClock,
    Counting,
    Elapsed,
}

#[derive(Serialize)]
pub(crate) struct CreationDefault {
    pub project_version: String,
    pub workload_profile: WorkloadProfile,
    pub timeout_seconds: Option<i64>,
}

#[derive(Serialize)]
pub struct IdlePolicySnapshot {
    #[serde(skip)]
    pub(crate) spec_version: i64,
    #[serde(skip)]
    pub(crate) persistent_service: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) configuration: Option<IdleConfiguration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) creation_default: Option<CreationDefault>,
    instance_id: Uuid,
    evaluated_at: DateTime<Utc>,
    compute_lease_expires_at: DateTime<Utc>,
    idle_timeout_seconds: Option<String>,
    last_activity_at: Option<DateTime<Utc>>,
    idle_since: Option<DateTime<Utc>>,
    idle_deadline: Option<DateTime<Utc>>,
    idle_status: IdleStatus,
    due_stop_reason: Option<StopReason>,
}

// One statement binds the activity clock, lease and lifecycle to the same row.
// A download can suppress the clock even without holding the exclusive slot.
pub(crate) async fn timer_snapshot(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    project: Uuid,
    id: Uuid,
) -> Result<IdlePolicySnapshot, ApiError> {
    let row = sqlx::query(
        "SELECT clock_timestamp() AS evaluated_at, compute_lease_expires_at, i.spec_version,
                idle_timeout_seconds, last_activity_at, idle_since, i.slot_held,
                d.mode,d.version,d.generation,d.enabled_at,d.timeout_seconds,
                d.protected_until,d.delegation_expires_at,d.project_default_version,
                o.project_version,o.timeout_seconds AS default_timeout,
                coalesce(o.persistent_service, (SELECT coalesce(t.capabilities->>'workload_profile','TASK')<>'TASK'
                    FROM template_versions t WHERE t.tenant_id=i.tenant_id AND t.id=i.template_version_id),true) AS persistent_service,
                CASE WHEN d.mode='ENABLED' THEN sandbox_idle_authorized(i.tenant_id,i.id)
                     ELSE false END AS authorized,
                desired_state='RUNNING' AND stop_accepted_at IS NULL AS active,
                observed_state='RUNNING' AND active_operation_id IS NULL AS ready
           FROM instances i LEFT JOIN instance_idle_policies d
             ON (d.tenant_id,d.project_id,d.instance_id)=(i.tenant_id,i.project_id,i.id)
           LEFT JOIN instance_idle_origins o
             ON (o.tenant_id,o.project_id,o.instance_id)=(i.tenant_id,i.project_id,i.id)
          WHERE i.tenant_id=$1 AND i.project_id=$2 AND i.id=$3",
    )
    .bind(tenant)
    .bind(project)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(ApiError::not_found)?;
    let evaluated_at: DateTime<Utc> = row.try_get("evaluated_at")?;
    let compute_lease_expires_at = row.try_get("compute_lease_expires_at")?;
    let active: bool = row.try_get("active")?;
    let mut configuration = IdleConfiguration::from_row(&row)?;
    let service: bool = row.try_get("persistent_service")?;
    if service && let Some(policy) = configuration.as_mut() {
        policy.authorized = false;
    }
    let creation_default =
        if let Some(version) = row.try_get::<Option<i64>, _>("project_version")? {
            Some(CreationDefault {
                project_version: version.to_string(),
                workload_profile: if service {
                    WorkloadProfile::PersistentService
                } else {
                    WorkloadProfile::Task
                },
                timeout_seconds: row.try_get("default_timeout")?,
            })
        } else {
            None
        };
    let timeout_seconds = match (&configuration, service) {
        (None, false) => row.try_get("idle_timeout_seconds")?,
        (Some(config), false) if config.authorized => config.timeout_seconds,
        _ => None,
    };
    let policy = IdlePolicy { timeout_seconds };
    let idle_since = row
        .try_get::<Option<DateTime<Utc>>, _>("idle_since")?
        .map(|since| {
            configuration
                .as_ref()
                .and_then(|c| c.enabled_at)
                .map_or(since, |start| since.max(start))
        });
    let protected_until = configuration.as_ref().and_then(|c| c.protected_until);
    let (idle_status, idle_deadline) = if policy.timeout_seconds.is_none() {
        (IdleStatus::Disabled, None)
    } else if !active {
        (IdleStatus::Inactive, None)
    } else if !row.try_get::<bool, _>("ready")? {
        (IdleStatus::NotReady, None)
    } else if row.try_get("slot_held")? {
        (IdleStatus::ActivityHeld, None)
    } else {
        match policy
            .deadline(idle_since)
            .map(|at| protected_until.map_or(at, |until| at.max(until)))
        {
            None => (IdleStatus::NoIdleClock, None),
            Some(at) if evaluated_at >= at => (IdleStatus::Elapsed, Some(at)),
            Some(at) => (IdleStatus::Counting, Some(at)),
        }
    };
    let due_stop_reason = if active && evaluated_at >= compute_lease_expires_at {
        Some(StopReason::LeaseExpired)
    } else if matches!(idle_status, IdleStatus::Elapsed) {
        Some(StopReason::Idle)
    } else {
        None
    };
    Ok(IdlePolicySnapshot {
        spec_version: row.try_get("spec_version")?,
        persistent_service: service,
        configuration,
        creation_default,
        instance_id: id,
        evaluated_at,
        compute_lease_expires_at,
        idle_timeout_seconds: policy.timeout_seconds.map(|value| value.to_string()),
        last_activity_at: row.try_get("last_activity_at")?,
        idle_since,
        idle_deadline,
        idle_status,
        due_stop_reason,
    })
}

impl Database {
    pub async fn idle_policy(
        &self,
        actor: &Actor,
        id: Uuid,
    ) -> Result<IdlePolicySnapshot, ApiError> {
        let mut tx = self.begin(actor.tenant_id).await?;
        let project =
            sqlx::query_scalar("SELECT project_id FROM instances WHERE tenant_id=$1 AND id=$2")
                .bind(actor.tenant_id)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(ApiError::not_found)?;
        Self::authorize_resource(&mut tx, actor, project, "instances:read").await?;
        let snapshot = timer_snapshot(&mut tx, actor.tenant_id, project, id).await?;
        Self::authorize_resource(&mut tx, actor, project, "instances:read").await?;
        tx.commit().await?;
        Ok(snapshot)
    }

    pub async fn due_instances(&self) -> Result<Vec<(Uuid, Uuid)>, ApiError> {
        // The database atomically marks the bounded candidates as attempted.
        // Fair scheduling metadata never changes their real expiry deadline.
        Ok(
            sqlx::query_as("SELECT tenant_id,instance_id FROM sandbox_due_instances(100)")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    pub async fn accept_due_stop(&self, tenant: Uuid, id: Uuid) -> Result<Option<Uuid>, ApiError> {
        self.accept_due_stop_inner(tenant, id, false).await
    }

    /// Timer scans defer a contested row immediately. Interactive renewal and
    /// STOP still use the same lock order and deadline check; a busy item must
    /// not spend the whole bounded scan on its per-row lock timeout.
    pub(crate) async fn try_accept_due_stop(
        &self,
        tenant: Uuid,
        id: Uuid,
    ) -> Result<Option<Uuid>, ApiError> {
        self.accept_due_stop_inner(tenant, id, true).await
    }

    async fn accept_due_stop_inner(
        &self,
        tenant: Uuid,
        id: Uuid,
        nonblocking: bool,
    ) -> Result<Option<Uuid>, ApiError> {
        let mut tx = self.begin(tenant).await?;
        if nonblocking {
            // Cover implicit FK/trigger/event-stream locks too. SET LOCAL is
            // restored on COMMIT/ROLLBACK and never changes interactive pools.
            sqlx::query("SET LOCAL lock_timeout='100ms'")
                .execute(&mut *tx)
                .await?;
        }
        let initial = load_instance(&mut tx, tenant, id, false).await?;
        let workspace_lock = if nonblocking {
            "SELECT id FROM workspaces WHERE tenant_id=$1 AND id=$2 FOR UPDATE NOWAIT"
        } else {
            "SELECT id FROM workspaces WHERE tenant_id=$1 AND id=$2 FOR UPDATE"
        };
        sqlx::query(workspace_lock)
            .bind(tenant)
            .bind(initial.workspace_id)
            .fetch_one(&mut *tx)
            .await?;
        let instance = if nonblocking {
            sqlx::query("SELECT id FROM instances WHERE tenant_id=$1 AND id=$2 FOR UPDATE NOWAIT")
                .bind(tenant)
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
            load_instance(&mut tx, tenant, id, false).await?
        } else {
            load_instance(&mut tx, tenant, id, true).await?
        };
        // Re-evaluate after the renewal/activity lock. A stale idle timestamp
        // cannot supersede an in-flight launch. Lease expiry still can.
        let snapshot = timer_snapshot(&mut tx, tenant, instance.project_id, id).await?;
        // A lost terminal must not wait for the much longer compute TTL.
        // Do not turn a stale scheduling hint into authority to stop a new VM.
        let reason = match snapshot.due_stop_reason {
            Some(reason) => reason,
            None if instance.slot_held && sqlx::query_scalar::<_,bool>(
                "SELECT EXISTS(SELECT 1 FROM instances i JOIN terminal_sessions s
                    ON (i.tenant_id,i.project_id,i.id,i.activity_id)=(s.tenant_id,s.project_id,s.instance_id,s.id)
                    WHERE i.tenant_id=$1 AND i.id=$2 AND i.slot_held AND i.activity_kind='TERMINAL'
                      AND i.activity_generation=i.runtime_generation AND i.desired_state='RUNNING'
                      AND i.stop_accepted_at IS NULL AND i.active_operation_id IS NULL
                      AND (i.runtime_generation,i.launch_id,i.pod_uid,i.cluster_epoch)=
                          (s.runtime_generation,s.launch_id,s.pod_uid,s.cluster_epoch)
                      AND s.dispatch_attempt_id IS NOT NULL AND s.termination_proof_id IS NULL
                      AND least(s.interrupted_at,s.supervisor_until,s.expires_at)<=clock_timestamp())",
            ).bind(tenant).bind(id).fetch_one(&mut *tx).await? => StopReason::Security,
            None => {
                tx.commit().await?;
                return Ok(None);
            }
        };
        let now = snapshot.evaluated_at;
        let reason = reason.as_str();
        let principal: Uuid = sqlx::query_scalar(
            "SELECT safety_principal_id FROM platform_configuration WHERE singleton",
        )
        .fetch_one(&mut *tx)
        .await?;
        let actor = Actor {
            tenant_id: tenant,
            principal_id: principal,
            request_id: Uuid::new_v4(),
            authorization: None,
        };
        if let Some(active) = instance.active_operation_id {
            let operation_lock = if nonblocking {
                "SELECT kind,status FROM operations WHERE tenant_id=$1 AND id=$2 FOR UPDATE NOWAIT"
            } else {
                "SELECT kind,status FROM operations WHERE tenant_id=$1 AND id=$2 FOR UPDATE"
            };
            let previous = sqlx::query(operation_lock)
                .bind(tenant)
                .bind(active)
                .fetch_one(&mut *tx)
                .await?;
            let kind: String = previous.try_get("kind")?;
            let status: String = previous.try_get("status")?;
            if !matches!(kind.as_str(), "CREATE" | "START" | "RESTART")
                || !matches!(status.as_str(), "QUEUED" | "RUNNING" | "WAITING")
            {
                return Err(ApiError::conflict(
                    "OPERATION_RECONCILIATION_REQUIRED",
                    "Expiry found an incompatible active operation",
                ));
            }
            sqlx::query("UPDATE operations SET status='CANCELLED',stage='SUPERSEDED_BY_SAFETY_STOP',cancel_requested=true,lease_owner=NULL,lease_until=NULL,lease_token=lease_token+1,completed_at=$3,updated_at=$3 WHERE tenant_id=$1 AND id=$2")
                .bind(tenant).bind(active).bind(now).execute(&mut *tx).await?;
            sqlx::query("INSERT INTO audit_events(tenant_id,project_id,actor_principal_id,request_id,operation_id,resource_id,action,outcome,details) VALUES($1,$2,$3,$4,$5,$6,'operations:cancel','ACCEPTED',$7)")
                .bind(tenant).bind(instance.project_id).bind(principal).bind(actor.request_id).bind(active).bind(id).bind(json!({"reason":reason,"termination_confirmed":false})).execute(&mut *tx).await?;
        }
        let op = Uuid::new_v4();
        insert_operation(
            &mut tx,
            &actor,
            op,
            instance.project_id,
            id,
            instance.workspace_id,
            "STOP",
            &json!({"reason":reason,"compute_lease_id":instance.compute_lease_id}),
            now + Duration::minutes(30),
        )
        .await?;
        sqlx::query(
            "UPDATE operations SET compute_lease_id=$3,stop_reason=$4 WHERE tenant_id=$1 AND id=$2",
        )
        .bind(tenant)
        .bind(op)
        .bind(instance.compute_lease_id)
        .bind(reason)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE instances SET desired_state='STOPPED',spec_version=spec_version+1,active_operation_id=$3,stop_reason=$4,stop_accepted_at=$5,idle_since=NULL,updated_at=$5 WHERE tenant_id=$1 AND id=$2")
            .bind(tenant).bind(id).bind(op).bind(reason).bind(now).execute(&mut *tx).await?;
        let workspace_update=sqlx::query("UPDATE workspaces SET active_operation_id=$3,updated_at=$4 WHERE tenant_id=$1 AND id=$2 AND (active_operation_id IS NULL OR active_operation_id=$5)")
            .bind(tenant).bind(instance.workspace_id).bind(op).bind(now).bind(instance.active_operation_id).execute(&mut *tx).await?;
        if workspace_update.rows_affected() != 1 {
            return Err(ApiError::conflict(
                "WORKSPACE_RECONCILIATION_REQUIRED",
                "The workspace has a conflicting operation; reconcile ownership before progressing",
            ));
        }
        let updated = load_instance(&mut tx, tenant, id, false).await?;
        let operation = load_operation(&mut tx, tenant, op).await?;
        record_acceptance(
            &mut tx,
            &actor,
            &updated,
            &operation,
            match reason {
                "LEASE_EXPIRED" => "instances:expire",
                "SECURITY" => "instances:terminal_safety_stop",
                _ => "instances:idle_stop",
            },
        )
        .await?;
        // The audit/event inserts can wait after the initial decision. Do not
        // commit a delegated stop if that authority has since disappeared.
        if reason == "IDLE"
            && snapshot.configuration.is_some()
            && !sqlx::query_scalar::<_, bool>(
                "SELECT sandbox_idle_authorized($1,$2) AND clock_timestamp()<$3",
            )
            .bind(tenant)
            .bind(id)
            .bind(instance.compute_lease_expires_at)
            .fetch_one(&mut *tx)
            .await?
        {
            tx.rollback().await?;
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some(op))
    }
}
