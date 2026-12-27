//! Explicit task-VM idle stop delegation. The instance row serializes policy
//! changes, activity, lifecycle transitions and worker decisions.
use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction, postgres::PgRow};
use uuid::Uuid;

use crate::{
    db::{Actor, Database, load_instance, runnable_epoch},
    error::ApiError,
    request::request_digest,
    timers::timer_snapshot,
};

const ACTION: &str = "instances:idle_policy";

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "action",
    rename_all = "SCREAMING_SNAKE_CASE",
    deny_unknown_fields
)]
pub(crate) enum PolicyChange {
    Enable {
        timeout_seconds: i64,
        delegation_expires_at: DateTime<Utc>,
        confirm_task_vm_stop: bool,
    },
    EnableDefault {
        delegation_expires_at: DateTime<Utc>,
        confirm_task_vm_stop: bool,
    },
    Pause {},
    Revoke {},
    Exempt {},
    Protect {
        until: DateTime<Utc>,
    },
}

#[derive(Serialize, Deserialize)]
pub(crate) struct IdleConfiguration {
    pub version: String,
    generation: String,
    mode: String,
    pub timeout_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project_default_version: Option<String>,
    pub enabled_at: Option<DateTime<Utc>>,
    pub protected_until: Option<DateTime<Utc>>,
    delegation_expires_at: Option<DateTime<Utc>>,
    pub authorized: bool,
}

impl IdleConfiguration {
    pub(crate) fn from_row(row: &PgRow) -> Result<Option<Self>, ApiError> {
        let Some(mode) = row.try_get("mode")? else {
            return Ok(None);
        };
        Ok(Some(Self {
            version: row.try_get::<i64, _>("version")?.to_string(),
            generation: row.try_get::<i64, _>("generation")?.to_string(),
            mode,
            timeout_seconds: row.try_get("timeout_seconds")?,
            project_default_version: row
                .try_get::<Option<i64>, _>("project_default_version")?
                .map(|v| v.to_string()),
            enabled_at: row.try_get("enabled_at")?,
            protected_until: row.try_get("protected_until")?,
            delegation_expires_at: row.try_get("delegation_expires_at")?,
            authorized: row.try_get("authorized")?,
        }))
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct PolicyReceipt {
    instance_id: Uuid,
    pub configuration: IdleConfiguration,
    idempotency_expires_at: DateTime<Utc>,
}

async fn authorize(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Actor,
    project: Uuid,
    change: &PolicyChange,
) -> Result<(), ApiError> {
    Database::authorize_resource(tx, actor, project, "instances:read").await?;
    Database::authorize(tx, actor, project, "automations:write").await?;
    match change {
        PolicyChange::Enable { .. } | PolicyChange::EnableDefault { .. } => {
            Database::authorize(tx, actor, project, "instances:stop").await?;
            Database::authorize(tx, actor, project, "instances:hard_stop").await?;
        }
        PolicyChange::Protect { .. } | PolicyChange::Exempt {} | PolicyChange::Pause {} => {
            Database::authorize(tx, actor, project, "instances:renew").await?;
        }
        // Allow an automation manager to withdraw a delegation after loss of STOP.
        PolicyChange::Revoke {} => {}
    }
    Ok(())
}

impl Database {
    pub(crate) async fn change_idle_policy(
        &self,
        actor: &Actor,
        id: Uuid,
        change: PolicyChange,
        key: &str,
        expected: i64,
    ) -> Result<PolicyReceipt, ApiError> {
        let identity = actor
            .authorization
            .as_ref()
            .ok_or_else(crate::request::unauthenticated)?;
        let tenant = actor.tenant_id;
        let mut tx = self.begin(tenant).await?;
        let initial = load_instance(&mut tx, tenant, id, false).await?;
        authorize(&mut tx, actor, initial.project_id, &change).await?;
        let instance = load_instance(&mut tx, tenant, id, true).await?;
        let project = instance.project_id;
        authorize(&mut tx, actor, project, &change).await?;
        let mutation = IdleMutation::new(actor, project, ACTION, id, key, &change, expected)?;
        if let Some(receipt) = mutation.replay(&mut tx).await? {
            authorize(&mut tx, actor, project, &change).await?;
            tx.commit().await?;
            return Ok(receipt);
        }
        if expected != instance.spec_version {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "VERSION_MISMATCH",
                "Read the current instance version",
            ));
        }
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;
        let version = expected
            .checked_add(1)
            .ok_or_else(|| ApiError::conflict("VERSION_EXHAUSTED", "Instance version exhausted"))?;
        if instance.desired_state == "DELETED" {
            return Err(ApiError::conflict(
                "INSTANCE_DELETED",
                "A deleted instance cannot change policy",
            ));
        }
        let generation = instance.runtime_generation;
        let snapshot = timer_snapshot(&mut tx, tenant, project, id).await?;
        let previous = snapshot
            .configuration
            .filter(|config| config.generation == generation.to_string());
        let protection = previous
            .as_ref()
            .and_then(|config| config.protected_until)
            .filter(|at| *at > now);
        match change {
            PolicyChange::Enable {
                delegation_expires_at,
                confirm_task_vm_stop,
                ..
            }
            | PolicyChange::EnableDefault {
                delegation_expires_at,
                confirm_task_vm_stop,
            } => {
                if snapshot.persistent_service {
                    return Err(ApiError::conflict(
                        "SERVICE_IDLE_FORBIDDEN",
                        "Persistent services cannot delegate idle stopping",
                    ));
                }
                let (timeout_seconds, project_version) = if let PolicyChange::Enable {
                    timeout_seconds,
                    ..
                } = change
                {
                    (timeout_seconds, None)
                } else {
                    let Some((timeout, version)) = snapshot.creation_default.and_then(|origin| {
                        origin.timeout_seconds.map(|n| (n, origin.project_version))
                    }) else {
                        return Err(ApiError::conflict(
                            "IDLE_DEFAULT_UNAVAILABLE",
                            "No idle timeout was captured when this instance was created",
                        ));
                    };
                    (timeout, Some(version))
                };
                if !confirm_task_vm_stop
                    || !(1..=86400).contains(&timeout_seconds)
                    || delegation_expires_at > instance.compute_lease_expires_at
                    || delegation_expires_at > now + Duration::hours(24)
                    || delegation_expires_at <= now + Duration::seconds(timeout_seconds)
                {
                    return Err(ApiError::invalid(
                        "Confirm task VM stop and select a full idle window within both the compute lease and 24 hours",
                    ));
                }
                if instance.desired_state != "RUNNING"
                    || instance.observed_state != "RUNNING"
                    || instance.active_operation_id.is_some()
                    || instance.stop_accepted_at.is_some()
                {
                    return Err(ApiError::conflict(
                        "INSTANCE_NOT_RUNNING",
                        "Enable idle stopping only on a stable running task VM",
                    ));
                }
                runnable_epoch(&mut tx).await?;
                if protection.is_some_and(|until| until > delegation_expires_at) {
                    return Err(ApiError::conflict(
                        "IDLE_PROTECTION_ACTIVE",
                        "The existing protection outlasts the proposed delegation",
                    ));
                }
                let changed=sqlx::query(
                    "INSERT INTO instance_idle_policies AS old
                       (tenant_id,project_id,instance_id,generation,version,mode,timeout_seconds,enabled_at,delegation_expires_at,
                        principal_id,identity_issuer,identity_subject,identity_client_id,principal_version,binding_generation,grant_versions,project_default_version)
                     SELECT $1,$2,$3,$4,$5,'ENABLED',$6,$7,$8,$9,$10,$11,$12,r.authz_version,r.binding_generation,g.versions,$14::text::bigint
                     FROM sandbox_resolve_identity($10,$11,$12) r
                     CROSS JOIN (SELECT sandbox_idle_grant_versions($1,$2,$9,$8) AS versions) g
                     WHERE r.enabled AND r.principal_id=$9 AND g.versions IS NOT NULL
                     ON CONFLICT (tenant_id,instance_id) DO UPDATE SET
                        generation=excluded.generation,version=excluded.version,mode=excluded.mode,timeout_seconds=excluded.timeout_seconds,
                        project_default_version=excluded.project_default_version,
                        enabled_at=excluded.enabled_at,delegation_expires_at=excluded.delegation_expires_at,protected_until=$13,
                        principal_id=excluded.principal_id,identity_issuer=excluded.identity_issuer,identity_subject=excluded.identity_subject,
                        identity_client_id=excluded.identity_client_id,principal_version=excluded.principal_version,
                        binding_generation=excluded.binding_generation,grant_versions=excluded.grant_versions")
                    .bind(tenant).bind(project).bind(id).bind(instance.runtime_generation).bind(version).bind(timeout_seconds)
                    .bind(now).bind(delegation_expires_at).bind(actor.principal_id).bind(&identity.issuer).bind(&identity.subject).bind(&identity.client_id).bind(protection).bind(project_version)
                    .execute(&mut *tx).await?;
                if changed.rows_affected() != 1 {
                    return Err(ApiError::forbidden());
                }
            }
            PolicyChange::Protect { until } => {
                if instance.desired_state != "RUNNING"
                    || instance.stop_accepted_at.is_some()
                    || !previous.as_ref().is_some_and(|config| config.authorized)
                {
                    return Err(ApiError::conflict(
                        "IDLE_POLICY_INACTIVE",
                        "Protection requires a live stop delegation",
                    ));
                }
                if protection.is_some_and(|at| at >= until) {
                    return Err(ApiError::conflict(
                        "IDLE_PROTECTION_ACTIVE",
                        "Protection can only be extended",
                    ));
                }
                if until <= now
                    || until > instance.compute_lease_expires_at
                    || !previous
                        .and_then(|c| c.delegation_expires_at)
                        .is_some_and(|end| until <= end)
                {
                    return Err(ApiError::invalid(
                        "Protection must end within the current delegation",
                    ));
                }
                sqlx::query("UPDATE instance_idle_policies SET version=$3,protected_until=$4 WHERE tenant_id=$1 AND instance_id=$2")
                    .bind(tenant).bind(id).bind(version).bind(until).execute(&mut *tx).await?;
            }
            PolicyChange::Pause {} | PolicyChange::Revoke {} | PolicyChange::Exempt {} => {
                let (mode, timeout) = match change {
                    PolicyChange::Pause {} => {
                        let Some(config) = previous.filter(|c| c.mode == "ENABLED") else {
                            return Err(ApiError::conflict(
                                "IDLE_POLICY_INACTIVE",
                                "Only an enabled policy can be paused",
                            ));
                        };
                        ("PAUSED", config.timeout_seconds)
                    }
                    PolicyChange::Exempt {} => ("EXEMPT", None),
                    _ => ("REVOKED", None),
                };
                // Pause/revoke discard the authority. Resume needs a fresh explicit
                // ENABLE and must respect any protection on this generation.
                sqlx::query("INSERT INTO instance_idle_policies
                    (tenant_id,project_id,instance_id,generation,version,mode,timeout_seconds,protected_until)
                    VALUES($1,$2,$3,$4,$5,$6,$7,$8)
                    ON CONFLICT(tenant_id,instance_id) DO UPDATE SET
                      generation=excluded.generation,version=excluded.version,mode=excluded.mode,
                      timeout_seconds=excluded.timeout_seconds,protected_until=excluded.protected_until,
                      project_default_version=CASE WHEN excluded.mode='PAUSED' THEN instance_idle_policies.project_default_version END,
                      enabled_at=NULL,delegation_expires_at=NULL,principal_id=NULL,identity_issuer=NULL,
                      identity_subject=NULL,identity_client_id=NULL,principal_version=NULL,binding_generation=NULL,grant_versions=NULL")
                    .bind(tenant).bind(project).bind(id).bind(generation).bind(version).bind(mode).bind(timeout).bind(protection)
                    .execute(&mut *tx).await?;
            }
        }
        sqlx::query("UPDATE instances SET spec_version=$3,idle_timeout_seconds=NULL,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2")
            .bind(tenant).bind(id).bind(version).execute(&mut *tx).await?;
        let configuration = timer_snapshot(&mut tx, tenant, project, id)
            .await?
            .configuration
            .ok_or_else(ApiError::not_found)?;
        let receipt = PolicyReceipt {
            instance_id: id,
            configuration,
            idempotency_expires_at: now + Duration::days(7),
        };
        mutation
            .record(&mut tx, version, now, &receipt.configuration, &receipt)
            .await?;
        authorize(&mut tx, actor, project, &change).await?;
        if matches!(change, PolicyChange::Protect { .. })
            && !sqlx::query_scalar::<_, bool>("SELECT clock_timestamp() < $1::timestamptz")
                .bind(receipt.configuration.protected_until)
                .fetch_one(&mut *tx)
                .await?
        {
            return Err(ApiError::conflict(
                "IDLE_PROTECTION_EXPIRED",
                "Protection expired while awaiting acceptance",
            ));
        }
        if receipt.configuration.mode == "ENABLED"
            && !sqlx::query_scalar::<_, bool>("SELECT sandbox_idle_authorized($1,$2)")
                .bind(tenant)
                .bind(id)
                .fetch_one(&mut *tx)
                .await?
        {
            return Err(ApiError::forbidden());
        }
        tx.commit().await?;
        Ok(receipt)
    }
}

/// Both policy endpoints serialize on their own resource before looking up
/// receipts. Only public policy state goes into events, never identity bindings.
pub(crate) struct IdleMutation<'a> {
    actor: &'a Actor,
    project: Uuid,
    action: &'static str,
    target: Uuid,
    hash: String,
    digest: Vec<u8>,
}

impl<'a> IdleMutation<'a> {
    pub(crate) fn new(
        actor: &'a Actor,
        project: Uuid,
        action: &'static str,
        target: Uuid,
        key: &str,
        change: &impl Serialize,
        expected: i64,
    ) -> Result<Self, ApiError> {
        Ok(Self {
            actor,
            project,
            action,
            target,
            hash: format!("{:x}", Sha256::digest(key.as_bytes())),
            digest: request_digest(change, Some(expected))?,
        })
    }
    pub(crate) async fn replay<T: serde::de::DeserializeOwned>(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<Option<T>, ApiError> {
        let row=sqlx::query("SELECT request_hash,response_body,expires_at>clock_timestamp() AS fresh
            FROM management_receipts WHERE tenant_id=$1 AND principal_id=$2 AND action=$3 AND target_id=$4 AND key_hash=$5")
            .bind(self.actor.tenant_id).bind(self.actor.principal_id).bind(self.action).bind(self.target).bind(&self.hash).fetch_optional(&mut **tx).await?;
        let Some(row) = row else { return Ok(None) };
        if row.try_get::<Vec<u8>, _>("request_hash")? != self.digest {
            return Err(ApiError::conflict(
                "IDEMPOTENCY_CONFLICT",
                "Key already used with different policy parameters",
            ));
        }
        if !row.try_get::<bool, _>("fresh")? {
            return Err(ApiError::new(
                StatusCode::GONE,
                "IDEMPOTENCY_EXPIRED",
                "Read the current policy before reconciling this request",
            ));
        }
        serde_json::from_value(row.try_get("response_body")?)
            .map(Some)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INVALID_RECEIPT",
                    "Invalid idle policy receipt",
                )
            })
    }

    pub(crate) async fn record(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        version: i64,
        now: DateTime<Utc>,
        details: &(impl Serialize + Sync),
        receipt: &(impl Serialize + Sync),
    ) -> Result<(), ApiError> {
        let actor = self.actor;
        let tenant = actor.tenant_id;
        let expires = now + Duration::days(7);
        sqlx::query("INSERT INTO audit_events(tenant_id,project_id,actor_principal_id,request_id,resource_id,action,outcome,details)
                     VALUES($1,$2,$3,$4,$5,$6,'SUCCEEDED',$7)")
            .bind(tenant).bind(self.project).bind(actor.principal_id).bind(actor.request_id).bind(self.target).bind(self.action).bind(sqlx::types::Json(details)).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO domain_events(tenant_id,project_id,aggregate_id,aggregate_version,event_type,request_id,payload)
                     VALUES($1,$2,$3,$4,$5,$6,$7)")
            .bind(tenant).bind(self.project).bind(self.target).bind(version).bind(format!("{}.succeeded",self.action)).bind(actor.request_id).bind(sqlx::types::Json(details)).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO management_receipts(tenant_id,project_id,principal_id,action,target_id,key_hash,request_hash,resource_id,response_status,response_body,created_at,expires_at,tombstone_until)
                     VALUES($1,$2,$3,$4,$5,$6,$7,$5,200,$8,$9,$10,$11)")
            .bind(tenant).bind(self.project).bind(actor.principal_id).bind(self.action).bind(self.target).bind(&self.hash).bind(&self.digest).bind(sqlx::types::Json(receipt))
            .bind(now).bind(expires).bind(expires+Duration::days(90)).execute(&mut **tx).await?;
        Ok(())
    }
}
