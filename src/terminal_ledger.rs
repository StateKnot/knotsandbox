//! Persistent authority for one interactive attempt. The API authenticates
//! both requests. A ticket alone never authenticates a caller.
use crate::{
    bff_crypto::{random_token, token_hash},
    db::{Actor, Database, load_instance, runnable_epoch},
    error::ApiError,
    execution::{DispatchIdentity, check_version, lock_workspace, ready_identity},
    model::Instance,
    terminal_transport::TerminalAttempt,
};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;

/// Neither Debug nor Serialize. Return the secret only on the authenticated
/// issuing connection. Never include it in URLs, receipts or history.
pub struct TerminalTicket {
    pub session_id: Uuid,
    pub ticket_expires_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    secret: String,
}
impl TerminalTicket {
    pub fn secret(&self) -> &str {
        &self.secret
    }
}

pub struct TerminalLease {
    session_id: Uuid,
    actor: Actor,
    instance: Uuid,
    dispatch: Uuid,
    attempt: Option<TerminalAttempt>,
}

impl TerminalLease {
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }
    pub fn take_attempt(&mut self) -> Option<TerminalAttempt> {
        self.attempt.take()
    }
}

fn stale() -> ApiError {
    ApiError::conflict(
        "TERMINAL_AUTHORITY_CHANGED",
        "Terminal authorization or runtime is no longer current",
    )
}

async fn now(tx: &mut Tx<'_>) -> Result<DateTime<Utc>, ApiError> {
    Ok(sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?)
}

async fn authorize(tx: &mut Tx<'_>, actor: &Actor, project: Uuid) -> Result<(), ApiError> {
    if actor.authorization.is_none() {
        return Err(crate::request::unauthenticated());
    }
    for action in ["sessions:create", "instances:hard_stop"] {
        Database::authorize_resource(tx, actor, project, action).await?;
    }
    Ok(())
}

// Use the same workspace -> instance order as command and file admission.
async fn lock(tx: &mut Tx<'_>, actor: &Actor, id: Uuid) -> Result<Instance, ApiError> {
    let initial = load_instance(tx, actor.tenant_id, id, false).await?;
    authorize(tx, actor, initial.project_id).await?;
    lock_workspace(tx, actor.tenant_id, initial.workspace_id).await?;
    let instance = load_instance(tx, actor.tenant_id, id, true).await?;
    authorize(tx, actor, instance.project_id).await?;
    Ok(instance)
}

async fn ready(tx: &mut Tx<'_>, instance: &Instance) -> Result<DispatchIdentity, ApiError> {
    let epoch = runnable_epoch(tx).await?;
    let at = now(tx).await?;
    ready_identity(tx, instance, epoch, at).await
}

async fn event(
    tx: &mut Tx<'_>,
    actor: &Actor,
    project: Uuid,
    id: Uuid,
    version: i64,
    action: &str,
    details: Value,
) -> Result<(), ApiError> {
    sqlx::query("INSERT INTO audit_events(tenant_id,project_id,actor_principal_id,request_id,resource_id,action,outcome,details)
        VALUES($1,$2,$3,$4,$5,$6,'ACCEPTED',$7)")
        .bind(actor.tenant_id).bind(project).bind(actor.principal_id).bind(actor.request_id).bind(id).bind(action).bind(&details).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO domain_events(tenant_id,project_id,aggregate_id,aggregate_version,event_type,request_id,payload)
        VALUES($1,$2,$3,$4,$5,$6,$7)")
        .bind(actor.tenant_id).bind(project).bind(id).bind(version).bind(action).bind(actor.request_id).bind(details).execute(&mut **tx).await?;
    Ok(())
}

// One statement checks the original identity revision, grant set and epoch.
// Run again after event writes which may have waited behind another writer.
async fn recheck(
    tx: &mut Tx<'_>,
    actor: &Actor,
    instance: &Instance,
    id: Uuid,
    phase: Phase,
) -> Result<(), ApiError> {
    let attempt = match phase {
        Phase::Ticket => None,
        Phase::Redemption(id) | Phase::Active(id) => Some(id),
    };
    authorize(tx, actor, instance.project_id).await?;
    let auth = actor
        .authorization
        .as_ref()
        .ok_or_else(crate::request::unauthenticated)?;
    let live:bool=sqlx::query_scalar("SELECT EXISTS(
        SELECT 1 FROM terminal_sessions s
        JOIN instances i ON (i.tenant_id,i.project_id,i.id)=(s.tenant_id,s.project_id,s.instance_id)
        JOIN platform_configuration c ON c.singleton AND NOT c.safe_mode AND c.cluster_epoch=i.cluster_epoch
        JOIN sandbox_resolve_identity($5,$6,$7) r ON r.enabled AND r.kind IN ('USER','SERVICE')
            AND (r.principal_id,r.authz_version,r.binding_generation)=(s.principal_id,s.principal_version,s.binding_generation)
        WHERE s.tenant_id=$1 AND s.instance_id=$2 AND s.id=$3 AND s.principal_id=$4
          AND s.identity_issuer=$5 AND s.identity_subject=$6 AND s.identity_client_id IS NOT DISTINCT FROM $7
          AND s.expires_at<=to_timestamp($8::double precision) AND s.expires_at<=i.compute_lease_expires_at
          AND (i.runtime_generation,i.launch_id,i.pod_uid,i.cluster_epoch)=(s.runtime_generation,s.launch_id,s.pod_uid,s.cluster_epoch)
          AND s.dispatch_attempt_id IS NOT DISTINCT FROM $9
          AND (($9 IS NULL AND NOT i.slot_held AND s.instance_version=i.spec_version)
            OR ($9 IS NOT NULL AND i.slot_held AND i.activity_id=s.id AND i.activity_kind='TERMINAL'
                AND i.activity_generation=i.runtime_generation))
          AND NOT EXISTS (SELECT 1 FROM jsonb_each_text(s.grant_versions) v
            WHERE NOT EXISTS (SELECT 1 FROM grants g WHERE g.tenant_id=s.tenant_id AND g.id=v.key::uuid
                AND g.version=v.value::bigint AND g.enabled AND g.revoked_at IS NULL
                AND g.principal_id=s.principal_id AND (g.project_id=s.project_id OR g.project_id IS NULL)
                AND (g.expires_at IS NULL OR g.expires_at>=s.expires_at)))
          AND s.interrupted_at IS NULL AND s.termination_proof_id IS NULL
          AND ($9 IS NULL OR clock_timestamp()<s.supervisor_until)
          AND ($10 OR clock_timestamp()<s.ticket_expires_at))")
        .bind(actor.tenant_id).bind(instance.id).bind(id).bind(actor.principal_id)
        .bind(&auth.issuer).bind(&auth.subject).bind(&auth.client_id).bind(auth.expires_at).bind(attempt)
        .bind(matches!(phase, Phase::Active(_))).fetch_one(&mut **tx).await?;
    if !live {
        return Err(stale());
    }
    Ok(())
}

enum Phase {
    Ticket,
    Redemption(Uuid),
    Active(Uuid),
}

impl Database {
    pub async fn issue_terminal_ticket(
        &self,
        actor: &Actor,
        id: Uuid,
        expected: i64,
        seconds: i64,
    ) -> Result<TerminalTicket, ApiError> {
        if !(1..=3600).contains(&seconds) {
            return Err(ApiError::invalid(
                "A terminal lasts between 1 and 3600 seconds",
            ));
        }
        let auth = actor
            .authorization
            .as_ref()
            .ok_or_else(crate::request::unauthenticated)?;
        let mut tx = self.begin(actor.tenant_id).await?;
        let instance = lock(&mut tx, actor, id).await?;
        check_version(instance.spec_version, expected)?;
        if instance.slot_held {
            return Err(ApiError::conflict(
                "INSTANCE_BUSY",
                "Another activity owns the instance",
            ));
        }
        let runtime = ready(&mut tx, &instance).await?;
        let issued = now(&mut tx).await?;
        let expires_at = issued + Duration::seconds(seconds);
        let ticket_expires_at = expires_at.min(issued + Duration::seconds(30));
        if expires_at > instance.compute_lease_expires_at
            || expires_at > DateTime::from_timestamp(auth.expires_at, 0).ok_or_else(stale)?
        {
            return Err(stale());
        }
        let secret = random_token().map_err(|_| {
            ApiError::new(
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "TICKET_UNAVAILABLE",
                "Cannot issue ticket",
            )
        })?;
        let hash = token_hash(&secret).map_err(|_| stale())?;
        let sid = Uuid::new_v4();
        let inserted=sqlx::query("INSERT INTO terminal_sessions(tenant_id,project_id,instance_id,id,principal_id,
            identity_issuer,identity_subject,identity_client_id,principal_version,binding_generation,grant_versions,
            instance_version,runtime_generation,launch_id,pod_uid,cluster_epoch,issued_at,ticket_expires_at,expires_at,ticket_hash)
            SELECT $1,$2,$3,$4,$5,$6,$7,$8,r.authz_version,r.binding_generation,g.versions,$9,$10,$11,$12,$13,$14,$15,$16,$17
            FROM sandbox_resolve_identity($6,$7,$8) r
            CROSS JOIN (SELECT jsonb_object_agg(id::text,version) AS versions FROM grants
                WHERE tenant_id=$1 AND (project_id=$2 OR project_id IS NULL) AND principal_id=$5
                AND action IN ('*','sessions:create','instances:hard_stop') AND enabled AND revoked_at IS NULL
                AND (expires_at IS NULL OR expires_at>=$16)
                HAVING bool_or(action='*') OR count(DISTINCT action)=2) g
            WHERE r.enabled AND r.principal_id=$5 AND r.kind IN ('USER','SERVICE')")
            .bind(actor.tenant_id).bind(instance.project_id).bind(id).bind(sid).bind(actor.principal_id)
            .bind(&auth.issuer).bind(&auth.subject).bind(&auth.client_id).bind(expected)
            .bind(runtime.runtime_generation).bind(runtime.launch_id).bind(runtime.pod_uid).bind(runtime.cluster_epoch)
            .bind(issued).bind(ticket_expires_at).bind(expires_at).bind(hash).execute(&mut *tx).await?;
        if inserted.rows_affected() != 1 {
            return Err(stale());
        }
        event(
            &mut tx,
            actor,
            instance.project_id,
            sid,
            1,
            "terminal.ticket_issued",
            json!({"instance_id":id,"expires_at":expires_at}),
        )
        .await?;
        ready(&mut tx, &instance).await?;
        recheck(&mut tx, actor, &instance, sid, Phase::Ticket).await?;
        tx.commit().await?;
        Ok(TerminalTicket {
            session_id: sid,
            ticket_expires_at,
            expires_at,
            secret: format!("kst1.{secret}"),
        })
    }

    pub async fn redeem_terminal_ticket(
        &self,
        actor: &Actor,
        id: Uuid,
        sid: Uuid,
        secret: &str,
    ) -> Result<TerminalLease, ApiError> {
        let hash = token_hash(
            secret
                .strip_prefix("kst1.")
                .ok_or_else(ApiError::not_found)?,
        )
        .map_err(|_| ApiError::not_found())?;
        let mut tx = self.begin(actor.tenant_id).await?;
        let instance = lock(&mut tx, actor, id).await?;
        let identity = ready(&mut tx, &instance).await?;
        recheck(&mut tx, actor, &instance, sid, Phase::Ticket).await?;
        let attempt = Uuid::new_v4();
        let (expires_at,namespace)=sqlx::query_as("UPDATE terminal_sessions s SET dispatch_attempt_id=$5,ticket_hash=NULL,redeemed_at=clock_timestamp(),
            supervisor_until=least(s.expires_at,clock_timestamp()+interval '15 seconds')
            FROM instances i WHERE s.tenant_id=$1 AND s.instance_id=$2 AND s.id=$3 AND s.ticket_hash=$4
            AND s.dispatch_attempt_id IS NULL AND s.ticket_expires_at>clock_timestamp()
            AND (i.tenant_id,i.id)=(s.tenant_id,s.instance_id)
            RETURNING s.expires_at,i.namespace")
            .bind(actor.tenant_id).bind(id).bind(sid).bind(hash).bind(attempt)
            .fetch_optional(&mut *tx).await?.ok_or_else(ApiError::not_found)?;
        let updated=sqlx::query("UPDATE instances SET slot_held=true,activity_kind='TERMINAL',activity_id=$3,
            activity_generation=runtime_generation,idle_since=NULL,last_activity_at=clock_timestamp(),
            spec_version=spec_version+1,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND NOT slot_held")
            .bind(actor.tenant_id).bind(id).bind(sid).execute(&mut *tx).await?;
        if updated.rows_affected() != 1 {
            return Err(stale());
        }
        event(
            &mut tx,
            actor,
            instance.project_id,
            sid,
            2,
            "terminal.redeemed",
            json!({"instance_id":id,"attempt_id":attempt}),
        )
        .await?;
        ready(&mut tx, &instance).await?;
        recheck(&mut tx, actor, &instance, sid, Phase::Redemption(attempt)).await?;
        tx.commit().await?;
        Ok(TerminalLease {
            session_id: sid,
            actor: actor.clone(),
            instance: id,
            dispatch: attempt,
            attempt: Some(TerminalAttempt {
                session_id: sid,
                dispatch_attempt_id: attempt,
                workspace_id: instance.workspace_id,
                namespace,
                identity,
                expires_at,
            }),
        })
    }
}

// Refresh only the wake-up hint. This never changes the user-visible version,
// compute deadline, or idle start of another activity.
async fn refresh_timer(tx: &mut Tx<'_>, lease: &TerminalLease) -> Result<(), ApiError> {
    let updated=sqlx::query("UPDATE instances SET idle_since=NULL WHERE tenant_id=$1 AND id=$2
        AND slot_held AND activity_kind='TERMINAL' AND activity_id=$3 AND activity_generation=runtime_generation")
        .bind(lease.actor.tenant_id).bind(lease.instance).bind(lease.session_id).execute(&mut **tx).await?;
    if updated.rows_affected() != 1 {
        return Err(stale());
    }
    Ok(())
}

impl Database {
    /// The supervisor must cancel the relay on failure or loss of this deadline.
    /// Neither heartbeat nor compute renewal can move the original session expiry.
    pub async fn heartbeat_terminal(
        &self,
        lease: &TerminalLease,
    ) -> Result<DateTime<Utc>, ApiError> {
        let actor = &lease.actor;
        let mut tx = self.begin(actor.tenant_id).await?;
        let i = lock(&mut tx, actor, lease.instance).await?;
        ready(&mut tx, &i).await?;
        let previous: DateTime<Utc> = sqlx::query_scalar(
            "SELECT supervisor_until FROM terminal_sessions
            WHERE tenant_id=$1 AND id=$2 AND dispatch_attempt_id=$3 AND interrupted_at IS NULL
            AND termination_proof_id IS NULL FOR UPDATE",
        )
        .bind(actor.tenant_id)
        .bind(lease.session_id)
        .bind(lease.dispatch)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(stale)?;
        let until=sqlx::query_scalar("UPDATE terminal_sessions
            SET supervisor_until=least(expires_at,clock_timestamp()+interval '15 seconds')
            WHERE tenant_id=$1 AND id=$2 AND supervisor_until>clock_timestamp() RETURNING supervisor_until")
            .bind(actor.tenant_id).bind(lease.session_id).fetch_optional(&mut *tx).await?.ok_or_else(stale)?;
        refresh_timer(&mut tx, lease).await?;
        recheck(
            &mut tx,
            actor,
            &i,
            lease.session_id,
            Phase::Active(lease.dispatch),
        )
        .await?;
        if now(&mut tx).await? >= previous {
            return Err(stale());
        }
        tx.commit().await?;
        Ok(until)
    }

    /// Safety notifications survive caller revocation. They can only shorten
    /// the exact attempt's deadline and never release its slot.
    pub async fn interrupt_terminal(&self, lease: &TerminalLease) -> Result<bool, ApiError> {
        let actor = &lease.actor;
        let tenant = actor.tenant_id;
        let mut tx = self.begin(tenant).await?;
        let initial = load_instance(&mut tx, tenant, lease.instance, false).await?;
        lock_workspace(&mut tx, tenant, initial.workspace_id).await?;
        let i = load_instance(&mut tx, tenant, lease.instance, true).await?;
        let updated=sqlx::query("UPDATE terminal_sessions s SET interrupted_at=clock_timestamp()
            FROM instances i WHERE s.tenant_id=$1 AND s.instance_id=$2 AND s.id=$3 AND s.dispatch_attempt_id=$4
            AND (i.tenant_id,i.project_id,i.id,i.activity_id)=(s.tenant_id,s.project_id,s.instance_id,s.id)
            AND (i.runtime_generation,i.launch_id,i.pod_uid,i.cluster_epoch)=(s.runtime_generation,s.launch_id,s.pod_uid,s.cluster_epoch)
            AND s.interrupted_at IS NULL AND s.termination_proof_id IS NULL")
            .bind(tenant).bind(i.id).bind(lease.session_id).bind(lease.dispatch).execute(&mut *tx).await?;
        if updated.rows_affected() == 0 {
            return Ok(false);
        }
        refresh_timer(&mut tx, lease).await?;
        event(
            &mut tx,
            actor,
            i.project_id,
            lease.session_id,
            3,
            "terminal.interrupted",
            json!({"instance_id":i.id,"termination_confirmed":false}),
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }
}

#[cfg(test)]
#[path = "terminal_ledger_tests.rs"]
mod tests;
