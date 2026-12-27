//! Persistent authority for one interactive attempt. The API authenticates
//! both requests. A ticket alone never authenticates a caller.
use crate::{
    bff_crypto::{random_token, token_hash},
    db::{Actor, Database, load_instance, runnable_epoch},
    error::ApiError,
    execution::{DispatchIdentity, check_version, lock_workspace, ready_identity},
    model::Instance,
    terminal_transport::{TerminalAttempt, TerminalExit, TerminalWatch},
};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tokio::time::Instant;
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;

#[path = "terminal_runtime.rs"]
mod runtime;

#[derive(Clone, Copy)]
pub(crate) struct PortTarget {
    pub approval_id: Uuid,
    pub port: u16,
}

fn ticket_digest(secret: &str, port: bool) -> Result<String, ApiError> {
    use sha2::{Digest, Sha256};
    let prefix = if port { "ksp1." } else { "kst1." };
    let raw = secret
        .strip_prefix(prefix)
        .ok_or_else(ApiError::not_found)?;
    let legacy = token_hash(raw).map_err(|_| ApiError::not_found())?;
    // Keep pre-upgrade PTY digests valid. Rewriting the prefix on a port
    // ticket must never produce a digest an older PTY replica can redeem.
    Ok(if port {
        hex::encode(Sha256::digest(secret.as_bytes()))
    } else {
        legacy
    })
}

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
    pub(crate) port: Option<u16>,
    first_deadline: Instant,
}

impl TerminalLease {
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }
    pub fn take_attempt(&mut self) -> Option<TerminalAttempt> {
        if self.port.is_some() {
            return None;
        }
        self.attempt.take()
    }
    pub(crate) fn take_interactive(&mut self) -> Option<(TerminalAttempt, Option<u16>)> {
        Some((self.attempt.take()?, self.port))
    }
}

fn stale() -> ApiError {
    ApiError::conflict(
        "TERMINAL_AUTHORITY_CHANGED",
        "Terminal authorization or runtime is no longer current",
    )
}

// A delayed SQL round-trip or a backwards wall-clock step must not give
// the relay extra time beyond a 15-second supervisor lease.
fn supervisor_deadline(started: Instant, until: DateTime<Utc>) -> Result<Instant, ApiError> {
    let remaining = (until - Utc::now()).to_std().map_err(|_| stale())?;
    Ok((started + std::time::Duration::from_secs(15)).min(Instant::now() + remaining))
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
    port: bool,
) -> Result<Option<u16>, ApiError> {
    let attempt = match phase {
        Phase::Ticket => None,
        Phase::Redemption(id) | Phase::Active(id) | Phase::Exited(id) => Some(id),
    };
    authorize(tx, actor, instance.project_id).await?;
    let auth = actor
        .authorization
        .as_ref()
        .ok_or_else(crate::request::unauthenticated)?;
    let live:bool=sqlx::query_scalar("SELECT EXISTS(
        SELECT 1 FROM terminal_sessions s
        JOIN instances i ON (i.tenant_id,i.project_id,i.id)=(s.tenant_id,s.project_id,s.instance_id)
        JOIN template_versions t ON (t.tenant_id,t.id)=(i.tenant_id,i.template_version_id) AND t.status='APPROVED'
        JOIN security_policy_versions p ON (p.tenant_id,p.id)=(i.tenant_id,i.security_policy_version_id) AND p.status='APPROVED'
        JOIN platform_configuration c ON c.singleton AND NOT c.safe_mode AND c.cluster_epoch=i.cluster_epoch
        JOIN sandbox_resolve_identity($5,$6,$7) r ON r.enabled AND r.kind IN ('USER','SERVICE')
            AND (r.principal_id,r.authz_version,r.binding_generation)=(s.principal_id,s.principal_version,s.binding_generation)
        WHERE s.tenant_id=$1 AND s.instance_id=$2 AND s.id=$3 AND s.principal_id=$4
          AND s.identity_issuer=$5 AND s.identity_subject=$6 AND s.identity_client_id IS NOT DISTINCT FROM $7
          AND s.expires_at<=to_timestamp($8::double precision) AND s.expires_at<=i.compute_lease_expires_at
          AND (i.runtime_generation,i.launch_id,i.pod_uid,i.cluster_epoch)=(s.runtime_generation,s.launch_id,s.pod_uid,s.cluster_epoch)
          AND (s.port_approval_id IS NOT NULL)=$12
          AND s.dispatch_attempt_id IS NOT DISTINCT FROM $9
          AND (($9 IS NULL AND NOT i.slot_held AND s.instance_version=i.spec_version)
            OR ($11 AND NOT i.slot_held AND i.activity_id IS NULL)
            OR ($9 IS NOT NULL AND NOT $11 AND i.slot_held AND i.activity_id=s.id AND i.activity_kind='TERMINAL'
                AND i.activity_generation=i.runtime_generation))
          AND NOT EXISTS (SELECT 1 FROM jsonb_each_text(s.grant_versions) v
            WHERE NOT EXISTS (SELECT 1 FROM grants g WHERE g.tenant_id=s.tenant_id AND g.id=v.key::uuid
                AND g.version=v.value::bigint AND g.enabled AND g.revoked_at IS NULL
                AND g.principal_id=s.principal_id AND (g.project_id=s.project_id OR g.project_id IS NULL)
                AND (g.expires_at IS NULL OR g.expires_at>=s.expires_at)))
          AND s.interrupted_at IS NULL AND s.termination_proof_id IS NULL
          AND (s.process_exited_at IS NOT NULL)=$11
          AND ($9 IS NULL OR clock_timestamp()<s.supervisor_until)
          AND ($10 OR clock_timestamp()<s.ticket_expires_at))")
        .bind(actor.tenant_id).bind(instance.id).bind(id).bind(actor.principal_id)
        .bind(&auth.issuer).bind(&auth.subject).bind(&auth.client_id).bind(auth.expires_at).bind(attempt)
        .bind(matches!(phase, Phase::Active(_) | Phase::Exited(_))).bind(matches!(phase,Phase::Exited(_))).bind(port).fetch_one(&mut **tx).await?;
    if !live {
        return Err(stale());
    }
    if !port {
        return Ok(None);
    }
    let approved: i32=sqlx::query_scalar("SELECT a.port FROM instance_port_approvals a JOIN terminal_sessions s
        ON (a.tenant_id,a.id)=(s.tenant_id,s.port_approval_id)
        WHERE s.tenant_id=$1 AND s.id=$2
          AND (a.project_id,a.instance_id,a.principal_id,a.runtime_generation,a.launch_id,a.pod_uid,a.cluster_epoch)
            =(s.project_id,s.instance_id,s.principal_id,s.runtime_generation,s.launch_id,s.pod_uid,s.cluster_epoch)
          AND a.approved_at<=s.issued_at AND a.expires_at>=s.expires_at AND a.revoked_at IS NULL
          AND clock_timestamp()<s.expires_at")
        .bind(actor.tenant_id).bind(id).fetch_optional(&mut **tx).await?.ok_or_else(stale)?;
    Ok(Some(u16::try_from(approved).map_err(|_| stale())?))
}

enum Phase {
    Ticket,
    Redemption(Uuid),
    Active(Uuid),
    Exited(Uuid),
}

impl Database {
    pub async fn issue_terminal_ticket(
        &self,
        actor: &Actor,
        id: Uuid,
        expected: i64,
        seconds: i64,
    ) -> Result<TerminalTicket, ApiError> {
        self.issue_ticket(actor, id, expected, seconds, None, None)
            .await
    }

    pub(crate) async fn issue_ticket(
        &self,
        actor: &Actor,
        id: Uuid,
        expected: i64,
        seconds: i64,
        request_key: Option<&str>,
        target: Option<PortTarget>,
    ) -> Result<TerminalTicket, ApiError> {
        use sha2::{Digest, Sha256};
        let key = request_key.map(|s| Sha256::digest(s.as_bytes()).to_vec());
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
        // The instance lock serializes issuance across replicas. Bound unused
        // tickets independently of the one active PTY slot.
        let outstanding: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM terminal_sessions
            WHERE tenant_id=$1 AND instance_id=$2 AND dispatch_attempt_id IS NULL
                AND ticket_expires_at>clock_timestamp()",
        )
        .bind(actor.tenant_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if outstanding >= 8 {
            return Err(ApiError::new(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "TERMINAL_TICKET_LIMIT",
                "Too many outstanding tickets",
            ));
        }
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
        let prefix = if target.is_some() { "ksp1." } else { "kst1." };
        let secret = format!("{prefix}{secret}");
        let hash = ticket_digest(&secret, target.is_some())?;
        let sid = Uuid::new_v4();
        // Do not require new INSERT or approval-table privileges on the
        // management role for the existing PTY ledger entry point.
        let (column, value) = if target.is_some() {
            (",port_approval_id", ",$19")
        } else {
            ("", "")
        };
        let sql=format!("INSERT INTO terminal_sessions(tenant_id,project_id,instance_id,id,principal_id,
            identity_issuer,identity_subject,identity_client_id,principal_version,binding_generation,grant_versions,
            instance_version,runtime_generation,launch_id,pod_uid,cluster_epoch,issued_at,ticket_expires_at,expires_at,ticket_hash,request_key_hash{column})
            SELECT $1,$2,$3,$4,$5,$6,$7,$8,r.authz_version,r.binding_generation,g.versions,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18{value}
            FROM sandbox_resolve_identity($6,$7,$8) r
            CROSS JOIN (SELECT jsonb_object_agg(id::text,version) AS versions FROM grants
                WHERE tenant_id=$1 AND (project_id=$2 OR project_id IS NULL) AND principal_id=$5
                AND action IN ('*','sessions:create','instances:hard_stop') AND enabled AND revoked_at IS NULL
                AND (expires_at IS NULL OR expires_at>=$16)
                HAVING bool_or(action='*') OR count(DISTINCT action)=2) g
            WHERE r.enabled AND r.principal_id=$5 AND r.kind IN ('USER','SERVICE')
            ON CONFLICT (tenant_id,principal_id,instance_id,request_key_hash) WHERE request_key_hash IS NOT NULL DO NOTHING");
        let insert = sqlx::query(&sql)
            .bind(actor.tenant_id)
            .bind(instance.project_id)
            .bind(id)
            .bind(sid)
            .bind(actor.principal_id)
            .bind(&auth.issuer)
            .bind(&auth.subject)
            .bind(&auth.client_id)
            .bind(expected)
            .bind(runtime.runtime_generation)
            .bind(runtime.launch_id)
            .bind(runtime.pod_uid)
            .bind(runtime.cluster_epoch)
            .bind(issued)
            .bind(ticket_expires_at)
            .bind(expires_at)
            .bind(hash)
            .bind(&key);
        let mut details = json!({"instance_id":id,"expires_at":expires_at,
            "runtime_approval":crate::db::runtime_approval_ref(&instance)});
        let insert = if let Some(t) = target {
            let allowed:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM instance_port_approvals
                WHERE tenant_id=$1 AND id=$2 AND project_id=$3 AND instance_id=$4 AND principal_id=$5
                AND (runtime_generation,launch_id,pod_uid,cluster_epoch)=($6,$7,$8,$9)
                AND port=$10 AND approved_at<=$11 AND expires_at>=$12 AND revoked_at IS NULL)")
                .bind(actor.tenant_id).bind(t.approval_id).bind(instance.project_id).bind(id).bind(actor.principal_id)
                .bind(runtime.runtime_generation).bind(runtime.launch_id).bind(runtime.pod_uid).bind(runtime.cluster_epoch)
                .bind(i32::from(t.port)).bind(issued).bind(expires_at).fetch_one(&mut *tx).await?;
            if !allowed {
                return Err(ApiError::not_found());
            }
            details["approval_id"] = json!(t.approval_id);
            details["port"] = json!(t.port);
            insert.bind(t.approval_id)
        } else {
            insert
        };
        let inserted = insert.execute(&mut *tx).await?;
        if inserted.rows_affected() != 1 {
            if key.is_some() && sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM terminal_sessions WHERE tenant_id=$1 AND principal_id=$2 AND instance_id=$3 AND request_key_hash=$4)")
                .bind(actor.tenant_id).bind(actor.principal_id).bind(id).bind(key).fetch_one(&mut *tx).await? {
                return Err(ApiError::conflict("TERMINAL_TICKET_ALREADY_ISSUED","A ticket cannot be disclosed twice"));
            }
            return Err(stale());
        }
        event(
            &mut tx,
            actor,
            instance.project_id,
            sid,
            1,
            if target.is_some() {
                "port.ticket_issued"
            } else {
                "terminal.ticket_issued"
            },
            details,
        )
        .await?;
        ready(&mut tx, &instance).await?;
        recheck(
            &mut tx,
            actor,
            &instance,
            sid,
            Phase::Ticket,
            target.is_some(),
        )
        .await?;
        tx.commit().await?;
        Ok(TerminalTicket {
            session_id: sid,
            ticket_expires_at,
            expires_at,
            secret,
        })
    }

    pub async fn redeem_terminal_ticket(
        &self,
        actor: &Actor,
        id: Uuid,
        sid: Uuid,
        secret: &str,
    ) -> Result<TerminalLease, ApiError> {
        self.redeem_ticket(actor, id, sid, secret, false).await
    }

    pub(crate) async fn redeem_ticket(
        &self,
        actor: &Actor,
        id: Uuid,
        sid: Uuid,
        secret: &str,
        is_port: bool,
    ) -> Result<TerminalLease, ApiError> {
        let hash = ticket_digest(secret, is_port)?;
        let mut tx = self.begin(actor.tenant_id).await?;
        let instance = lock(&mut tx, actor, id).await?;
        let identity = ready(&mut tx, &instance).await?;
        let port = recheck(&mut tx, actor, &instance, sid, Phase::Ticket, is_port).await?;
        let attempt = Uuid::new_v4();
        let started = Instant::now();
        let (expires_at,namespace,until)=sqlx::query_as("UPDATE terminal_sessions s SET dispatch_attempt_id=$5,ticket_hash=NULL,redeemed_at=clock_timestamp(),
            supervisor_until=least(s.expires_at,clock_timestamp()+interval '15 seconds')
            FROM instances i WHERE s.tenant_id=$1 AND s.instance_id=$2 AND s.id=$3 AND s.ticket_hash=$4
            AND s.dispatch_attempt_id IS NULL AND s.ticket_expires_at>clock_timestamp()
            AND (i.tenant_id,i.id)=(s.tenant_id,s.instance_id)
            RETURNING s.expires_at,i.namespace,s.supervisor_until")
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
            if is_port {
                "port.redeemed"
            } else {
                "terminal.redeemed"
            },
            json!({"instance_id":id,"attempt_id":attempt,"runtime_approval":crate::db::runtime_approval_ref(&instance)}),
        )
        .await?;
        ready(&mut tx, &instance).await?;
        recheck(
            &mut tx,
            actor,
            &instance,
            sid,
            Phase::Redemption(attempt),
            is_port,
        )
        .await?;
        let first_deadline = supervisor_deadline(started, until)?;
        tx.commit().await?;
        Ok(TerminalLease {
            first_deadline,
            port,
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
            AND termination_proof_id IS NULL AND process_exited_at IS NULL FOR UPDATE",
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
            lease.port.is_some(),
        )
        .await?;
        if now(&mut tx).await? >= previous {
            return Err(stale());
        }
        tx.commit().await?;
        Ok(until)
    }

    /// Own the watch until a trusted exit is settled or the stop timer takes
    /// over. Dropping this future also drops the watch and stops the relay.
    pub async fn supervise_terminal(
        &self,
        lease: &TerminalLease,
        watch: TerminalWatch,
    ) -> Result<i32, ApiError> {
        if !watch.belongs_to(lease.session_id, lease.dispatch) {
            return Err(stale());
        }
        let outcome = self.watch_terminal(lease, watch).await;
        if outcome.is_err() {
            // Never wait for the database while the failed relay is still live.
            // If notification fails, the previous supervisor deadline remains.
            self.interrupt_terminal(lease).await?;
        }
        outcome
    }

    async fn watch_terminal(
        &self,
        lease: &TerminalLease,
        watch: TerminalWatch,
    ) -> Result<i32, ApiError> {
        let mut deadline = lease.first_deadline;
        let result = watch.wait();
        tokio::pin!(result);
        loop {
            let started = Instant::now();
            if started >= deadline {
                return Err(stale());
            }
            let until = tokio::time::timeout_at(deadline, self.heartbeat_terminal(lease))
                .await
                .map_err(|_| stale())??;
            if Instant::now() >= deadline {
                return Err(stale());
            }
            deadline = supervisor_deadline(started, until)?;
            tokio::select! {
                biased;
                _=tokio::time::sleep_until(deadline)=>return Err(stale()),
                outcome=&mut result=>{
                    let exit=outcome.map_err(|_|ApiError::conflict("TERMINAL_INTERRUPTED","Terminal exit could not be confirmed"))?;
                    return self.complete_terminal(lease,&exit).await;
                }
                _=tokio::time::sleep_until(started+std::time::Duration::from_secs(5))=>{}
            }
        }
    }

    async fn complete_terminal(
        &self,
        lease: &TerminalLease,
        exit: &TerminalExit,
    ) -> Result<i32, ApiError> {
        let actor = &lease.actor;
        let tenant = actor.tenant_id;
        let sid = lease.session_id;
        let mut tx = self.begin(tenant).await?;
        let i = lock(&mut tx, actor, lease.instance).await?;
        let identity = ready(&mut tx, &i).await?;
        let code = exit
            .exit_for(sid, lease.dispatch, identity)
            .ok_or_else(stale)?;
        recheck(
            &mut tx,
            actor,
            &i,
            sid,
            Phase::Active(lease.dispatch),
            lease.port.is_some(),
        )
        .await?;
        let settled = sqlx::query(
            "UPDATE terminal_sessions SET process_exited_at=clock_timestamp(),process_exit_code=$4
            WHERE tenant_id=$1 AND id=$2 AND dispatch_attempt_id=$3 AND exec_admitted_at IS NOT NULL
            AND supervisor_until>clock_timestamp() AND interrupted_at IS NULL
            AND process_exited_at IS NULL AND termination_proof_id IS NULL",
        )
        .bind(tenant)
        .bind(sid)
        .bind(lease.dispatch)
        .bind(code)
        .execute(&mut *tx)
        .await?;
        if settled.rows_affected() != 1 {
            return Err(stale());
        }
        let released=sqlx::query("UPDATE instances SET slot_held=false,activity_kind=NULL,activity_id=NULL,activity_generation=NULL,
            spec_version=spec_version+1,updated_at=clock_timestamp()
            WHERE tenant_id=$1 AND id=$2 AND slot_held AND activity_kind='TERMINAL'
            AND activity_id=$3 AND activity_generation=runtime_generation")
            .bind(tenant).bind(i.id).bind(sid).execute(&mut *tx).await?;
        if released.rows_affected() != 1 {
            return Err(stale());
        }
        crate::file_transfer::ledger::refresh_idle(&mut tx, tenant, i.id).await?;
        event(
            &mut tx,
            actor,
            i.project_id,
            sid,
            3,
            if lease.port.is_some() {
                "port.exited"
            } else {
                "terminal.exited"
            },
            json!({"instance_id":i.id,"attempt_id":lease.dispatch,"exit_code":code}),
        )
        .await?;
        ready(&mut tx, &i).await?;
        recheck(
            &mut tx,
            actor,
            &i,
            sid,
            Phase::Exited(lease.dispatch),
            lease.port.is_some(),
        )
        .await?;
        tx.commit().await?;
        Ok(code)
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
            AND s.interrupted_at IS NULL AND s.termination_proof_id IS NULL AND s.process_exited_at IS NULL")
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
            if lease.port.is_some() {
                "port.interrupted"
            } else {
                "terminal.interrupted"
            },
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
