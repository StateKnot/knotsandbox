//! Real event-stream contention during settlement. The fixture controls
//! the external host and Kubernetes observations, not PostgreSQL or mTLS.
use super::*;
use crate::{
    history::{CursorSigner, HistoryQuery},
    resource_accounting::ResourceAccountingQuery,
};

#[derive(Clone, Copy, Debug)]
enum Change {
    Grant(&'static str),
    Template,
    Policy,
    SafeMode,
    Expire(DateTime<Utc>),
}

async fn settle_after_wait(
    f: &FixtureRuntime,
    claim: &Claim,
    id: Uuid,
    cleanup: &VerifiedPodCleanup,
    change: Change,
) -> anyhow::Result<Result<TerminationCompletion, ApiError>> {
    let mut holder = f.f.owner_transaction().await?;
    let pid: i32 = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM event_stream_heads WHERE tenant_id=$1 AND project_id=$2 FOR UPDATE",
    )
    .bind(f.f.actor.tenant_id)
    .bind(f.launch.project_id)
    .fetch_one(&mut *holder)
    .await?;
    let release = async {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename=current_user AND $1=ANY(pg_blocking_pids(pid)))",
                )
                .bind(pid)
                .fetch_one(&f.engine.database.pool)
                .await?;
                if waiting {
                    return Ok::<_, sqlx::Error>(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await??;
        let changed = match change {
            Change::Grant(action) => sqlx::query(
                "UPDATE grants SET enabled=false WHERE tenant_id=$1 AND principal_id=$2 AND action=$3 AND enabled",
            )
            .bind(f.f.actor.tenant_id).bind(f.f.actor.principal_id).bind(action).execute(&mut *holder).await?,
            Change::Template => sqlx::query(
                "UPDATE template_versions SET status='REVOKED' WHERE tenant_id=$1 AND id=$2",
            ).bind(f.f.actor.tenant_id).bind(f.f.request.template_version_id).execute(&mut *holder).await?,
            Change::Policy => sqlx::query(
                "UPDATE security_policy_versions SET status='REVOKED' WHERE tenant_id=$1 AND id=$2",
            ).bind(f.f.actor.tenant_id).bind(f.f.request.security_profile_id).execute(&mut *holder).await?,
            Change::SafeMode => sqlx::query(
                "UPDATE platform_configuration SET safe_mode=true WHERE singleton AND NOT safe_mode",
            ).execute(&mut *holder).await?,
            Change::Expire(at) => {
                let before:bool = sqlx::query_scalar("SELECT clock_timestamp()<$1").bind(at).fetch_one(&mut *holder).await?;
                ensure!(before, "did not reach contention before deadline");
                sqlx::query("SELECT pg_sleep_until($1)").bind(at).execute(&mut *holder).await?
            }
        };
        ensure!(changed.rows_affected() == 1, "failed to inject {change:?}");
        holder.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    let (outcome, released) = tokio::join!(
        Box::pin(
            f.engine
                .database
                .complete_termination(&f.engine, claim, id, cleanup)
        ),
        release
    );
    released?;
    if matches!(change, Change::SafeMode) {
        sqlx::query("UPDATE platform_configuration SET safe_mode=false WHERE singleton")
            .execute(&f.f.owner)
            .await?;
    }
    Ok(outcome)
}

async fn history_access(f: &FixtureRuntime) -> anyhow::Result<()> {
    let mut tx = f.f.owner_transaction().await?;
    for action in ["audit:read", "events:read"] {
        sqlx::query(
            "INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,$4)",
        )
        .bind(f.f.actor.tenant_id)
        .bind(f.launch.project_id)
        .bind(f.f.actor.principal_id)
        .bind(action)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn verify_settlement(f: &FixtureRuntime, claim: &Claim, settled: bool) -> anyhow::Result<()> {
    let db = &f.f.database;
    let actor = &f.f.actor;
    let instance = db
        .get_instance(actor, f.launch.instance_id)
        .await
        .map_err(api_failure)?;
    let op = db
        .get_operation(actor, claim.operation_id)
        .await
        .map_err(api_failure)?;
    let signer =
        CursorSigner::from_json(include_str!("../tests/fixtures/history/cursor-keys.json"))?;
    let accounting = db
        .resource_accounting(
            actor,
            instance.id,
            &ResourceAccountingQuery {
                launch_id: None,
                limit: Some(32),
                cursor: None,
            },
            &signer,
        )
        .await
        .map_err(api_failure)?;
    let query = HistoryQuery {
        project_id: f.launch.project_id,
        instance_id: Some(instance.id),
        limit: Some(32),
        cursor: None,
    };
    let events = db
        .list_events(actor, &query, &signer)
        .await
        .map_err(api_failure)?;
    let audit = db
        .list_audit_records(actor, &query, &signer)
        .await
        .map_err(api_failure)?;
    ensure!(events.next_cursor.is_none() && audit.next_cursor.is_none());
    let count = usize::from(settled);
    assert_eq!(
        events
            .items
            .iter()
            .filter(|r| r.event_type == "instance.terminated" && r.operation_id == Some(op.id))
            .count(),
        count
    );
    assert_eq!(
        audit
            .items
            .iter()
            .filter(|r| r.action == "runtime:termination" && r.operation_id == Some(op.id))
            .count(),
        count
    );
    assert_eq!(instance.runtime_generation, f.launch.generation);
    assert_eq!(accounting.selected_launch_id, f.launch.launch_id);
    assert!(accounting.receipts.next_cursor.is_none());
    let released: Vec<_> = accounting
        .receipts
        .items
        .iter()
        .filter(|r| r.status == "RELEASED")
        .collect();
    assert_eq!(released.len(), 4 * count);
    assert!(
        released
            .iter()
            .all(|r| r.launch_id == Some(f.launch.launch_id) && r.purpose == "ORDINARY_COMPUTE")
    );
    if settled {
        assert_eq!(instance.observed_state, "STOPPED");
        assert_eq!(instance.desired_state, "STOPPED");
        assert_eq!(instance.active_operation_id, None);
        if op.kind == "RESTART" {
            assert_eq!(op.status, "FAILED");
            assert_eq!(op.stage, "RESTART_REAUTHORIZATION_FAILED");
        } else {
            assert_eq!(op.status, "SUCCEEDED");
        }
    } else {
        assert_eq!(instance.active_operation_id, Some(op.id));
        assert_eq!(op.status, "RUNNING");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "Requires PostgreSQL, dedicated termination role and loopback mTLS"]
async fn restart_revoked_during_event_wait_only_settles_the_old_launch() -> anyhow::Result<()> {
    let _serial = test_support_db::serial().await;
    for fault in [
        Some(Change::Grant("instances:restart")),
        Some(Change::Grant("instances:hard_stop")),
        Some(Change::Template),
        Some(Change::Policy),
        Some(Change::SafeMode),
        None,
    ] {
        let f = FixtureRuntime::new(true).await?;
        f.running().await?;
        history_access(&f).await?;
        let claim = f.accept(InstanceAction::Restart).await?;
        let (proof, id) = f.proof(&claim).await?;
        let (runtime, _) = cleanup_runtime(&f.launch, false);
        let cleanup = runtime.cleanup(&proof).await?.context("cleanup")?;
        let change = if let Some(value) = fault {
            value
        } else {
            let mut tx = f.f.owner_transaction().await?;
            let at=sqlx::query_scalar("UPDATE instances SET compute_lease_expires_at=clock_timestamp()+interval '1500 milliseconds' WHERE tenant_id=$1 AND id=$2 RETURNING compute_lease_expires_at")
                .bind(f.f.actor.tenant_id).bind(f.launch.instance_id).fetch_one(&mut *tx).await?;
            tx.commit().await?;
            Change::Expire(at)
        };
        let completion = settle_after_wait(&f, &claim, id, &cleanup, change)
            .await?
            .map_err(api_failure)?;
        ensure!(
            completion == TerminationCompletion::RestartBlocked,
            "revoked restart became {completion:?} after {change:?}"
        );
        verify_settlement(&f, &claim, true).await?;
        f.guard.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "Requires PostgreSQL, dedicated termination role and loopback mTLS"]
async fn challenge_expiry_during_event_wait_requires_new_proof_before_release() -> anyhow::Result<()>
{
    let _serial = test_support_db::serial().await;
    let f = FixtureRuntime::new(true).await?;
    f.running().await?;
    history_access(&f).await?;
    let claim = f.accept(InstanceAction::Stop).await?;
    let mut tx = f.f.owner_transaction().await?;
    // The challenge is bounded by this short lease. A normal worker heartbeat
    // after recording the proof must not move the challenge's own deadline.
    let at=sqlx::query_scalar("UPDATE operations SET lease_until=clock_timestamp()+interval '2 seconds' WHERE tenant_id=$1 AND id=$2 RETURNING lease_until")
        .bind(f.f.actor.tenant_id).bind(claim.operation_id).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    let (proof, id) = f.proof(&claim).await?;
    ensure!(f.engine.heartbeat(&claim).await.map_err(api_failure)?);
    let (runtime, _) = cleanup_runtime(&f.launch, false);
    let cleanup = runtime.cleanup(&proof).await?.context("cleanup")?;
    let result = settle_after_wait(&f, &claim, id, &cleanup, Change::Expire(at)).await?;
    ensure!(
        matches!(&result,Err(e) if e.code=="TERMINATION_CHALLENGE_STALE"),
        "expired challenge allowed release: {result:?}"
    );
    verify_settlement(&f, &claim, false).await?;
    let (fresh, new_id) = f.proof(&claim).await?;
    assert_ne!(id, new_id);
    let (runtime, _) = cleanup_runtime(&f.launch, false);
    let renewed = runtime.cleanup(&fresh).await?.context("fresh cleanup")?;
    assert_eq!(
        f.engine
            .database
            .complete_termination(&f.engine, &claim, new_id, &renewed)
            .await
            .map_err(api_failure)?,
        TerminationCompletion::Stopped
    );
    verify_settlement(&f, &claim, true).await?;
    f.guard.shutdown().await?;
    Ok(())
}
