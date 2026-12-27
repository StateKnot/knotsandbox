use crate::{
    auth::{ScopeProfile, VerifiedIdentity},
    db::Actor,
    model::{CreateExecution, ExecutionTimeoutPolicy},
    termination_ledger::tests::FixtureRuntime,
    test_support_db::{api_failure, serial},
};
use anyhow::Context;
use chrono::Utc;
use uuid::Uuid;

async fn ready() -> anyhow::Result<(FixtureRuntime, Actor, i64)> {
    let f = FixtureRuntime::new(true).await?;
    f.running().await?;
    f.f.bind_client_id("terminal-client").await?;
    let mut actor = f.f.actor.clone();
    actor.authorization = Some(VerifiedIdentity {
        issuer: "https://issuer.example.test".into(),
        subject: actor.principal_id.to_string(),
        client_id: Some("terminal-client".into()),
        scope_profile: ScopeProfile::ActionScopes,
        scopes: vec![
            "sessions:create".into(),
            "instances:hard_stop".into(),
            "executions:create".into(),
            "instances:read".into(),
            "files:write".into(),
        ],
        expires_at: Utc::now().timestamp() + 120,
    });
    let mut tx = f.f.owner_transaction().await?;
    for action in [
        "sessions:create",
        "executions:create",
        "files:write",
        "events:read",
        "audit:read",
    ] {
        sqlx::query(
            "INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,$4)",
        )
        .bind(actor.tenant_id)
        .bind(f.launch.project_id)
        .bind(actor.principal_id)
        .bind(action)
        .execute(&mut *tx)
        .await?;
    }
    let version=sqlx::query_scalar("UPDATE instances SET ready_generation=runtime_generation,ready_launch_id=launch_id,ready_pod_uid=pod_uid,ready_cluster_epoch=cluster_epoch,ready_observed_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 RETURNING spec_version")
        .bind(actor.tenant_id).bind(f.launch.instance_id).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok((f, actor, version))
}

#[tokio::test]
#[ignore = "Requires dedicated loopback PostgreSQL/TLS roles and mTLS termination fixture"]
async fn ticket_is_single_use_and_excludes_execution() -> anyhow::Result<()> {
    let _guard = serial().await;
    let (f, actor, version) = ready().await?;
    let db = &f.f.database;
    let id = f.launch.instance_id;
    let ticket = db
        .issue_terminal_ticket(&actor, id, version, 60)
        .await
        .map_err(api_failure)?;
    let before = db.get_instance(&actor, id).await.map_err(api_failure)?;
    assert!(!before.slot_held);
    let consume = || db.redeem_terminal_ticket(&actor, id, ticket.session_id, ticket.secret());
    let (one, two) = tokio::join!(consume(), consume());
    let lease = match (one, two) {
        (Ok(winner), Err(_)) | (Err(_), Ok(winner)) => winner,
        _ => anyhow::bail!("exactly one redemption should win"),
    };
    assert_eq!(lease.session_id(), ticket.session_id);
    let after = db.get_instance(&actor, id).await.map_err(api_failure)?;
    assert!(after.slot_held && after.spec_version == version + 1);
    let command = CreateExecution {
        argv: vec!["/usr/bin/true".into()],
        public_env: Default::default(),
        cwd: "/workspace".into(),
        timeout_seconds: 15,
        on_timeout: ExecutionTimeoutPolicy::HardStopInstance,
        output_limit_bytes: 1024,
        client_reference: None,
    };
    let error = db
        .create_execution(
            &actor,
            id,
            &command,
            &Uuid::new_v4().to_string(),
            after.spec_version,
        )
        .await
        .err()
        .context("terminal still owns slot")?;
    assert_eq!(error.code, "INSTANCE_BUSY");
    use crate::file_transfer::{CreateFileTransfer, path::RelativeFilePath};
    let request = CreateFileTransfer::Upload {
        path: RelativeFilePath::new("input/data.bin".into())?,
        byte_length: 3,
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
        replace: false,
        timeout_seconds: 60,
    };
    let error = db
        .create_file_transfer(
            &actor,
            id,
            &request,
            &Uuid::new_v4().to_string(),
            after.spec_version,
            4096,
        )
        .await
        .err()
        .context("terminal excludes uploads")?;
    assert_eq!(error.code, "INSTANCE_BUSY");
    Ok(())
}

#[tokio::test]
#[ignore = "Requires dedicated loopback PostgreSQL/TLS roles and mTLS termination fixture"]
async fn lost_terminal_cannot_release_before_verified_cleanup_or_settle_twice() -> anyhow::Result<()>
{
    use crate::{
        domain::InstanceAction,
        termination_ledger::{TerminationCompletion, tests::cleanup_runtime},
    };
    let _guard = serial().await;
    let (f, actor, version) = ready().await?;
    let db = &f.f.database;
    let id = f.launch.instance_id;
    let ticket = db
        .issue_terminal_ticket(&actor, id, version, 60)
        .await
        .map_err(api_failure)?;
    let mut lease = db
        .redeem_terminal_ticket(&actor, id, ticket.session_id, ticket.secret())
        .await
        .map_err(api_failure)?;
    let attempt = lease.take_attempt().context("single dispatch")?;
    assert!(lease.take_attempt().is_none());
    drop(attempt);
    drop(lease);
    assert!(
        db.get_instance(&actor, id)
            .await
            .map_err(api_failure)?
            .slot_held
    );
    let claim = f.accept(InstanceAction::Stop).await?;
    let (proof, proof_id) = f.proof(&claim).await?;
    let (pending, _) = cleanup_runtime(&f.launch, true);
    assert!(pending.cleanup(&proof).await?.is_none());
    assert!(
        db.get_instance(&actor, id)
            .await
            .map_err(api_failure)?
            .slot_held
    );
    assert_eq!(f.pending_dimension("CPU_MILLIS").await?, 2000);
    let (runtime, _) = cleanup_runtime(&f.launch, false);
    let cleanup = runtime
        .cleanup(&proof)
        .await?
        .context("verified volume cleanup")?;
    let settle = || {
        f.engine
            .database
            .complete_termination(&f.engine, &claim, proof_id, &cleanup)
    };
    let (left, right) = tokio::join!(settle(), settle());
    assert_eq!(
        [&left, &right]
            .iter()
            .filter(|r| matches!(r, Ok(TerminationCompletion::Stopped)))
            .count(),
        1,
        "{left:?} {right:?}"
    );
    assert_ne!(left.is_err(), right.is_err());
    let stopped = db.get_instance(&actor, id).await.map_err(api_failure)?;
    assert!(!stopped.slot_held);
    assert_eq!(stopped.observed_state, "STOPPED");
    assert_eq!(f.pending_dimension("CPU_MILLIS").await?, 0);
    assert_eq!(f.pending_dimension("WORKSPACE_GIB").await?, 40);
    use crate::history::{CursorSigner, HistoryQuery};
    let signer =
        CursorSigner::from_json(include_str!("../tests/fixtures/history/cursor-keys.json"))?;
    let q = HistoryQuery {
        project_id: f.launch.project_id,
        instance_id: Some(id),
        limit: Some(100),
        cursor: None,
    };
    let records = db
        .list_audit_records(&f.f.actor, &q, &signer)
        .await
        .map_err(api_failure)?;
    let events = db
        .list_events(&f.f.actor, &q, &signer)
        .await
        .map_err(api_failure)?;
    use crate::event_stream::{EventStreamQuery, Replay};
    let stream = EventStreamQuery {
        project_id: q.project_id,
        instance_id: q.instance_id,
        replay: Replay::All,
    };
    let position = db
        .open_event_stream(&f.f.actor, &stream, None, &signer)
        .await
        .map_err(api_failure)?;
    let batch = db
        .read_event_batch(&f.f.actor, &stream, &position)
        .await
        .map_err(api_failure)?;
    for kind in [
        "terminal.ticket_issued",
        "terminal.redeemed",
        "terminal.vm_terminated",
    ] {
        let audits: Vec<_> = records
            .items
            .iter()
            .filter(|r| r.resource_id == Some(ticket.session_id) && r.action == kind)
            .collect();
        let domain: Vec<_> = events
            .items
            .iter()
            .filter(|r| r.aggregate_id == ticket.session_id && r.event_type == kind)
            .collect();
        assert_eq!(
            (audits.len(), domain.len()),
            (1, 1),
            "instance timeline missing {kind}"
        );
        assert_eq!(audits[0].request_id, domain[0].request_id);
        assert_eq!(
            batch
                .iter()
                .filter_map(|e| e.event.as_ref())
                .filter(|e| e.id == domain[0].id)
                .count(),
            1,
            "stream replay missing {kind}"
        );
        if kind == "terminal.vm_terminated" {
            assert_eq!(audits[0].operation_id, Some(claim.operation_id));
            assert_eq!(domain[0].operation_id, Some(claim.operation_id));
        }
    }
    assert!(
        db.redeem_terminal_ticket(&actor, id, ticket.session_id, ticket.secret())
            .await
            .is_err()
    );
    Ok(())
}

async fn worker() -> anyhow::Result<crate::db::Database> {
    let connections = crate::test_support_db::Fixture::prepare_verified_connections().await?;
    sqlx::raw_sql(include_str!("../scripts/sql/worker-role.sql"))
        .execute(&connections.owner())
        .await?;
    connections
        .runtime("TEST_WORKER_DATABASE_URL", "sandbox_worker", 3)
        .await?
        .database_for("sandbox_worker")
}

#[tokio::test]
#[ignore = "Requires disposable PostgreSQL/TLS with worker and termination roles"]
async fn orphaned_terminal_uses_worker_timer_and_keeps_its_slot_during_stop() -> anyhow::Result<()>
{
    let _guard = serial().await;
    let scanner = worker().await?;
    let (f, actor, version) = ready().await?;
    let db = &f.f.database;
    let id = f.launch.instance_id;
    let tenant = actor.tenant_id;
    let ticket = db
        .issue_terminal_ticket(&actor, id, version, 3)
        .await
        .map_err(api_failure)?;
    let lease = db
        .redeem_terminal_ticket(&actor, id, ticket.session_id, ticket.secret())
        .await
        .map_err(api_failure)?;
    drop(lease);
    assert!(
        scanner
            .accept_due_stop(tenant, id)
            .await
            .map_err(api_failure)?
            .is_none()
    );
    tokio::time::sleep(std::time::Duration::from_millis(3100)).await;
    assert!(
        scanner
            .due_instances()
            .await
            .map_err(api_failure)?
            .contains(&(tenant, id)),
        "expired terminal must wake the instance timer"
    );
    let stop = || scanner.accept_due_stop(tenant, id);
    let (a, b) = tokio::join!(stop(), stop());
    let ops: Vec<_> = [a.map_err(api_failure)?, b.map_err(api_failure)?]
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(ops.len(), 1);
    let pending = db.get_instance(&actor, id).await.map_err(api_failure)?;
    assert_eq!(pending.active_operation_id, Some(ops[0]));
    assert_eq!(pending.stop_reason.as_deref(), Some("SECURITY"));
    assert!(pending.slot_held);
    assert_eq!(f.pending_dimension("CPU_MILLIS").await?, 2000);
    Ok(())
}

#[tokio::test]
#[ignore = "Requires disposable PostgreSQL/TLS with worker and termination roles"]
async fn revoked_terminal_cannot_resume_and_disconnect_wakes_safety_stop() -> anyhow::Result<()> {
    let _guard = serial().await;
    let scanner = worker().await?;
    let (f, actor, version) = ready().await?;
    let db = &f.f.database;
    let id = f.launch.instance_id;
    let tenant = actor.tenant_id;
    let ticket = db
        .issue_terminal_ticket(&actor, id, version, 60)
        .await
        .map_err(api_failure)?;
    let lease = db
        .redeem_terminal_ticket(&actor, id, ticket.session_id, ticket.secret())
        .await
        .map_err(api_failure)?;
    let until = db.heartbeat_terminal(&lease).await.map_err(api_failure)?;
    assert!(until < ticket.expires_at && until > Utc::now());
    let mut tx = f.f.owner_transaction().await?;
    for enabled in [false, true] {
        sqlx::query("UPDATE grants SET enabled=$3,version=version+1 WHERE tenant_id=$1 AND principal_id=$2 AND action='sessions:create'")
            .bind(tenant).bind(actor.principal_id).bind(enabled).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    assert!(db.heartbeat_terminal(&lease).await.is_err());
    let (a, b) = tokio::join!(db.interrupt_terminal(&lease), db.interrupt_terminal(&lease));
    assert_ne!(a.map_err(api_failure)?, b.map_err(api_failure)?);
    assert!(db.heartbeat_terminal(&lease).await.is_err());
    assert!(
        scanner
            .due_instances()
            .await
            .map_err(api_failure)?
            .contains(&(tenant, id))
    );
    assert!(
        scanner
            .accept_due_stop(tenant, id)
            .await
            .map_err(api_failure)?
            .is_some()
    );
    assert!(
        db.get_instance(&actor, id)
            .await
            .map_err(api_failure)?
            .slot_held
    );
    Ok(())
}

#[tokio::test]
#[ignore = "Requires disposable PostgreSQL with real event head locks and concurrent TLS sessions"]
async fn grant_revision_during_redemption_rolls_back_the_activity() -> anyhow::Result<()> {
    use std::time::Duration;
    let _guard = serial().await;
    let (f, actor, version) = ready().await?;
    let db = &f.f.database;
    let id = f.launch.instance_id;
    let ticket = db
        .issue_terminal_ticket(&actor, id, version, 60)
        .await
        .map_err(api_failure)?;
    let mut other = actor.clone();
    other
        .authorization
        .as_mut()
        .context("fixture must supply a scoped identity")?
        .scopes
        .retain(|s| s != "instances:hard_stop");
    assert!(
        db.redeem_terminal_ticket(&other, id, ticket.session_id, ticket.secret())
            .await
            .is_err()
    );
    let mut other = actor.clone();
    other.tenant_id = Uuid::new_v4();
    assert!(
        db.redeem_terminal_ticket(&other, id, ticket.session_id, ticket.secret())
            .await
            .is_err()
    );
    let wrong = crate::bff_crypto::random_token()?;
    assert!(
        db.redeem_terminal_ticket(&actor, id, ticket.session_id, &format!("kst1.{wrong}"))
            .await
            .is_err()
    );
    let mut blocker = f.f.owner_transaction().await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await?;
    sqlx::query(
        "SELECT project_id FROM event_stream_heads WHERE tenant_id=$1 AND project_id=$2 FOR UPDATE",
    )
    .bind(actor.tenant_id)
    .bind(f.launch.project_id)
    .fetch_one(&mut *blocker)
    .await?;
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(2),async {
            loop {
                let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))")
                    .bind(pid).fetch_one(&f.f.owner).await?;
                if waiting {break;}
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<_,anyhow::Error>(())
        }).await??;
        sqlx::query("UPDATE grants SET enabled=false WHERE tenant_id=$1 AND principal_id=$2 AND action='sessions:create'")
            .bind(actor.tenant_id).bind(actor.principal_id).execute(&mut *blocker).await?;
        blocker.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    let (redeemed, revoked) = tokio::join!(
        db.redeem_terminal_ticket(&actor, id, ticket.session_id, ticket.secret()),
        revoke
    );
    revoked?;
    assert!(redeemed.is_err());
    let mut tx = f.f.owner_transaction().await?;
    sqlx::query("UPDATE grants SET enabled=true WHERE tenant_id=$1 AND principal_id=$2 AND action='sessions:create'")
        .bind(actor.tenant_id).bind(actor.principal_id).execute(&mut *tx).await?;
    tx.commit().await?;
    assert!(
        db.redeem_terminal_ticket(&actor, id, ticket.session_id, ticket.secret())
            .await
            .is_err()
    );
    let instance = db.get_instance(&actor, id).await.map_err(api_failure)?;
    assert!(!instance.slot_held);
    assert_eq!(instance.spec_version, version);
    let fresh = db
        .issue_terminal_ticket(&actor, id, version, 60)
        .await
        .map_err(api_failure)?;
    db.redeem_terminal_ticket(&actor, id, fresh.session_id, fresh.secret())
        .await
        .map_err(api_failure)?;
    Ok(())
}

#[tokio::test]
#[ignore = "Requires real PostgreSQL time and a dedicated disposable timer worker"]
async fn late_heartbeat_cannot_resurrect_an_abandoned_dispatch() -> anyhow::Result<()> {
    let _guard = serial().await;
    let scanner = worker().await?;
    let (f, actor, version) = ready().await?;
    let db = &f.f.database;
    let id = f.launch.instance_id;
    let tenant = actor.tenant_id;
    let ticket = db
        .issue_terminal_ticket(&actor, id, version, 60)
        .await
        .map_err(api_failure)?;
    let lease = db
        .redeem_terminal_ticket(&actor, id, ticket.session_id, ticket.secret())
        .await
        .map_err(api_failure)?;
    let deadline = db.heartbeat_terminal(&lease).await.map_err(api_failure)?;
    assert!(deadline <= Utc::now() + chrono::Duration::seconds(15));
    tokio::time::sleep(std::time::Duration::from_millis(15100)).await;
    assert!(Utc::now() < ticket.expires_at);
    assert!(db.heartbeat_terminal(&lease).await.is_err());
    assert!(
        scanner
            .due_instances()
            .await
            .map_err(api_failure)?
            .contains(&(tenant, id))
    );
    assert!(
        scanner
            .accept_due_stop(tenant, id)
            .await
            .map_err(api_failure)?
            .is_some()
    );
    assert!(
        db.get_instance(&actor, id)
            .await
            .map_err(api_failure)?
            .slot_held
    );
    Ok(())
}
