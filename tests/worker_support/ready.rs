//! Pause real PostgreSQL writes during Ready, then observe the published
//! state, quota receipts and histories using the application role.
use super::support::{self, Fixture, api_failure};
use super::worker_support::{MockKube, claim, fixture, register_mock_launch, stage, worker};
use anyhow::{Context, ensure};
use sandbox_platform::{
    history::{CursorSigner, HistoryQuery},
    model::Instance,
    resource_accounting::ResourceAccountingQuery,
};
use uuid::Uuid;

#[derive(Debug, Clone, Copy)]
pub(super) enum ReadyFault {
    Compute,
    Worker,
    Grant,
    Template,
    Policy,
    Epoch,
    Node,
    SafeMode,
}

pub(super) async fn delayed_ready(fault: ReadyFault) -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let f = fixture().await?;
    let accepted = f.create("worker-ready-expiry").await.map_err(api_failure)?;
    let instance = &accepted.body.resource;
    let op = accepted.body.operation.id;
    let mock = MockKube::new(&f, instance, op).await?;
    let w = worker(&f, &mock, "ready-expiry").await?;
    for _ in 0..3 {
        stage(&f, &w, op).await?;
    }
    register_mock_launch(&f, op, instance.id).await?;
    let ready = claim(&f, &w, op).await?;

    // Pause either the final quota lock or the outbox insert. The worker
    // must reach a real database wait *before* the selected deadline.
    let mut holder = f.owner_transaction().await?;
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await?;
    let mut setup = f.owner_transaction().await?;
    // Read the two public histories with the same project-scoped reader as
    // the history suite. The worker uses its unchanged non-owner role.
    for action in ["events:read", "audit:read"] {
        sqlx::query(
            "INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,$4)",
        )
        .bind(f.actor.tenant_id)
        .bind(instance.project_id)
        .bind(f.actor.principal_id)
        .bind(action)
        .execute(&mut *setup)
        .await?;
    }
    let epoch: Uuid =
        sqlx::query_scalar("SELECT cluster_epoch FROM platform_configuration WHERE singleton")
            .fetch_one(&mut *setup)
            .await?;
    let temporary_epoch = Uuid::new_v4();
    let deadline: chrono::DateTime<chrono::Utc> = match fault {
        ReadyFault::Compute => {
            sqlx::query("SELECT id FROM quota_accounts WHERE tenant_id=$1 ORDER BY id DESC LIMIT 1 FOR UPDATE")
                .bind(f.actor.tenant_id).fetch_one(&mut *holder).await?;
            sqlx::query_scalar("UPDATE instances SET compute_lease_expires_at=clock_timestamp()+interval '1500 milliseconds' WHERE id=$1 RETURNING compute_lease_expires_at")
                .bind(instance.id).fetch_one(&mut *setup).await?
        }
        _ => {
            sqlx::query("LOCK TABLE domain_events IN SHARE MODE")
                .execute(&mut *holder)
                .await?;
            if matches!(fault, ReadyFault::Worker) {
                sqlx::query_scalar("UPDATE operations SET lease_until=clock_timestamp()+interval '1500 milliseconds' WHERE id=$1 RETURNING lease_until")
                    .bind(op).fetch_one(&mut *setup).await?
            } else {
                sqlx::query_scalar("SELECT clock_timestamp()+interval '1500 milliseconds'")
                    .fetch_one(&mut *setup)
                    .await?
            }
        }
    };
    setup.commit().await?;
    let release = async {
        loop {
            let (waiting, before): (bool, bool) = sqlx::query_as(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename=current_user AND $1=ANY(pg_blocking_pids(pid))),clock_timestamp()<$2",
            ).bind(blocker).bind(deadline).fetch_one(&w.engine.database.pool).await?;
            ensure!(before, "worker did not reach contention before expiry");
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let changed = match fault {
            ReadyFault::Worker | ReadyFault::Compute => sqlx::query("SELECT pg_sleep_until($1)")
                .bind(deadline).execute(&mut *holder).await?,
            ReadyFault::Epoch => sqlx::query("UPDATE platform_configuration SET cluster_epoch=$1 WHERE singleton AND cluster_epoch=$2")
                .bind(temporary_epoch).bind(epoch).execute(&mut *holder).await?,
            ReadyFault::Template => sqlx::query("UPDATE template_versions SET status='REVOKED' WHERE tenant_id=$1 AND id=$2")
                .bind(f.actor.tenant_id).bind(instance.template_version_id).execute(&mut *holder).await?,
            ReadyFault::Grant => sqlx::query("UPDATE grants SET enabled=false WHERE tenant_id=$1 AND principal_id=$2 AND action='instances:create'")
                .bind(f.actor.tenant_id).bind(f.actor.principal_id).execute(&mut *holder).await?,
            ReadyFault::Policy => sqlx::query("UPDATE security_policy_versions SET status='REVOKED' WHERE tenant_id=$1 AND id=$2")
                .bind(f.actor.tenant_id).bind(instance.security_policy_version_id).execute(&mut *holder).await?,
            ReadyFault::Node => sqlx::query("UPDATE runtime_nodes SET enabled=false WHERE id=(SELECT runtime_node_id FROM launch_permits WHERE tenant_id=$1 AND instance_id=$2)")
                .bind(f.actor.tenant_id).bind(instance.id).execute(&mut *holder).await?,
            ReadyFault::SafeMode => sqlx::query("UPDATE platform_configuration SET safe_mode=true WHERE singleton AND NOT safe_mode")
                .execute(&mut *holder).await?,
        };
        ensure!(changed.rows_affected() == 1, "ready fault was not injected");
        holder.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    let (result, released) = tokio::join!(Box::pin(w.reconcile(&ready)), release);
    if matches!(fault, ReadyFault::SafeMode) {
        sqlx::query("UPDATE platform_configuration SET safe_mode=false WHERE singleton")
            .execute(&f.owner)
            .await?;
    }
    if matches!(fault, ReadyFault::Epoch) {
        sqlx::query("UPDATE platform_configuration SET cluster_epoch=$1 WHERE singleton AND cluster_epoch=$2")
            .bind(epoch).bind(temporary_epoch).execute(&f.owner).await?;
    }
    released?;
    let instance_state = f
        .database
        .get_instance(&f.actor, instance.id)
        .await
        .map_err(api_failure)?;
    let operation = f
        .database
        .get_operation(&f.actor, op)
        .await
        .map_err(api_failure)?;
    let (code, failure) = match fault {
        ReadyFault::Grant => ("PERMISSION_DENIED", "revoked authority published Ready"),
        ReadyFault::Epoch => ("CLUSTER_EPOCH_MISMATCH", "stale cluster published Ready"),
        ReadyFault::Template | ReadyFault::Policy => {
            ("APPROVAL_REVOKED", "revoked authority published Ready")
        }
        ReadyFault::Node => (
            "TRUSTED_LAUNCH_REGISTRATION_REQUIRED",
            "revoked authority published Ready",
        ),
        ReadyFault::SafeMode => ("SAFE_MODE", "revoked authority published Ready"),
        ReadyFault::Compute => (
            "COMPUTE_LEASE_EXPIRED",
            "expired compute published Ready after waiting for quota",
        ),
        ReadyFault::Worker => (
            "WORKER_LEASE_LOST",
            "expired worker published Ready after waiting for event",
        ),
    };
    ensure!(
        instance_state.observed_state != "RUNNING" && operation.status != "SUCCEEDED",
        "{failure}"
    );
    assert_eq!(
        result.err().context("stale Ready must fail")?.code,
        code,
        "{fault:?}"
    );
    verify_ready_effects(&f, instance, 0).await?;
    if matches!(fault, ReadyFault::Worker) {
        let replacement = worker(&f, &mock, "ready-takeover").await?;
        stage(&f, &replacement, op).await?;
        ensure!(
            f.database
                .get_operation(&f.actor, op)
                .await
                .map_err(api_failure)?
                .status
                == "SUCCEEDED"
        );
        ensure!(
            f.database
                .get_instance(&f.actor, instance.id)
                .await
                .map_err(api_failure)?
                .observed_state
                == "RUNNING"
        );
        ensure!(mock.posts("Pod")? == 1);
        return verify_ready_effects(&f, instance, 1).await;
    }
    if !matches!(fault, ReadyFault::Compute) {
        return Ok(());
    }
    let stop = w
        .engine
        .database
        .accept_due_stop(f.actor.tenant_id, instance.id)
        .await
        .map_err(api_failure)?
        .context("expired launch must remain eligible for a safety stop")?;
    let cancelled = f
        .database
        .get_operation(&f.actor, op)
        .await
        .map_err(api_failure)?;
    let stopping = f
        .database
        .get_instance(&f.actor, instance.id)
        .await
        .map_err(api_failure)?;
    ensure!(
        cancelled.status == "CANCELLED"
            && stopping.active_operation_id == Some(stop)
            && stopping.stop_reason.as_deref() == Some("LEASE_EXPIRED")
    );
    verify_ready_effects(&f, instance, 0).await
}

async fn verify_ready_effects(
    f: &Fixture,
    instance: &Instance,
    successes: usize,
) -> anyhow::Result<()> {
    let signer = CursorSigner::from_json(include_str!("../fixtures/history/cursor-keys.json"))?;
    let query = HistoryQuery {
        project_id: instance.project_id,
        instance_id: Some(instance.id),
        limit: Some(32),
        cursor: None,
    };
    let events = f
        .database
        .list_events(&f.actor, &query, &signer)
        .await
        .map_err(api_failure)?;
    let audit = f
        .database
        .list_audit_records(&f.actor, &query, &signer)
        .await
        .map_err(api_failure)?;
    ensure!(events.next_cursor.is_none() && audit.next_cursor.is_none());
    ensure!(
        events
            .items
            .iter()
            .filter(|r| r.event_type == "instance.ready")
            .count()
            == successes
    );
    ensure!(
        audit
            .items
            .iter()
            .filter(|r| r.action == "runtime:ready")
            .count()
            == successes
    );
    let accounting = f
        .database
        .resource_accounting(
            &f.actor,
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
    let receipts = accounting.receipts.items;
    ensure!(accounting.receipts.next_cursor.is_none() && receipts.len() == 8 + 8 * successes);
    ensure!(receipts.iter().filter(|r| r.status == "PENDING").count() == 8);
    ensure!(
        receipts
            .iter()
            .filter(|r| r.status == "ALLOCATED" && r.previous_status.as_deref() == Some("PENDING"))
            .count()
            == 8 * successes
    );
    Ok(())
}
