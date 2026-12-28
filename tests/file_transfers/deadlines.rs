//! Signed lifecycle requests and the real expiry scanner share a project
//! event row. Observe actual contention before crossing a database deadline.

use super::{Service, allow_execution, execute, hold_events, lifecycle, support, wait_for_writer};
use anyhow::{Context, ensure};
use chrono::{DateTime, Utc};
use reqwest::{Method, RequestBuilder};
use serde_json::{Value, json};
use std::time::Duration;

async fn release_after_expiry(
    service: &Service,
    mut head: sqlx::Transaction<'_, sqlx::Postgres>,
    pid: i32,
    expiry: DateTime<Utc>,
) -> anyhow::Result<()> {
    wait_for_writer(service, pid).await?;
    let live: bool = sqlx::query_scalar("SELECT clock_timestamp()<$1")
        .bind(expiry)
        .fetch_one(&mut *head)
        .await?;
    ensure!(live, "request never blocked on events before expiry");
    sqlx::query("SELECT pg_sleep_until($1)")
        .bind(expiry)
        .execute(&mut *head)
        .await?;
    head.commit().await?;
    Ok(())
}

async fn read_instance(service: &Service) -> anyhow::Result<Value> {
    Ok(service
        .request(
            Method::GET,
            &format!("/v1/instances/{}", service.ready.instance.id),
        )
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

// The owner only sets the deadline and holds the existing event row. The
// signed API request must reach that row before its original lease expires.
async fn wait_across_expiry(
    service: &Service,
    request: RequestBuilder,
) -> anyhow::Result<reqwest::Response> {
    let f = &service.ready.f;
    let (head, pid) = hold_events(service).await?;
    let mut setup = f.owner_transaction().await?;
    let expiry: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE instances SET compute_lease_expires_at=clock_timestamp()+interval '1200 milliseconds'
         WHERE tenant_id=$1 AND id=$2 RETURNING compute_lease_expires_at",
    )
    .bind(f.actor.tenant_id)
    .bind(service.ready.instance.id)
    .fetch_one(&mut *setup)
    .await?;
    setup.commit().await?;
    let release = release_after_expiry(service, head, pid, expiry);
    let (reply, released) = tokio::join!(request.send(), release);
    released?;
    Ok(reply?)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and signed HTTP"]
async fn renewal_that_waits_for_events_cannot_extend_an_expired_lease() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    let instance = &service.ready.instance;
    let payload =
        json!({"expires_at":instance.compute_lease_expires_at+chrono::Duration::minutes(1)});
    let renew = || lifecycle(&service, "renew", &payload);
    let reply = wait_across_expiry(&service, renew()).await?;
    assert_eq!(reply.status(), 409);
    assert_eq!(
        reply.json::<Value>().await?["code"],
        "COMPUTE_LEASE_EXPIRED"
    );
    let f = &service.ready.f;
    let stop = f
        .database
        .accept_due_stop(f.actor.tenant_id, instance.id)
        .await
        .map_err(support::api_failure)?
        .context("expiry must still initiate a safety stop")?;
    let current = read_instance(&service).await?;
    assert_eq!(
        current["compute_lease_version"],
        instance.compute_lease_version
    );
    assert_eq!(current["stop_reason"], "LEASE_EXPIRED");
    assert_eq!(current["active_operation_id"], json!(stop));
    assert_eq!(current["spec_version"], instance.spec_version + 1);
    assert_eq!(renew().send().await?.status(), 412);
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and signed HTTP"]
async fn restart_cannot_outlive_the_lease_it_preserves() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    let instance = &service.ready.instance;
    let restart = || lifecycle(&service, "restart", &json!({}));
    let reply = wait_across_expiry(&service, restart()).await?;
    assert_eq!(reply.status(), 409);
    assert_eq!(
        reply.json::<Value>().await?["code"],
        "COMPUTE_LEASE_EXPIRED"
    );
    // The same resource version remains usable for a safe stop. A late
    // restart must not have taken ownership or published a success receipt.
    let stopped = lifecycle(&service, "stop", &json!({})).send().await?;
    assert_eq!(stopped.status(), 202);
    let receipt = stopped.json::<Value>().await?;
    assert_eq!(receipt["operation"]["kind"], "STOP");
    assert_eq!(
        receipt["resource"]["runtime_generation"],
        instance.runtime_generation
    );
    assert_eq!(
        receipt["resource"]["compute_lease_id"],
        json!(instance.compute_lease_id)
    );
    assert_eq!(restart().send().await?.status(), 412);
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and signed HTTP"]
async fn execution_expired_during_acceptance_never_reserves_a_slot() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    allow_execution(&service).await?;
    let version = service.ready.instance.spec_version;
    let (mut head, pid) = hold_events(&service).await?;
    let release = async {
        wait_for_writer(&service, pid).await?;
        // Start the one-second wait only after the execution's own clock started.
        sqlx::query("SELECT pg_sleep_for(interval '1 second')")
            .execute(&mut *head)
            .await?;
        head.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    let (reply, released) = tokio::join!(execute(&service, version, 1).send(), release);
    released?;
    let reply = reply?;
    assert_eq!(reply.status(), 409);
    assert_eq!(
        reply.json::<Value>().await?["code"],
        "EXECUTION_DEADLINE_EXPIRED"
    );
    assert_eq!(service.ready.budget("EXECUTIONS").await?, [0, 0]);
    // Original version and key remain free for a fresh request with a usable budget.
    assert_eq!(execute(&service, version, 60).send().await?.status(), 202);
    assert_eq!(service.ready.budget("EXECUTIONS").await?, [1, 1]);
    Ok(())
}

async fn enable_due_idle_stop(
    service: &Service,
) -> anyhow::Result<(
    sandbox_platform::db::Database,
    reqwest::header::HeaderValue,
    DateTime<Utc>,
)> {
    let worker =
        sandbox_platform::db::Database::connect(&std::env::var("TEST_WORKER_DATABASE_URL")?, 4)
            .await?;
    worker.verify_runtime_role().await?;
    let f = &service.ready.f;
    let tenant = f.actor.tenant_id;
    let instance = &service.ready.instance;
    let id = instance.id;
    let path = format!("/v1/instances/{id}");
    let policy = format!("{path}/idle-policy");
    let mut setup = f.owner_transaction().await?;
    sqlx::query("INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES ($1,$2,$3,'automations:write')")
        .bind(tenant).bind(instance.project_id).bind(f.actor.principal_id).execute(&mut *setup).await?;
    let expiry: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE instances SET idle_since=clock_timestamp(),
            compute_lease_expires_at=clock_timestamp()+interval '2600 milliseconds'
         WHERE tenant_id=$1 AND id=$2 RETURNING compute_lease_expires_at",
    )
    .bind(tenant)
    .bind(id)
    .fetch_one(&mut *setup)
    .await?;
    setup.commit().await?;
    let enabled = service.request(Method::PUT, &policy)
        .header("if-match",format!("\"{}\"",instance.spec_version))
        .header("idempotency-key","enable-idle-before-delete")
        .json(&json!({"action":"ENABLE","timeout_seconds":1,"confirm_task_vm_stop":true,"delegation_expires_at":expiry}))
        .send().await?.error_for_status()?;
    let etag = enabled.headers()["x-instance-etag"].clone();
    let snapshot = || async {
        service
            .request(Method::GET, &policy)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await
    };
    let idle_deadline: DateTime<Utc> =
        serde_json::from_value(snapshot().await?["idle_deadline"].clone())?;
    sqlx::query("SELECT pg_sleep_until($1)")
        .bind(idle_deadline)
        .execute(&f.owner)
        .await?;
    assert_eq!(snapshot().await?["due_stop_reason"], "IDLE");
    assert!(
        worker
            .due_instances()
            .await
            .map_err(support::api_failure)?
            .contains(&(tenant, id))
    );

    Ok((worker, etag, expiry))
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL, worker role and signed HTTP"]
async fn accepted_delete_fences_an_idle_scan_and_renewal_across_expiry() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    let (worker, etag, expiry) = enable_due_idle_stop(&service).await?;
    let f = &service.ready.f;
    let tenant = f.actor.tenant_id;
    let instance = &service.ready.instance;
    let id = instance.id;
    let path = format!("/v1/instances/{id}");
    let cpu = service.ready.budget("CPU_MILLIS").await?;
    let delete = || {
        service
            .request(Method::DELETE, &path)
            .header("if-match", etag.clone())
            .header("idempotency-key", "delete-wins")
    };
    let renew = service
        .request(Method::POST, &format!("{path}/actions/renew"))
        .header("if-match", etag.clone())
        .header("idempotency-key", "late-renew")
        .json(&json!({"expires_at":instance.compute_lease_expires_at}));
    let (mut head, pid) = hold_events(&service).await?;
    let deleting = tokio::spawn(delete().send());
    wait_for_writer(&service, pid).await?;
    // DELETE owns the workspace and instance. Confirm both contenders are
    // waiting in this isolated database before allowing the old lease to expire.
    let release = async {
        loop {
            let (live, waiting): (bool, i64) = sqlx::query_as(
                "SELECT clock_timestamp()<$1, count(*) FROM pg_stat_activity
                 WHERE datname=current_database() AND cardinality(pg_blocking_pids(pid))>0",
            )
            .bind(expiry)
            .fetch_one(&f.owner)
            .await?;
            ensure!(live, "delete, idle and renew did not overlap before expiry");
            if waiting >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        sqlx::query("SELECT pg_sleep_until($1)")
            .bind(expiry)
            .execute(&mut *head)
            .await?;
        head.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    let (scan, delayed, released) =
        tokio::join!(worker.accept_due_stop(tenant, id), renew.send(), release);
    released?;
    let receipt = deleting.await??;
    assert_eq!(receipt.status(), 202);
    let accepted = receipt.json::<Value>().await?;
    assert_eq!(accepted["operation"]["kind"], "DELETE");
    assert_eq!(delayed?.status(), 412);
    assert!(scan.map_err(support::api_failure)?.is_none());
    assert_eq!(
        delete()
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?,
        accepted
    );
    let current = read_instance(&service).await?;
    assert_eq!(current["desired_state"], "DELETED");
    assert_eq!(current["active_operation_id"], accepted["operation"]["id"]);
    assert_eq!(
        current["compute_lease_version"],
        instance.compute_lease_version
    );
    assert_eq!(service.ready.budget("CPU_MILLIS").await?, cpu);
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL, worker role and signed HTTP"]
async fn expired_idle_decision_yields_to_one_system_stop() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    let (worker, etag, expiry) = enable_due_idle_stop(&service).await?;
    let tenant = service.ready.f.actor.tenant_id;
    let id = service.ready.instance.id;
    let path = format!("/v1/instances/{id}");
    let (head, pid) = hold_events(&service).await?;
    let cpu = service.ready.budget("CPU_MILLIS").await?;
    let release = release_after_expiry(&service, head, pid, expiry);
    let (idle, released) = tokio::join!(worker.accept_due_stop(tenant, id), release);
    released?;
    assert!(idle.map_err(support::api_failure)?.is_none());
    let after = service
        .request(Method::GET, &path)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(after.headers()["etag"], etag);
    let stop = worker
        .accept_due_stop(tenant, id)
        .await
        .map_err(support::api_failure)?
        .context("expired idle delegation must not suppress system expiry")?;
    assert!(
        worker
            .accept_due_stop(tenant, id)
            .await
            .map_err(support::api_failure)?
            .is_none()
    );
    let late = service
        .request(Method::DELETE, &path)
        .header("if-match", etag)
        .header("idempotency-key", "delete-after-expiry")
        .send()
        .await?;
    assert_eq!(late.status(), 412);
    let current = read_instance(&service).await?;
    assert_eq!(current["active_operation_id"], json!(stop));
    assert_eq!(current["stop_reason"], "LEASE_EXPIRED");
    assert_eq!(service.ready.budget("CPU_MILLIS").await?, cpu);
    Ok(())
}
