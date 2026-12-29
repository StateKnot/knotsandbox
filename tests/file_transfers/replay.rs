use super::{Ready, SignedApi, checksum, cloud_support, signed_api, support, upload};
use anyhow::{Context, ensure};
use futures_util::future::join_all;
use reqwest::{Client, Method, RequestBuilder};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    time::Duration,
};
use tokio::sync::Barrier;
use uuid::Uuid;

struct Service {
    ready: Ready,
    cloud: cloud_support::Cloud,
    server: SignedApi,
    client: Client,
}

impl Service {
    async fn new() -> anyhow::Result<Self> {
        let ready = Ready::new(4, 4096).await?;
        let cloud = cloud_support::Cloud::new().await?;
        let server = signed_api(&ready.f, &cloud, None).await?;
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            ready,
            cloud,
            server,
            client,
        })
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.server.origin))
            .bearer_auth(&self.server.token)
            .header("x-tenant-id", self.ready.f.actor.tenant_id.to_string())
    }

    fn create(&self) -> RequestBuilder {
        self.request(
            Method::POST,
            &format!("/v1/instances/{}/file-transfers", self.ready.instance.id),
        )
        .header(
            "if-match",
            format!("\"{}\"", self.ready.instance.spec_version),
        )
        .header("idempotency-key", "one-upload")
        .json(&upload(b"abc"))
    }

    fn put(&self, transfer: Uuid) -> RequestBuilder {
        self.request(
            Method::PUT,
            &format!("/v1/file-transfers/{transfer}/content/0"),
        )
        .header("if-match", "\"1\"")
        .header("content-type", "application/octet-stream")
        .header("x-content-sha256", checksum(b"abc"))
        .body("abc")
    }

    fn commit(&self, transfer: Uuid, version: i64, key: &str) -> RequestBuilder {
        self.request(
            Method::POST,
            &format!("/v1/file-transfers/{transfer}/content/commit"),
        )
        .header("if-match", format!("\"{version}\""))
        .header("idempotency-key", key)
        .json(&json!({}))
    }
}

// A single wave on real TCP connections. Distinct server request IDs rule out client-side caching.
async fn hundred(request: RequestBuilder) -> anyhow::Result<Value> {
    const CALLS: usize = 100;
    let start = Barrier::new(CALLS);
    let calls = (0..CALLS).map(|_| async {
        let call = request.try_clone().context("repeatable body")?;
        start.wait().await;
        let response = call.send().await?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body: Value = response.json().await?;
        Ok::<_, anyhow::Error>((status, headers, body))
    });
    let mut outcomes = BTreeMap::new();
    let mut requests = HashSet::new();
    let mut original = None;
    for result in join_all(calls).await {
        let (status, headers, body) = result?;
        let code = body["code"].as_str().unwrap_or_default();
        *outcomes.entry((status, code.to_owned())).or_insert(0_usize) += 1;
        requests.insert(Uuid::parse_str(headers["x-request-id"].to_str()?)?);
        if status == 202 {
            let receipt = (
                headers["location"].clone(),
                headers["etag"].clone(),
                headers.get("content-location").cloned(),
                headers.get("x-instance-etag").cloned(),
                body,
            );
            if let Some(first) = &original {
                ensure!(
                    &receipt == first,
                    "a replay changed the accepted body or headers"
                );
            } else {
                original = Some(receipt);
            }
        }
    }
    assert_eq!(requests.len(), CALLS);
    assert_eq!(outcomes, BTreeMap::from([((202, String::new()), CALLS)]));
    Ok(original.context("no receipt")?.4)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL, signed HTTP and loopback OSS"]
async fn hundred_signed_requests_share_transfer_commit_and_one_object_read() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    let f = &service.ready.f;
    let receipts = f.count("idempotency_keys").await?;
    let operations = f.count("operations").await?;
    let created = hundred(service.create()).await?;
    let id: Uuid = serde_json::from_value(created["resource"]["id"].clone())?;
    assert_eq!(service.put(id).send().await?.status(), 200);
    let frozen = hundred(service.commit(id, 1, "one-commit")).await?;
    assert_eq!(frozen["resource"]["content_status"], "FROZEN");
    assert_eq!(frozen["resource"]["id"], created["resource"]["id"]);
    assert_eq!(frozen["operation"]["id"], created["operation"]["id"]);
    assert_eq!(
        service.commit(id, 2, "one-commit").send().await?.status(),
        409
    );
    let other = service.commit(id, 1, "different-commit").send().await?;
    assert!(matches!(other.status().as_u16(), 409 | 412));
    assert_eq!(f.count("idempotency_keys").await?, receipts + 2);
    assert_eq!(f.count("operations").await?, operations + 1);
    assert_eq!(service.ready.budget("FILE_TRANSFERS").await?, [1, 1]);
    assert_eq!(service.ready.budget("FILE_TRANSFER_BYTES").await?, [3, 3]);
    let methods = service.cloud.wire.methods.lock().await;
    for method in ["GET", "PUT"] {
        assert_eq!(
            methods.iter().filter(|m| *m == method).count(),
            1,
            "{method} fan-out"
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and concurrent loopback OSS verification"]
async fn concurrent_finalizers_return_the_same_receipt_after_independent_reads()
-> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    let created: Value = service
        .create()
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let id = serde_json::from_value(created["resource"]["id"].clone())?;
    assert_eq!(service.put(id).send().await?.status(), 200);
    // Simulate independent API replicas, bypassing only their process-local queues.
    // Neither verification can finish until both requests have started object reads.
    *service.cloud.wire.synchronize_reads.lock().await = Some(std::sync::Arc::new(Barrier::new(2)));
    let f = &service.ready.f;
    let actor = f
        .database
        .resolve_actor(&service.ready.identity(), f.actor.tenant_id, Uuid::new_v4())
        .await
        .map_err(support::api_failure)?;
    let submit = || async {
        let mut caller = actor.clone();
        caller.request_id = Uuid::new_v4();
        f.database
            .commit_file_upload(
                &caller,
                id,
                1,
                "racing-commit",
                &service.cloud.reader(),
                &service.ready.identity(),
            )
            .await
            .map_err(support::api_failure)
    };
    let (first, second) = tokio::join!(submit(), submit());
    let first = first?;
    let second = second?;
    assert_eq!(first.status, 202);
    assert_eq!(second.status, 202);
    assert_eq!(
        serde_json::to_value(first.body)?,
        serde_json::to_value(second.body)?
    );
    let mut tx = f.owner_transaction().await?;
    let frozen:i64=sqlx::query_scalar("SELECT count(*) FROM domain_events WHERE tenant_id=$1 AND aggregate_id=$2 AND event_type='files:content_frozen'")
        .bind(f.actor.tenant_id).bind(id).fetch_one(&mut *tx).await?;
    assert_eq!(frozen, 1);
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL, signed HTTP and loopback OSS"]
async fn file_endpoints_require_live_instance_read_including_replays() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    let created: Value = service
        .create()
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let id: Uuid = serde_json::from_value(created["resource"]["id"].clone())?;
    assert_eq!(service.put(id).send().await?.status(), 200);
    let commit = || service.commit(id, 1, "original");
    assert_eq!(commit().send().await?.status(), 202);
    let f = &service.ready.f;
    let calls = service.cloud.wire.methods.lock().await.len();
    let mut tx = f.owner_transaction().await?;
    let updated=sqlx::query("UPDATE grants SET enabled=false WHERE tenant_id=$1 AND principal_id=$2 AND action='instances:read'")
        .bind(f.actor.tenant_id).bind(f.actor.principal_id).execute(&mut *tx).await?;
    assert_eq!(updated.rows_affected(), 1);
    tx.commit().await?;
    for request in [
        service.request(Method::GET, &format!("/v1/file-transfers/{id}")),
        service.create(),
        commit(),
        service.put(id),
        service
            .request(Method::GET, &format!("/v1/file-transfers/{id}/content"))
            .header("if-match", "\"1\""),
    ] {
        let response = request.send().await?;
        assert_eq!(response.status(), 404);
        assert!(!response.text().await?.contains(&id.to_string()));
    }
    assert_eq!(calls, service.cloud.wire.methods.lock().await.len());
    let (engine, claim) = service
        .ready
        .claim(serde_json::from_value(created["operation"]["id"].clone())?)
        .await?;
    let dispatch = service
        .ready
        .gateway
        .begin_file_transfer_dispatch(&engine, &claim, id, service.ready.identity)
        .await;
    assert_eq!(
        dispatch
            .err()
            .context("expected denied dispatch")?
            .status
            .as_u16(),
        404
    );
    Ok(())
}

enum WaitAt {
    Receipt,
    Event,
}

// The isolated test owner observes a real blocked statement before withdrawing authority.
async fn revoke_during(
    service: &Service,
    request: RequestBuilder,
    action: &str,
    point: WaitAt,
) -> anyhow::Result<u16> {
    let f = &service.ready.f;
    let (mut head, pid) = match point {
        WaitAt::Event => hold_events(service).await?,
        WaitAt::Receipt => {
            let mut head = f.owner_transaction().await?;
            sqlx::query("LOCK TABLE idempotency_keys IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *head)
                .await?;
            let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *head)
                .await?;
            (head, pid)
        }
    };
    let withdraw = async {
        wait_for_writer(service, pid).await?;
        let revoked = sqlx::query(
            "UPDATE grants SET enabled=false WHERE tenant_id=$1 AND principal_id=$2 AND action=$3",
        )
        .bind(f.actor.tenant_id)
        .bind(f.actor.principal_id)
        .bind(action)
        .execute(&mut *head)
        .await?;
        assert_eq!(revoked.rows_affected(), 1);
        head.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    let (reply, withdrawn) = tokio::join!(request.send(), withdraw);
    withdrawn?;
    Ok(reply?.status().as_u16())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and signed HTTP"]
async fn revocation_during_acceptance_rolls_back_slot_receipt_and_quota() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    let f = &service.ready.f;
    let original = f.count("idempotency_keys").await?;
    let operations = f.count("operations").await?;
    assert_eq!(
        revoke_during(&service, service.create(), "files:write", WaitAt::Event).await?,
        404
    );
    assert_eq!(f.count("operations").await?, operations);
    assert_eq!(f.count("idempotency_keys").await?, original);
    assert_eq!(service.ready.budget("FILE_TRANSFERS").await?, [0, 0]);
    assert_eq!(service.ready.budget("FILE_TRANSFER_BYTES").await?, [0, 0]);
    let current = f
        .database
        .get_instance(&f.actor, service.ready.instance.id)
        .await
        .map_err(support::api_failure)?;
    assert!(!current.slot_held);
    assert_eq!(current.spec_version, service.ready.instance.spec_version);
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and signed HTTP"]
async fn hundred_signed_instance_creates_allocate_once() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    let f = &service.ready.f;
    let mut request = f.request.clone();
    request.name = "one-hundred-creators".into();
    let create = |body: &sandbox_platform::model::CreateInstance| {
        service
            .request(Method::POST, "/v1/instances")
            .header("idempotency-key", "one-create")
            .json(body)
    };
    let receipt = hundred(create(&request)).await?;
    assert_eq!(receipt["resource"]["name"], request.name);
    assert_eq!(receipt["operation"]["kind"], "CREATE");
    let original = create(&request);
    request.name = "changed-after-acceptance".into();
    assert_eq!(create(&request).send().await?.status(), 409);
    assert_eq!(
        revoke_during(&service, original, "instances:create", WaitAt::Receipt).await?,
        403
    );
    // One pre-existing fixture instance and one new allocation.
    for table in [
        "instances",
        "workspaces",
        "operations",
        "idempotency_keys",
        "audit_events",
        "domain_events",
    ] {
        assert_eq!(f.count(table).await?, 2, "duplicate {table}");
    }
    assert_eq!(f.count("quota_reservations").await?, 16);
    assert_eq!(service.ready.budget("INSTANCES").await?, [2, 2]);
    Ok(())
}

async fn allow_execution(service: &Service) -> anyhow::Result<()> {
    let f = &service.ready.f;
    let mut tx = f.owner_transaction().await?;
    sqlx::query("INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,'executions:create')")
        .bind(f.actor.tenant_id).bind(f.request.project_id).bind(f.actor.principal_id).execute(&mut *tx).await?;
    for project in [None, Some(f.request.project_id)] {
        sqlx::query("INSERT INTO quota_accounts(tenant_id,project_id,dimension,limit_value) VALUES($1,$2,'EXECUTIONS',1)")
            .bind(f.actor.tenant_id).bind(project).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

fn execute(service: &Service, version: i64, timeout: i64) -> RequestBuilder {
    let id = service.ready.instance.id;
    service.request(Method::POST, &format!("/v1/instances/{id}/executions"))
        .header("idempotency-key","one-execution")
        .header("if-match",format!("\"{version}\""))
        .json(&json!({"argv":["/usr/bin/true"],"public_env":{},"cwd":"/workspace","timeout_seconds":timeout,
            "output_limit_bytes":4096,"on_timeout":"HARD_STOP_INSTANCE"}))
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and signed HTTP"]
async fn hundred_signed_executions_reserve_one_activity_slot() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    allow_execution(&service).await?;
    let f = &service.ready.f;
    let instance = &service.ready.instance;
    let exec = |version: i64| execute(&service, version, 60);
    let accepted = hundred(exec(instance.spec_version)).await?;
    assert_eq!(accepted["operation"]["kind"], "EXECUTE");
    assert_eq!(exec(instance.spec_version + 1).send().await?.status(), 409);
    assert_eq!(
        revoke_during(
            &service,
            exec(instance.spec_version),
            "executions:create",
            WaitAt::Receipt
        )
        .await?,
        404
    );
    assert_eq!(f.count("operations").await?, 2);
    assert_eq!(f.count("idempotency_keys").await?, 2);
    assert_eq!(f.count("quota_reservations").await?, 10);
    assert_eq!(service.ready.budget("EXECUTIONS").await?, [1, 1]);
    let current = f
        .database
        .get_instance(&f.actor, instance.id)
        .await
        .map_err(support::api_failure)?;
    assert!(current.slot_held);
    assert_eq!(current.spec_version, instance.spec_version + 1);
    Ok(())
}

fn lifecycle(service: &Service, action: &str, payload: &Value) -> RequestBuilder {
    let instance = &service.ready.instance;
    service
        .request(
            Method::POST,
            &format!("/v1/instances/{}/actions/{action}", instance.id),
        )
        .header("if-match", format!("\"{}\"", instance.spec_version))
        .header("idempotency-key", format!("one-{action}"))
        .json(payload)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and signed HTTP"]
async fn hundred_signed_stops_share_one_operation_and_recheck_hard_stop() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    let stop = || lifecycle(&service, "stop", &json!({}));
    let before = service.ready.budget("CPU_MILLIS").await?;
    let receipt = hundred(stop()).await?;
    assert_eq!(receipt["operation"]["kind"], "STOP");
    assert_eq!(service.ready.f.count("operations").await?, 2);
    assert_eq!(service.ready.f.count("idempotency_keys").await?, 2);
    assert_eq!(
        revoke_during(&service, stop(), "instances:hard_stop", WaitAt::Receipt).await?,
        404
    );
    assert_eq!(service.ready.budget("CPU_MILLIS").await?, before);
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and signed HTTP"]
async fn blocked_renewal_replay_requires_a_live_grant() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let service = Service::new().await?;
    let expiry = service.ready.instance.compute_lease_expires_at + chrono::Duration::seconds(60);
    let renew = || lifecycle(&service, "renew", &json!({"expires_at":expiry}));
    assert_eq!(renew().send().await?.status(), 200);
    assert_eq!(
        revoke_during(&service, renew(), "instances:renew", WaitAt::Receipt).await?,
        404
    );
    assert_eq!(service.ready.f.count("operations").await?, 2);
    Ok(())
}

async fn hold_events(
    service: &Service,
) -> anyhow::Result<(sqlx::Transaction<'_, sqlx::Postgres>, i32)> {
    let f = &service.ready.f;
    let mut head = f.owner_transaction().await?;
    let pid: i32 = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM event_stream_heads
         WHERE tenant_id=$1 AND project_id=$2 FOR UPDATE",
    )
    .bind(f.actor.tenant_id)
    .bind(f.request.project_id)
    .fetch_one(&mut *head)
    .await?;
    Ok((head, pid))
}

async fn wait_for_writer(service: &Service, pid: i32) -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))",
            )
            .bind(pid)
            .fetch_one(&service.ready.f.owner)
            .await?;
            if waiting {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("request did not wait on controlled lock")?
}

#[path = "deadlines.rs"]
mod deadlines;
