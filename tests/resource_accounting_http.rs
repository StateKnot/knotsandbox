#[allow(dead_code)]
mod support;

use anyhow::{Context, ensure};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    routing::get,
};
use chrono::Utc;
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use sandbox_platform::{
    api::{AppState, router},
    auth::{AuthConfig, JwtAuthenticator},
    history::CursorSigner,
    resource_accounting::ResourceAccountingQuery,
};
use serde_json::{Value, json};
use std::{collections::HashSet, sync::Arc, time::Duration};
use support::{Fixture, api_failure};
use tower::ServiceExt;
use uuid::Uuid;

fn signer() -> anyhow::Result<CursorSigner> {
    CursorSigner::from_json(include_str!("fixtures/history/cursor-keys.json"))
}
fn query() -> ResourceAccountingQuery {
    ResourceAccountingQuery {
        launch_id: None,
        limit: Some(2),
        cursor: None,
    }
}
struct Server(tokio::task::JoinHandle<()>);
impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn app(f: &Fixture) -> anyhow::Result<(Router, String, Server)> {
    f.bind_client_id("resource-accounting-test").await?;
    let jwk: Value = serde_json::from_str(include_str!("fixtures/auth/jwk-a.json"))?;
    let kid = jwk["kid"].as_str().context("kid")?.to_owned();
    let keys = json!({"keys":[jwk]});
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = Server(tokio::spawn(async move {
        let result = axum::serve(
            listener,
            Router::new().route(
                "/jwks",
                get(move || {
                    let keys = keys.clone();
                    async move { axum::Json(keys) }
                }),
            ),
        )
        .await;
        assert!(result.is_ok(), "local JWKS server failed");
    }));
    let auth = JwtAuthenticator::new(AuthConfig {
        scope_profile: Default::default(),
        issuer: "https://issuer.example.test".into(),
        audience: "sandbox-api".into(),
        jwks_url: format!("http://{address}/jwks"),
        required_scopes: vec!["sandbox:access".into()],
        jwks_ttl_seconds: 300,
        clock_skew_seconds: 0,
        allow_loopback_http: true,
        max_token_lifetime_seconds: 300,
    })?;
    let mut header = Header::new(Algorithm::RS256);
    header.typ = Some("at+jwt".into());
    header.kid = Some(kid);
    let now = Utc::now().timestamp();
    let token = encode(
        &header,
        &json!({"iss":"https://issuer.example.test",
        "sub":f.actor.principal_id.to_string(),"aud":"sandbox-api","client_id":"resource-accounting-test",
        "jti":Uuid::new_v4().to_string(),"iat":now,"exp":now+300,"scope":"sandbox:access"}),
        &EncodingKey::from_rsa_der(include_bytes!("fixtures/auth/rsa-a.der")),
    )?;
    Ok((
        router(Arc::new(AppState {
            output_reader: None,
            metrics: None,
            database: f.database.clone(),
            auth,
            cursor_signer: signer()?,
            default_ttl_seconds: 300,
            max_ttl_seconds: 86400,
        })),
        token,
        server,
    ))
}
fn request(path: &str, token: &str, tenant: Uuid) -> anyhow::Result<Request<Body>> {
    Ok(Request::builder()
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("x-tenant-id", tenant.to_string())
        .body(Body::empty())?)
}
async fn value(response: axum::response::Response) -> anyhow::Result<Value> {
    Ok(serde_json::from_slice(
        &response.into_body().collect().await?.to_bytes(),
    )?)
}

fn policy_request(
    path: &str,
    token: &str,
    tenant: Uuid,
    version: i64,
    key: &str,
    body: &Value,
) -> anyhow::Result<Request<Body>> {
    Ok(Request::builder()
        .method("PUT")
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("x-tenant-id", tenant.to_string())
        .header("if-match", format!("\"{version}\""))
        .header("idempotency-key", key)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body)?))?)
}

async fn grant_automation(f: &Fixture) -> anyhow::Result<()> {
    let mut tx = f.owner_transaction().await?;
    sqlx::query("INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,'automations:write')")
        .bind(f.actor.tenant_id).bind(f.request.project_id).bind(f.actor.principal_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable normally migrated TLS PostgreSQL"]
async fn project_idle_defaults_are_versioned_without_granting_stop_authority() -> anyhow::Result<()>
{
    let _scope = support::serial().await;
    let f = Fixture::new(10).await?;
    let tenant = f.actor.tenant_id;
    let project = f.request.project_id;
    let (app, token, _jwks) = app(&f).await?;
    let path = format!("/v1/projects/{project}/idle-policy");
    let get = || request(&path, &token, tenant);
    let put = |v, key: &str, change: &Value| policy_request(&path, &token, tenant, v, key, change);
    let res = app.clone().oneshot(get()?).await?;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["etag"], "\"1\"");
    assert_eq!(
        value(res).await?,
        json!({"project_id":project,"version":"1","mode":"DISABLED"})
    );
    let enabled = json!({"mode":"STOP_AFTER_PLATFORM_IDLE","timeout_seconds":42});
    let off = json!({"mode":"DISABLED"});
    assert_eq!(
        app.clone()
            .oneshot(put(1, "no-access", &enabled)?)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    grant_automation(&f).await?;
    let put_one = put(1, "initial", &enabled)?;
    let put_two = put(1, "initial", &enabled)?;
    let (a, b) = tokio::try_join!(app.clone().oneshot(put_one), app.clone().oneshot(put_two))?;
    for r in [a, b] {
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()["etag"], "\"2\"");
        assert_eq!(
            value(r).await?,
            json!({"project_id":project,"version":"2","mode":"STOP_AFTER_PLATFORM_IDLE","timeout_seconds":42})
        );
    }
    assert_eq!(
        app.clone()
            .oneshot(put(1, "initial", &off)?)
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.clone().oneshot(put(1, "stale", &off)?).await?.status(),
        StatusCode::PRECONDITION_FAILED
    );
    let res = app.clone().oneshot(put(2, "disable", &off)?).await?;
    assert_eq!(value(res).await?["version"], "3");
    let replay = app.clone().oneshot(put(1, "initial", &enabled)?).await?;
    assert_eq!(value(replay).await?["version"], "2");
    assert_eq!(
        value(app.clone().oneshot(get()?).await?).await?["mode"],
        "DISABLED"
    );
    let mut tx = f.owner_transaction().await?;
    sqlx::query(
        "UPDATE grants SET enabled=false WHERE principal_id=$1 AND action='automations:write'",
    )
    .bind(f.actor.principal_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    assert_eq!(
        app.clone()
            .oneshot(put(1, "initial", &enabled)?)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let foreign = format!("/v1/projects/{}/idle-policy", Uuid::new_v4());
    assert_eq!(
        app.oneshot(request(&foreign, &token, tenant)?)
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable normally migrated TLS PostgreSQL"]
async fn created_tasks_freeze_idle_defaults_and_services_reject_all_idle_stops()
-> anyhow::Result<()> {
    let _scope = support::serial().await;
    let f = Fixture::new(10).await?;
    grant_automation(&f).await?;
    let tenant = f.actor.tenant_id;
    let (app, token, _jwks) = app(&f).await?;
    let project = format!("/v1/projects/{}/idle-policy", f.request.project_id);
    let defaults = |v, key: &str, secs| {
        policy_request(
            &project,
            &token,
            tenant,
            v,
            key,
            &json!({"mode":"STOP_AFTER_PLATFORM_IDLE","timeout_seconds":secs}),
        )
    };
    let create = |name: &str, service: bool| -> anyhow::Result<Request<Body>> {
        let mut input = serde_json::to_value(&f.request)?;
        input["name"] = json!(name);
        if service {
            input["workload_profile"] = json!("PERSISTENT_SERVICE");
        }
        Ok(Request::builder()
            .method("POST")
            .uri("/v1/instances")
            .header("authorization", format!("Bearer {token}"))
            .header("x-tenant-id", tenant.to_string())
            .header("content-type", "application/json")
            .header("idempotency-key", name)
            .body(Body::from(serde_json::to_vec(&input)?))?)
    };
    assert_eq!(
        app.clone()
            .oneshot(defaults(1, "default-one", 45)?)
            .await?
            .status(),
        StatusCode::OK
    );
    let first = app.clone().oneshot(create("frozen-task", false)?).await?;
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    let created = value(first).await?;
    let task: Uuid = serde_json::from_value(created["resource"]["id"].clone())?;
    assert_eq!(
        app.clone()
            .oneshot(defaults(2, "default-two", 65)?)
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        value(app.clone().oneshot(create("frozen-task", false)?).await?).await?,
        created
    );
    let path = format!("/v1/instances/{task}/idle-policy");
    let get = || request(&path, &token, tenant);
    let res = app.clone().oneshot(get()?).await?;
    let snapshot = value(res).await?;
    assert_eq!(
        snapshot["creation_default"],
        json!({"project_version":"2","workload_profile":"TASK","timeout_seconds":45})
    );
    assert_eq!(snapshot["idle_status"], "DISABLED");
    assert_eq!(
        app.clone()
            .oneshot(create("frozen-task", true)?)
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    let enable = json!({"action":"ENABLE_DEFAULT","confirm_task_vm_stop":true,
        "delegation_expires_at":created["resource"]["compute_lease_expires_at"]});
    let put = |key: &str| policy_request(&path, &token, tenant, 1, key, &enable);
    assert_eq!(
        app.clone().oneshot(put("too-early")?).await?.status(),
        StatusCode::CONFLICT
    );
    f.seed_observed_state(task, "RUNNING").await?;
    let res = app.clone().oneshot(put("use-default")?).await?;
    assert_eq!(res.status(), StatusCode::OK);
    let receipt = value(res).await?;
    assert_eq!(receipt["configuration"]["project_default_version"], "2");
    assert_eq!(receipt["configuration"]["timeout_seconds"], 45);
    assert_eq!(
        value(app.clone().oneshot(get()?).await?).await?["idle_timeout_seconds"],
        "45"
    );
    let service = app
        .clone()
        .oneshot(create("protected-service", true)?)
        .await?;
    assert_eq!(service.status(), StatusCode::ACCEPTED);
    let id: Uuid = serde_json::from_value(value(service).await?["resource"]["id"].clone())?;
    f.seed_observed_state(id, "RUNNING").await?;
    let path = format!("/v1/instances/{id}/idle-policy");
    let mut direct = enable.clone();
    direct["action"] = json!("ENABLE");
    direct["timeout_seconds"] = json!(10);
    for (key, cmd) in [("service-default", &enable), ("service-direct", &direct)] {
        let res = app
            .clone()
            .oneshot(policy_request(&path, &token, tenant, 1, key, cmd)?)
            .await?;
        assert_eq!(res.status(), StatusCode::CONFLICT);
        assert_eq!(value(res).await?["code"], "SERVICE_IDLE_FORBIDDEN");
    }
    let res = app.oneshot(request(&path, &token, tenant)?).await?;
    assert_eq!(res.headers()["x-instance-etag"], "\"1\"");
    let state = value(res).await?;
    assert_eq!(
        state["creation_default"],
        json!({"project_version":"3","workload_profile":"PERSISTENT_SERVICE","timeout_seconds":null})
    );
    assert_eq!(state["idle_status"], "DISABLED");
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable normally migrated TLS PostgreSQL"]
async fn service_template_overrides_task_request_without_turning_low_usage_into_idle()
-> anyhow::Result<()> {
    let _scope = support::serial().await;
    let f = Fixture::new(10).await?;
    grant_automation(&f).await?;
    let tenant = f.actor.tenant_id;
    let id = Uuid::new_v4();
    let mut tx = f.owner_transaction().await?;
    sqlx::query("INSERT INTO template_versions(id,tenant_id,name,version,image_ref,image_digest,runner_version,status,capabilities)
        SELECT $1,tenant_id,name,version+1,image_ref,image_digest,runner_version,status,'{\"workload_profile\":\"PERSISTENT_SERVICE\"}'
        FROM template_versions WHERE id=$2").bind(id).bind(f.request.template_version_id).execute(&mut *tx).await?;
    tx.commit().await?;
    let (app, token, _jwks) = app(&f).await?;
    let mut request_body = serde_json::to_value(&f.request)?;
    request_body["workload_profile"] = json!("TASK");
    request_body["template_version_id"] = json!(id);
    let create = Request::builder()
        .method("POST")
        .uri("/v1/instances")
        .header("authorization", format!("Bearer {token}"))
        .header("x-tenant-id", tenant.to_string())
        .header("content-type", "application/json")
        .header("idempotency-key", "service-from-template")
        .body(Body::from(serde_json::to_vec(&request_body)?))?;
    let response = app.clone().oneshot(create).await?;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let instance = value(response).await?["resource"].clone();
    let id: Uuid = serde_json::from_value(instance["id"].clone())?;
    f.seed_observed_state(id, "RUNNING").await?;
    let path = format!("/v1/instances/{id}/idle-policy");
    let change = json!({"action":"ENABLE","timeout_seconds":2,"confirm_task_vm_stop":true,
        "delegation_expires_at":instance["compute_lease_expires_at"]});
    let rejected = app
        .clone()
        .oneshot(policy_request(
            &path,
            &token,
            tenant,
            1,
            "service-enable",
            &change,
        )?)
        .await?;
    assert_eq!(rejected.status(), StatusCode::CONFLICT);
    let snapshot = value(app.oneshot(request(&path, &token, tenant)?).await?).await?;
    assert_eq!(
        snapshot["creation_default"]["workload_profile"],
        "PERSISTENT_SERVICE"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable normally migrated TLS PostgreSQL"]
async fn idle_policy_write_requires_bounded_delegation_and_replays_one_version()
-> anyhow::Result<()> {
    let _scope = support::serial().await;
    let f = Fixture::new(10).await?;
    let instance = f
        .create("idle-mutate")
        .await
        .map_err(api_failure)?
        .body
        .resource;
    let id = instance.id;
    let tenant = f.actor.tenant_id;
    f.seed_observed_state(id, "RUNNING").await?;
    let mut tx = f.owner_transaction().await?;
    sqlx::query("INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,'automations:write')")
        .bind(tenant).bind(instance.project_id).bind(f.actor.principal_id).execute(&mut *tx).await?;
    tx.commit().await?;
    let (app, token, _jwks) = app(&f).await?;
    let path = format!("/v1/instances/{id}/idle-policy");
    let version = instance.spec_version;
    let enable = json!({"action":"ENABLE","timeout_seconds":60,"confirm_task_vm_stop":true,
        "delegation_expires_at":instance.compute_lease_expires_at});
    let put = |v, key: &str, body: &Value| policy_request(&path, &token, tenant, v, key, body);
    let response = app
        .clone()
        .oneshot(put(version, "idle-enable", &enable)?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["x-instance-etag"],
        format!("\"{}\"", version + 1)
    );
    let receipt = value(response).await?;
    assert_eq!(receipt["configuration"]["mode"], "ENABLED");
    let replay = app
        .clone()
        .oneshot(put(version, "idle-enable", &enable)?)
        .await?;
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(value(replay).await?, receipt);
    let current = value(app.clone().oneshot(request(&path, &token, tenant)?).await?).await?;
    assert_eq!(current["configuration"], receipt["configuration"]);
    assert_eq!(current["idle_timeout_seconds"], "60");
    let pause = json!({"action":"PAUSE"});
    let conflict = app
        .clone()
        .oneshot(put(version, "idle-enable", &pause)?)
        .await?;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let stale = app
        .clone()
        .oneshot(put(version, "idle-other", &enable)?)
        .await?;
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
    let until = instance.compute_lease_expires_at - chrono::Duration::seconds(30);
    let protect = json!({"action":"PROTECT","until":until});
    let (first, second) = tokio::join!(
        app.clone()
            .oneshot(put(version + 1, "idle-protect", &protect)?),
        app.clone()
            .oneshot(put(version + 1, "idle-protect", &protect)?)
    );
    let first = first?;
    assert_eq!(first.status(), StatusCode::OK);
    let protected = value(first).await?;
    assert_eq!(protected, value(second?).await?);
    assert_eq!(protected["configuration"]["protected_until"], json!(until));
    let shortened = json!({"action":"PROTECT","until":until-chrono::Duration::seconds(10)});
    let denied = app
        .clone()
        .oneshot(put(version + 2, "shorten", &shortened)?)
        .await?;
    assert_eq!(denied.status(), StatusCode::CONFLICT);
    for (offset, key, body, mode) in [
        (2, "idle-pause", pause, "PAUSED"),
        (3, "idle-resume", enable.clone(), "ENABLED"),
        (4, "idle-exempt", json!({"action":"EXEMPT"}), "EXEMPT"),
        (5, "idle-revoke", json!({"action":"REVOKE"}), "REVOKED"),
    ] {
        let response = app
            .clone()
            .oneshot(put(version + offset, key, &body)?)
            .await?;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "policy transition {mode}"
        );
        let current = value(app.clone().oneshot(request(&path, &token, tenant)?).await?).await?;
        assert_eq!(current["configuration"]["mode"], mode);
        assert_eq!(current["configuration"]["protected_until"], json!(until));
        if mode != "ENABLED" {
            assert_eq!(current["idle_status"], "DISABLED");
            assert_eq!(current["idle_timeout_seconds"], Value::Null);
        }
    }
    let replay = app
        .clone()
        .oneshot(put(version, "idle-enable", &enable)?)
        .await?;
    assert_eq!(value(replay).await?, receipt);
    let latest = value(app.clone().oneshot(request(&path, &token, tenant)?).await?).await?;
    assert_eq!(latest["configuration"]["mode"], "REVOKED");
    let renewed = app
        .clone()
        .oneshot(put(version + 6, "idle-new-delegation", &enable)?)
        .await?;
    assert_eq!(renewed.status(), StatusCode::OK);
    f.bind_client_id("idle-test-rotated").await?;
    f.bind_client_id("resource-accounting-test").await?;
    let rotated = value(app.oneshot(request(&path, &token, tenant)?).await?).await?;
    assert_eq!(rotated["configuration"]["authorized"], false);
    assert_eq!(rotated["idle_status"], "DISABLED");
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable TLS PostgreSQL, worker role and generated Node SDK"]
async fn delegated_idle_stop_checks_live_authority_after_event_wait_and_tracks_real_deadlines()
-> anyhow::Result<()> {
    use sandbox_platform::db::Database;
    let _scope = support::serial().await;
    let f = Fixture::new(10).await?;
    let tenant = f.actor.tenant_id;
    let worker_url = url::Url::parse(&std::env::var("TEST_WORKER_DATABASE_URL")?)?;
    let app_url = url::Url::parse(&std::env::var("TEST_DATABASE_URL")?)?;
    ensure!(
        worker_url.path().ends_with("_test")
            && worker_url.path() == app_url.path()
            && worker_url.host_str() == app_url.host_str()
            && worker_url.port_or_known_default() == app_url.port_or_known_default()
            && worker_url.username() == "sandbox_worker"
    );
    sqlx::raw_sql(include_str!("../scripts/sql/worker-role.sql"))
        .execute(&f.owner)
        .await?;
    let worker = Database::connect(worker_url.as_str(), 4).await?;
    worker.verify_runtime_role().await?;
    let instance = f
        .create("idle-delegated")
        .await
        .map_err(api_failure)?
        .body
        .resource;
    let id = instance.id;
    f.seed_observed_state(id, "RUNNING").await?;
    let mut tx = f.owner_transaction().await?;
    sqlx::query("UPDATE instances SET idle_since=clock_timestamp()-interval '1 hour' WHERE tenant_id=$1 AND id=$2")
        .bind(tenant).bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    let (app, token, _jwks) = app(&f).await?;
    let path = format!("/v1/instances/{id}/idle-policy");
    let enable = json!({"action":"ENABLE","timeout_seconds":1,"confirm_task_vm_stop":true,"delegation_expires_at":instance.compute_lease_expires_at});
    let put = |v, key: &str, body: &Value| policy_request(&path, &token, tenant, v, key, body);
    let version = instance.spec_version;
    let unauthorized = app
        .clone()
        .oneshot(put(version, "idle-live", &enable)?)
        .await?;
    assert_eq!(unauthorized.status(), StatusCode::FORBIDDEN);
    let mut tx = f.owner_transaction().await?;
    sqlx::query("INSERT INTO grants(tenant_id,project_id,principal_id,action) SELECT $1,$2,$3,unnest(ARRAY['automations:write','audit:read'])")
        .bind(tenant).bind(instance.project_id).bind(f.actor.principal_id).execute(&mut *tx).await?;
    sqlx::query("UPDATE grants SET expires_at=clock_timestamp()+interval '1 minute' WHERE tenant_id=$1 AND action='instances:hard_stop'")
        .bind(tenant).execute(&mut *tx).await?;
    tx.commit().await?;
    let too_long = app
        .clone()
        .oneshot(put(version, "idle-live", &enable)?)
        .await?;
    assert_eq!(too_long.status(), StatusCode::FORBIDDEN);
    let mut tx = f.owner_transaction().await?;
    sqlx::query(
        "UPDATE grants SET expires_at=NULL WHERE tenant_id=$1 AND action='instances:hard_stop'",
    )
    .bind(tenant)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    for bad in [
        json!({"timeout_seconds":0}),
        json!({"confirm_task_vm_stop":false}),
        json!({"delegation_expires_at":instance.compute_lease_expires_at+chrono::Duration::seconds(1)}),
    ] {
        let mut invalid = enable.clone();
        invalid
            .as_object_mut()
            .context("enable body")?
            .extend(bad.as_object().context("invalid changes")?.clone());
        assert_eq!(
            app.clone()
                .oneshot(put(version, "idle-live", &invalid)?)
                .await?
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let serving = app.clone();
    let _server = Server(tokio::spawn(async move {
        assert!(axum::serve(listener, serving).await.is_ok());
    }));
    run_sdk(
        &json!({"baseUrl":format!("http://{address}"),"tenantId":tenant,"token":token,
        "instanceId":id,"projectId":instance.project_id,"phase":"IDLE_WRITE","enable":enable}),
    )
    .await?;
    let read =
        || async { value(app.clone().oneshot(request(&path, &token, tenant)?).await?).await };
    let snapshot = read().await?;
    assert_eq!(
        snapshot["idle_since"],
        snapshot["configuration"]["enabled_at"]
    );
    let mut lock = f.owner_transaction().await?;
    sqlx::query("LOCK TABLE domain_events IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    ensure!(
        worker
            .due_instances()
            .await
            .map_err(api_failure)?
            .contains(&(tenant, id))
    );
    let db = worker.clone();
    let stopping = tokio::spawn(async move { db.accept_due_stop(tenant, id).await });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename=current_user AND wait_event_type='Lock' AND query LIKE 'INSERT INTO domain_events%')")
            .fetch_one(&worker.pool).await?;
        if waiting {
            break;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "idle acceptance did not reach the event insert"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    sqlx::query(
        "UPDATE grants SET enabled=false WHERE tenant_id=$1 AND action='instances:hard_stop'",
    )
    .bind(tenant)
    .execute(&mut *lock)
    .await?;
    lock.commit().await?;
    assert!(stopping.await?.map_err(api_failure)?.is_none());
    assert_eq!(read().await?["configuration"]["authorized"], false);
    assert_eq!(
        app.clone()
            .oneshot(put(version, "idle-live", &enable)?)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let mut tx = f.owner_transaction().await?;
    sqlx::query(
        "UPDATE grants SET enabled=true WHERE tenant_id=$1 AND action='instances:hard_stop'",
    )
    .bind(tenant)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    assert_eq!(read().await?["configuration"]["authorized"], false);
    assert!(
        worker
            .accept_due_stop(tenant, id)
            .await
            .map_err(api_failure)?
            .is_none()
    );
    let again = app
        .clone()
        .oneshot(put(version + 1, "idle-again", &enable)?)
        .await?;
    assert_eq!(again.status(), StatusCode::OK);
    let until = Utc::now() + chrono::Duration::seconds(3);
    let protect = json!({"action":"PROTECT","until":until});
    assert_eq!(
        app.clone()
            .oneshot(put(version + 2, "idle-hold", &protect)?)
            .await?
            .status(),
        StatusCode::OK
    );
    let clock = read().await?;
    assert_eq!(
        clock["idle_deadline"],
        clock["configuration"]["protected_until"]
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(
        worker
            .accept_due_stop(tenant, id)
            .await
            .map_err(api_failure)?
            .is_none()
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut tx = f.owner_transaction().await?;
    sqlx::query("UPDATE platform_configuration SET safe_mode=true WHERE singleton")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let safe = read().await?;
    let mut tx = f.owner_transaction().await?;
    sqlx::query("UPDATE platform_configuration SET safe_mode=false WHERE singleton")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    assert_eq!(safe["due_stop_reason"], Value::Null);
    assert_eq!(read().await?["due_stop_reason"], "IDLE");
    assert!(
        worker
            .accept_due_stop(tenant, id)
            .await
            .map_err(api_failure)?
            .is_some()
    );
    assert!(
        worker
            .accept_due_stop(tenant, id)
            .await
            .map_err(api_failure)?
            .is_none()
    );
    let stopped = f
        .database
        .get_instance(&f.actor, id)
        .await
        .map_err(api_failure)?;
    assert_eq!(stopped.stop_reason.as_deref(), Some("IDLE"));
    let audit_path = format!(
        "/v1/audit-records?project_id={}&instance_id={id}",
        instance.project_id
    );
    let audit = value(app.oneshot(request(&audit_path, &token, tenant)?).await?).await?;
    let items = audit["items"].as_array().context("audit items")?;
    let count = |name: &str| items.iter().filter(|item| item["action"] == name).count();
    assert_eq!(count("instances:idle_policy"), 3);
    assert_eq!(count("instances:idle_stop"), 1);
    worker.pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable normally migrated TLS PostgreSQL and generated Node SDK"]
async fn idle_policy_reports_disabled_and_protected_clocks_without_renewing_activity()
-> anyhow::Result<()> {
    let _scope = support::serial().await;
    let f = Fixture::new(10).await?;
    let id = f
        .create("idle-visibility")
        .await
        .map_err(api_failure)?
        .body
        .resource
        .id;
    let (app, token, _jwks) = app(&f).await?;
    let path = format!("/v1/instances/{id}/idle-policy");
    let tenant = f.actor.tenant_id;
    let read = || async {
        let response = app.clone().oneshot(request(&path, &token, tenant)?).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body = value(response).await?;
        assert_eq!(body.as_object().context("idle snapshot")?.len(), 10);
        assert_eq!(
            body["creation_default"],
            json!({"project_version":"1","workload_profile":"TASK","timeout_seconds":null})
        );
        assert!(body.get("activity_id").is_none());
        Ok::<_, anyhow::Error>(body)
    };
    let disabled = read().await?;
    assert_eq!(disabled["instance_id"], json!(id));
    assert_eq!(disabled["idle_status"], "DISABLED");
    assert_eq!(disabled.get("idle_timeout_seconds"), Some(&Value::Null));
    assert_eq!(disabled.get("idle_deadline"), Some(&Value::Null));
    assert_eq!(disabled.get("due_stop_reason"), Some(&Value::Null));

    let foreign = Fixture::new(10)
        .await?
        .create("idle-foreign")
        .await
        .map_err(api_failure)?
        .body
        .resource
        .id;
    let denied = app
        .clone()
        .oneshot(request(
            &format!("/v1/instances/{foreign}/idle-policy"),
            &token,
            tenant,
        )?)
        .await?;
    assert_eq!(denied.status(), StatusCode::NOT_FOUND);

    // Model pre-existing policy values. Reads must never change the instance,
    // including the version and activity fields used by other services.
    let mut tx = f.owner_transaction().await?;
    sqlx::query("UPDATE instances SET idle_timeout_seconds=600 WHERE tenant_id=$1 AND id=$2")
        .bind(tenant)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let starting = read().await?;
    assert_eq!(starting["idle_status"], "NOT_READY");
    assert_eq!(starting["idle_timeout_seconds"], "600");
    f.seed_observed_state(id, "RUNNING").await?;
    let no_clock = read().await?;
    assert_eq!(no_clock["idle_status"], "NO_IDLE_CLOCK");
    assert_eq!(no_clock["idle_deadline"], Value::Null);
    let mut tx = f.owner_transaction().await?;
    sqlx::query("UPDATE instances SET slot_held=true,activity_kind='EXECUTION',activity_id=$3,activity_generation=runtime_generation,last_activity_at=clock_timestamp()-interval '1 hour' WHERE tenant_id=$1 AND id=$2")
        .bind(tenant).bind(id).bind(Uuid::new_v4()).execute(&mut *tx).await?;
    tx.commit().await?;
    let active = read().await?;
    assert_eq!(active["idle_status"], "ACTIVITY_HELD");
    assert!(active["last_activity_at"].is_string());
    assert_eq!(active["due_stop_reason"], Value::Null);

    let mut tx = f.owner_transaction().await?;
    let initial: Value = sqlx::query_scalar("UPDATE instances i SET slot_held=false,activity_kind=NULL,activity_id=NULL,activity_generation=NULL,idle_since=clock_timestamp() WHERE tenant_id=$1 AND id=$2 RETURNING to_jsonb(i)")
        .bind(tenant).bind(id).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    let counting = read().await?;
    assert_eq!(counting["idle_status"], "COUNTING");
    assert_eq!(counting["due_stop_reason"], Value::Null);
    let since: chrono::DateTime<Utc> = serde_json::from_value(counting["idle_since"].clone())?;
    assert_eq!(
        counting["idle_deadline"],
        json!(since + chrono::Duration::seconds(600))
    );
    assert_eq!(read().await?["idle_deadline"], counting["idle_deadline"]);
    let mut tx = f.owner_transaction().await?;
    let unchanged: Value =
        sqlx::query_scalar("SELECT to_jsonb(i) FROM instances i WHERE tenant_id=$1 AND id=$2")
            .bind(tenant)
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    assert_eq!(unchanged, initial);
    sqlx::query("UPDATE instances SET observed_state='UNKNOWN',idle_since=clock_timestamp()-interval '1 hour' WHERE tenant_id=$1 AND id=$2")
        .bind(tenant).bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    let unconfirmed = read().await?;
    assert_eq!(unconfirmed["idle_status"], "NOT_READY");
    assert_eq!(unconfirmed["idle_deadline"], Value::Null);
    assert_eq!(unconfirmed["due_stop_reason"], Value::Null);
    assert!(
        f.database
            .accept_due_stop(tenant, id)
            .await
            .map_err(api_failure)?
            .is_none()
    );
    f.seed_observed_state(id, "RUNNING").await?;
    let elapsed = read().await?;
    assert_eq!(elapsed["idle_status"], "ELAPSED");
    assert_eq!(elapsed["due_stop_reason"], "IDLE");
    // Both deadlines are past. Compute expiry has priority over idle.
    let mut tx = f.owner_transaction().await?;
    sqlx::query("UPDATE instances SET compute_lease_started_at=clock_timestamp()-interval '2 hours',compute_lease_expires_at=clock_timestamp()-interval '1 minute' WHERE tenant_id=$1 AND id=$2")
        .bind(tenant).bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    assert_eq!(read().await?["due_stop_reason"], "LEASE_EXPIRED");
    assert!(
        f.database
            .accept_due_stop(tenant, id)
            .await
            .map_err(api_failure)?
            .is_some()
    );
    let stopped = f
        .database
        .get_instance(&f.actor, id)
        .await
        .map_err(api_failure)?;
    assert_eq!(stopped.stop_reason.as_deref(), Some("LEASE_EXPIRED"));
    let inactive = read().await?;
    assert_eq!(inactive["idle_status"], "INACTIVE");
    assert_eq!(inactive["due_stop_reason"], Value::Null);
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable normally migrated TLS PostgreSQL and generated Node SDK"]
async fn signed_resource_http_and_node_sdk_preserve_decimal_quantities_and_revocation()
-> anyhow::Result<()> {
    let _scope = support::serial().await;
    let f = Fixture::new(10).await?;
    // These are real account limits at capture time, never fabricated receipts.
    let mut tx = f.owner_transaction().await?;
    sqlx::query("UPDATE quota_accounts SET limit_value=CASE WHEN dimension='CPU_MILLIS' THEN 9007199254740993 ELSE 9223372036854775807 END WHERE tenant_id=$1")
        .bind(f.actor.tenant_id).execute(&mut *tx).await?;
    tx.commit().await?;
    let created = f
        .create("resource-http-create")
        .await
        .map_err(api_failure)?;
    let id = created.body.resource.id;
    let other = Fixture::new(10).await?;
    let foreign = other
        .create("resource-http-foreign")
        .await
        .map_err(api_failure)?
        .body
        .resource
        .id;
    let (app, token, _jwks) = app(&f).await?;
    let base = format!("/v1/instances/{id}/resource-accounting?limit=2");
    let mut path = base.clone();
    let mut ids = HashSet::new();
    let mut cutoff = None;
    let mut first_cursor = None;
    loop {
        let response = app
            .clone()
            .oneshot(request(&path, &token, f.actor.tenant_id)?)
            .await?;
        ensure!(response.status() == StatusCode::OK);
        ensure!(response.headers()["cache-control"] == "no-store");
        let body = value(response).await?;
        ensure!(
            body["request_evidence"] == "CAPTURED"
                && body["pod_resource_evidence"] == "NOT_CAPTURED"
                && body["pod_resource_observation"].is_null()
        );
        ensure!(body["contract"]["cpu_millis"] == "1000" && body["contract"]["generation"] == "1");
        if let Some(cutoff) = &cutoff {
            ensure!(&body["receipts"]["cutoff"] == cutoff);
        } else {
            cutoff = Some(body["receipts"]["cutoff"].clone());
        }
        for receipt in body["receipts"]["items"].as_array().context("receipts")? {
            ensure!(ids.insert(receipt["id"].as_str().context("receipt id")?.to_owned()));
            ensure!(receipt["amount"].is_string() && receipt["account_version"].is_string());
            ensure!(
                receipt["limit_value"]
                    == if receipt["dimension"] == "CPU_MILLIS" {
                        "9007199254740993"
                    } else {
                        "9223372036854775807"
                    }
            );
        }
        if let Some(cursor) = body["receipts"]["next_cursor"].as_str() {
            first_cursor.get_or_insert(cursor.to_owned());
            path = format!("{base}&cursor={cursor}");
        } else {
            break;
        }
    }
    ensure!(ids.len() == 8);
    for path in [
        format!("/v1/instances/{foreign}/resource-accounting"),
        format!(
            "/v1/instances/{id}/resource-accounting?launch_id={}",
            Uuid::new_v4()
        ),
    ] {
        ensure!(
            app.clone()
                .oneshot(request(&path, &token, f.actor.tenant_id)?)
                .await?
                .status()
                == StatusCode::NOT_FOUND
        );
    }
    for suffix in [
        "&limit=3".to_owned(),
        "&launch_id=00000000-0000-4000-8000-000000000001".to_owned(),
    ] {
        let path = format!(
            "{base}&cursor={}{}",
            first_cursor.as_ref().context("cursor")?,
            suffix
        );
        ensure!(
            app.clone()
                .oneshot(request(&path, &token, f.actor.tenant_id)?)
                .await?
                .status()
                .is_client_error()
        );
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let serving = app.clone();
    let _server = Server(tokio::spawn(async move {
        assert!(axum::serve(listener, serving).await.is_ok());
    }));
    run_sdk(
        &json!({"baseUrl":format!("http://{address}"),"tenantId":f.actor.tenant_id,
        "token":token,"instanceId":id,"phase":"AVAILABLE"}),
    )
    .await?;
    let mut tx = f.owner_transaction().await?;
    sqlx::query("UPDATE grants SET enabled=false WHERE tenant_id=$1 AND action='instances:read'")
        .bind(f.actor.tenant_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    ensure!(
        app.oneshot(request(
            &format!("{base}&cursor={}", first_cursor.context("cursor")?),
            &token,
            f.actor.tenant_id
        )?)
        .await?
        .status()
            == StatusCode::NOT_FOUND
    );
    run_sdk(
        &json!({"baseUrl":format!("http://{address}"),"tenantId":f.actor.tenant_id,
        "token":token,"instanceId":id,"phase":"REVOKED"}),
    )
    .await?;
    Ok(())
}

async fn run_sdk(input: &Value) -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut child = tokio::process::Command::new("node")
        .arg("tests/fixtures/resource-accounting/sdk-http.mjs")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().context("SDK stdin")?;
    stdin.write_all(&serde_json::to_vec(input)?).await?;
    drop(stdin);
    let output = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output()).await??;
    ensure!(
        output.status.success(),
        "actual resource SDK interface failed; private output withheld"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable normally migrated TLS PostgreSQL"]
async fn resource_page_rechecks_grant_after_actual_database_lock_wait() -> anyhow::Result<()> {
    let _scope = support::serial().await;
    let f = Fixture::new(10).await?;
    let id = f
        .create("resource-slow")
        .await
        .map_err(api_failure)?
        .body
        .resource
        .id;
    let mut lock = f.owner_transaction().await?;
    sqlx::query("LOCK TABLE quota_resource_receipts IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await?;
    let db = f.database.clone();
    let actor = f.actor.clone();
    let read = tokio::spawn(async move {
        db.resource_accounting(
            &actor,
            id,
            &query(),
            &signer().map_err(|_| sandbox_platform::error::ApiError::invalid("fixture key"))?,
        )
        .await
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename=current_user AND wait_event_type='Lock' AND query LIKE '%FROM quota_resource_receipts r%')")
            .fetch_one(&f.database.pool).await?;
        if waiting {
            break;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "actual ledger query did not reach lock wait"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    sqlx::query("UPDATE grants SET enabled=false WHERE tenant_id=$1 AND action='instances:read'")
        .bind(f.actor.tenant_id)
        .execute(&mut *lock)
        .await?;
    lock.commit().await?;
    let error = match read.await? {
        Err(error) => error,
        Ok(_) => anyhow::bail!("revocation while waiting must hide page"),
    };
    ensure!(error.status == StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable normally migrated TLS PostgreSQL"]
async fn ordinary_preflight_rejects_disabled_trigger_same_name_noop_and_column_write_grant()
-> anyhow::Result<()> {
    let _scope = support::serial().await;
    let f = Fixture::new(10).await?;
    f.database.verify_runtime_role().await?;
    for damage in [
        "ALTER TABLE quota_reservations DISABLE TRIGGER quota_resource_capture",
        "CREATE OR REPLACE FUNCTION sandbox_capture_quota_resource() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$ BEGIN RETURN NEW; END $$",
        "CREATE OR REPLACE FUNCTION sandbox_prevent_audit_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN RETURN NEW; END $$",
        "GRANT UPDATE(amount) ON quota_resource_receipts TO sandbox_app",
        "ALTER TABLE launch_resource_contracts NO FORCE ROW LEVEL SECURITY",
    ] {
        // Uncommitted DDL is checked on the same owner transaction only when
        // committed. Restore exact reviewed bytes/grants after each real damage.
        let function_body = sqlx::query_scalar::<_, String>(
            "SELECT pg_get_functiondef('public.sandbox_capture_quota_resource()'::regprocedure)",
        )
        .fetch_one(&f.owner)
        .await?;
        let append_body = sqlx::query_scalar::<_, String>(
            "SELECT pg_get_functiondef('public.sandbox_prevent_audit_mutation()'::regprocedure)",
        )
        .fetch_one(&f.owner)
        .await?;
        sqlx::raw_sql(damage).execute(&f.owner).await?;
        let refused = f.database.verify_runtime_role().await;
        sqlx::raw_sql(&function_body).execute(&f.owner).await?;
        sqlx::raw_sql(&append_body).execute(&f.owner).await?;
        sqlx::raw_sql("ALTER TABLE quota_reservations ENABLE TRIGGER quota_resource_capture; ALTER TABLE launch_resource_contracts FORCE ROW LEVEL SECURITY; REVOKE UPDATE(amount) ON quota_resource_receipts FROM sandbox_app")
            .execute(&f.owner).await?;
        ensure!(
            refused.is_err(),
            "ordinary preflight accepted changed accounting guard"
        );
        f.database.verify_runtime_role().await?;
    }
    Ok(())
}
