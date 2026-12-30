use super::{Fixture, signed_app, support};
use anyhow::Context;
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use sandbox_platform::auth::ScopeProfile;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const BOTH: &str = "sandbox:access instances:create capabilities:read";
async fn grant(f: &Fixture) -> anyhow::Result<()> {
    let mut tx = f.owner_transaction().await?;
    sqlx::query("INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,'capabilities:read')")
        .bind(f.actor.tenant_id).bind(f.request.project_id).bind(f.actor.principal_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
async fn get(
    app: &Router,
    token: &str,
    tenant: Uuid,
    path: &str,
    status: StatusCode,
) -> anyhow::Result<Value> {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("x-tenant-id", tenant.to_string())
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), status, "catalog response status");
    assert_eq!(response.headers()["cache-control"], "no-store");
    Ok(serde_json::from_slice(
        &response.into_body().collect().await?.to_bytes(),
    )?)
}

#[tokio::test]
#[ignore = "requires an isolated, migrated PostgreSQL and a loopback JWKS listener"]
async fn discovery_returns_only_approved_creation_inputs_for_the_authorized_tenant()
-> anyhow::Result<()> {
    let _serial = support::serial().await;
    let f = Fixture::new(10).await?;
    let other = Fixture::new(10).await?;
    let project = f.request.project_id;
    let tenant = f.actor.tenant_id;
    let (app, token, server) = signed_app(&f, ScopeProfile::ActionScopes, BOTH).await?;
    let path = format!("/v1/templates?project_id={project}");
    grant(&f).await?;
    let mut tx = f.owner_transaction().await?;
    for status in ["DRAFT", "REVOKED"] {
        sqlx::query("INSERT INTO template_versions(tenant_id,name,version,image_ref,image_digest,runner_version,status)
        VALUES($1,$2,1,'private.invalid/hidden',$3,'hidden',$4)").bind(tenant).bind(format!("hidden-{status}"))
        .bind(format!("sha256:{}","b".repeat(64))).bind(status).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    let response = get(&app, &token, tenant, &path, StatusCode::OK).await?;
    assert_eq!(response["tenant_id"], json!(tenant));
    assert_eq!(response["project_id"], json!(project));
    let rows = response["items"].as_array().context("items")?;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["template_version_id"],
        json!(f.request.template_version_id)
    );
    assert_eq!(rows[0]["version"], "1");
    assert_eq!(rows[0]["name"], "integration-template");
    assert_eq!(
        rows[0]["image_digest"],
        format!("sha256:{}", "a".repeat(64))
    );
    assert_eq!(rows[0]["runner_version"], "integration");
    assert_eq!(rows[0]["workload_profile"], "TASK");
    assert!(response["next_cursor"].is_null());
    for private in [
        "registry.example.test",
        "image_ref",
        "capabilities",
        "hidden",
        "integration-storage",
    ] {
        assert!(!response.to_string().contains(private));
    }
    get(
        &app,
        &token,
        tenant,
        &format!("/v1/templates?project_id={}", other.request.project_id),
        StatusCode::NOT_FOUND,
    )
    .await?;
    server.abort();
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL, built SDK and local signed HTTP"]
async fn sdk_selects_approved_versions_and_creates_one_instance() -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt;
    let _serial = support::serial().await;
    let f = Fixture::new(10).await?;
    grant(&f).await?;
    let (app, token, keys) = signed_app(&f, ScopeProfile::ActionScopes, BOTH).await?;
    let path = format!("/v1/security-profiles?project_id={}", f.request.project_id);
    let mut tx = f.owner_transaction().await?;
    sqlx::query(
        "INSERT INTO security_policy_versions(tenant_id,name,version,status,rules)
       VALUES ($1,'hidden',1,'DRAFT','{}'),($1,'hidden',2,'REVOKED','{}')",
    )
    .bind(f.actor.tenant_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let body = get(&app, &token, f.actor.tenant_id, &path, StatusCode::OK).await?;
    assert_eq!(body["items"].as_array().context("profiles")?.len(), 1);
    assert_eq!(
        body["items"][0]["security_profile_id"],
        json!(f.request.security_profile_id)
    );
    assert!(body["items"][0].get("rules").is_none());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let api = tokio::spawn(async move { axum::serve(listener, app).await });
    let mut process = tokio::process::Command::new("node")
        .arg("tests/fixtures/catalog/sdk-http.mjs")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = process.stdin.take().context("SDK input")?;
    stdin
        .write_all(&serde_json::to_vec(
            &json!({"token":token,"baseUrl":format!("http://{addr}"),
        "tenantId":f.actor.tenant_id,"project":f.request.project_id}),
        )?)
        .await?;
    stdin.shutdown().await?;
    drop(stdin);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        process.wait_with_output(),
    )
    .await??;
    api.abort();
    keys.abort();
    anyhow::ensure!(
        result.status.success() && result.stdout.len() < 1024,
        "catalog SDK failed, check selected versions and replay"
    );
    let ids: Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(ids["template"], json!(f.request.template_version_id));
    assert_eq!(ids["profile"], json!(f.request.security_profile_id));
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL and signed JWKS"]
async fn both_scopes_and_live_grants_are_required_even_with_a_wildcard() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let f = Fixture::new(10).await?;
    let tenant = f.actor.tenant_id;
    let project = f.request.project_id;
    let path = format!("/v1/templates?project_id={project}");
    let (app, token, keys) = signed_app(&f, ScopeProfile::ActionScopes, BOTH).await?;
    get(&app, &token, tenant, &path, StatusCode::NOT_FOUND).await?;
    grant(&f).await?;
    let mut tx = f.owner_transaction().await?;
    sqlx::query(
        "UPDATE grants SET expires_at=clock_timestamp()-interval '1 second'
        WHERE tenant_id=$1 AND action='instances:create'",
    )
    .bind(tenant)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    get(&app, &token, tenant, &path, StatusCode::NOT_FOUND).await?;
    let mut tx = f.owner_transaction().await?;
    sqlx::query(
        "INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,'*')",
    )
    .bind(tenant)
    .bind(project)
    .bind(f.actor.principal_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    get(&app, &token, tenant, &path, StatusCode::OK).await?;
    keys.abort();
    for scope in [
        "sandbox:access capabilities:read",
        "sandbox:access instances:create",
    ] {
        let (app, token, keys) = signed_app(&f, ScopeProfile::ActionScopes, scope).await?;
        get(&app, &token, tenant, &path, StatusCode::NOT_FOUND).await?;
        keys.abort();
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL and signed JWKS"]
async fn catalog_cursor_preserves_equal_times_and_rejects_cross_catalog_replay()
-> anyhow::Result<()> {
    let _serial = support::serial().await;
    let f = Fixture::new(10).await?;
    grant(&f).await?;
    let tenant = f.actor.tenant_id;
    let project = f.request.project_id;
    let (app, token, keys) = signed_app(&f, ScopeProfile::ActionScopes, BOTH).await?;
    let mut tx = f.owner_transaction().await?;
    let mut ids = [Uuid::new_v4(), Uuid::new_v4()];
    ids.sort();
    let [second_id, first_id] = ids;
    for id in [first_id, second_id] {
        sqlx::query("INSERT INTO template_versions(id,tenant_id,name,version,image_ref,image_digest,runner_version,status,capabilities,created_at)
            VALUES($1,$2,$3,9223372036854775807,'private.invalid/repo',$4,'runner','APPROVED',$5,transaction_timestamp())")
        .bind(id).bind(tenant).bind(format!("test-{id}")).bind(format!("sha256:{}","b".repeat(64)))
        .bind(json!({"workload_profile":"PERSISTENT_SERVICE","private":"PRIVATE_MARKER"})).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    let path = format!("/v1/templates?project_id={project}&limit=1");
    let page = get(&app, &token, tenant, &path, StatusCode::OK).await?;
    let first = &page["items"][0];
    assert_eq!(first["template_version_id"], json!(first_id));
    assert_eq!(first["version"], "9223372036854775807");
    assert_eq!(first["workload_profile"], "PERSISTENT_SERVICE");
    assert!(!first.to_string().contains("PRIVATE_MARKER"));
    let cursor = page["next_cursor"].as_str().context("missing cursor")?;
    let next = format!("{path}&cursor={cursor}");
    let second = get(&app, &token, tenant, &next, StatusCode::OK).await?;
    assert_eq!(second["cutoff"], page["cutoff"]);
    assert_eq!(second["items"][0]["template_version_id"], json!(second_id));
    assert_eq!(second["items"][0]["created_at"], first["created_at"]);
    for invalid in [
        next.replace("templates", "security-profiles"),
        next.replace("limit=1", "limit=2"),
        format!("{next}x"),
    ] {
        let error = get(&app, &token, tenant, &invalid, StatusCode::BAD_REQUEST).await?;
        assert_eq!(error["code"], "INVALID_CURSOR");
    }
    for invalid in [
        "limit=0",
        "limit=101",
        "instance_id=hidden",
        "status=DRAFT",
        "limit=1&limit=2",
    ] {
        get(
            &app,
            &token,
            tenant,
            &format!("/v1/templates?project_id={project}&{invalid}"),
            StatusCode::BAD_REQUEST,
        )
        .await?;
    }
    let mut tx = f.owner_transaction().await?;
    sqlx::query("UPDATE template_versions SET status='REVOKED' WHERE tenant_id=$1 AND id=$2")
        .bind(tenant)
        .bind(second_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let after = get(&app, &token, tenant, &next, StatusCode::OK).await?;
    assert_eq!(
        after["items"][0]["template_version_id"],
        json!(f.request.template_version_id)
    );
    assert!(after["next_cursor"].is_null());
    let mut body = f.request.clone();
    body.template_version_id = second_id;
    let denied = app
        .oneshot(
            Request::post("/v1/instances")
                .header("authorization", format!("Bearer {token}"))
                .header("x-tenant-id", tenant.to_string())
                .header("idempotency-key", "stale-template")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body)?))?,
        )
        .await?;
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
    let err: Value = serde_json::from_slice(&denied.into_body().collect().await?.to_bytes())?;
    assert!(
        err["detail"]
            .as_str()
            .context("problem")?
            .contains("approved versions")
    );
    keys.abort();
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL and signed JWKS"]
async fn catalog_read_rechecks_live_grants_after_actual_database_wait() -> anyhow::Result<()> {
    use tokio::time::{Duration, sleep, timeout};
    let _serial = support::serial().await;
    let f = Fixture::new(10).await?;
    grant(&f).await?;
    let (app, token, keys) = signed_app(&f, ScopeProfile::ActionScopes, BOTH).await?;
    let path = format!("/v1/security-profiles?project_id={}", f.request.project_id);
    let mut lock = f.owner_transaction().await?;
    sqlx::query("LOCK TABLE security_policy_versions IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock)
        .await?;
    let revoke = async {
        timeout(Duration::from_secs(2),async {
            loop {
                let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))")
                    .bind(pid).fetch_one(&f.owner).await?;
                if blocked {return Ok::<_,anyhow::Error>(());}
                sleep(Duration::from_millis(10)).await;
            }
        }).await.context("catalog never reached the read lock")??;
        let result=sqlx::query("UPDATE grants SET enabled=false WHERE tenant_id=$1 AND principal_id=$2 AND action='capabilities:read'")
            .bind(f.actor.tenant_id).bind(f.actor.principal_id).execute(&mut *lock).await?;
        assert_eq!(result.rows_affected(), 1);
        lock.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    let (outcome, withdrawal) = tokio::join!(
        get(
            &app,
            &token,
            f.actor.tenant_id,
            &path,
            StatusCode::NOT_FOUND
        ),
        revoke
    );
    withdrawal?;
    assert_eq!(outcome?["code"], "RESOURCE_NOT_FOUND");
    keys.abort();
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL and signed JWKS"]
async fn exact_lookups_are_paired_and_never_fall_back_to_a_different_version() -> anyhow::Result<()>
{
    let _serial = support::serial().await;
    let f = Fixture::new(10).await?;
    grant(&f).await?;
    let (app, token, keys) = signed_app(&f, ScopeProfile::ActionScopes, BOTH).await?;
    let tenant = f.actor.tenant_id;
    let mut tx = f.owner_transaction().await?;
    sqlx::query("INSERT INTO template_versions(tenant_id,name,version,image_ref,image_digest,runner_version,status)
        VALUES($1,'integration-template',2,'private.invalid/repo',$2,'runner','APPROVED'),
              ($1,'integration-template',3,'private.invalid/repo',$2,'runner','REVOKED')")
        .bind(tenant).bind(format!("sha256:{}","b".repeat(64))).execute(&mut *tx).await?;
    tx.commit().await?;
    for (catalog, name, key, id) in [
        (
            "templates",
            "integration-template",
            "template_version_id",
            f.request.template_version_id,
        ),
        (
            "security-profiles",
            "integration-policy",
            "security_profile_id",
            f.request.security_profile_id,
        ),
    ] {
        let path = format!("/v1/{catalog}?project_id={}", f.request.project_id);
        let exact = format!("{path}&name={name}&version=1");
        let page = get(&app, &token, tenant, &exact, StatusCode::OK).await?;
        assert_eq!(page["items"].as_array().context("catalog rows")?.len(), 1);
        assert_eq!(page["items"][0][key], json!(id));
        assert!(page["next_cursor"].is_null());
        for ver in ["3", "9223372036854775807"] {
            let absent = get(
                &app,
                &token,
                tenant,
                &format!("{path}&name={name}&version={ver}"),
                StatusCode::OK,
            )
            .await?;
            assert_eq!(absent["items"], json!([]));
        }
        for args in [
            "name=x",
            "version=1",
            "name=&version=1",
            "name=x&version=0",
            "name=x&version=01",
            "name=x&version=9223372036854775808",
            "name=x&version=1&cursor=c",
            "name=x&version=1&limit=1",
        ] {
            get(
                &app,
                &token,
                tenant,
                &format!("{path}&{args}"),
                StatusCode::BAD_REQUEST,
            )
            .await?;
        }
    }
    keys.abort();
    Ok(())
}

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and signed HTTP"]
async fn instance_search_filters_before_pagination_and_rechecks_read_after_wait()
-> anyhow::Result<()> {
    let _serial = support::serial().await;
    let mut f = Fixture::new(10).await?;
    let other = Fixture::new(10).await?;
    let tenant = f.actor.tenant_id;
    let project = f.request.project_id;
    let mut ids = Vec::new();
    for name in ["ingest-one", "other-job", "ingest-two"] {
        f.request.name = name.into();
        let row = f
            .create(name)
            .await
            .map_err(support::api_failure)?
            .body
            .resource;
        if name.starts_with("ingest") {
            ids.push(row.id);
        }
    }
    ids.sort();
    let (app, token, keys) = signed_app(
        &f,
        ScopeProfile::ActionScopes,
        "sandbox:access instances:read",
    )
    .await?;
    let path = format!("/v1/instances?project_id={project}&q=gest-&limit=1");
    let page = get(&app, &token, tenant, &path, StatusCode::OK).await?;
    assert_eq!(page["items"][0]["id"], json!(ids[0]));
    assert_eq!(page["next_after"], json!(ids[0]));
    let next = get(
        &app,
        &token,
        tenant,
        &format!("{path}&after={}", ids[0]),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(next["items"][0]["id"], json!(ids[1]));
    assert!(next["next_after"].is_null());
    let base = format!("/v1/instances?project_id={project}&q=");
    let exact = get(
        &app,
        &token,
        tenant,
        &format!("{base}{}", ids[1]),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(
        exact["items"]
            .as_array()
            .context("items must be an array")?
            .len(),
        1
    );
    assert_eq!(exact["items"][0]["id"], json!(ids[1]));
    for invalid in ["", "%25", "a_b", &"x".repeat(64)] {
        get(
            &app,
            &token,
            tenant,
            &format!("{base}{invalid}"),
            StatusCode::BAD_REQUEST,
        )
        .await?;
    }
    let foreign = format!(
        "/v1/instances?project_id={}&q=gest-",
        other.request.project_id
    );
    get(&app, &token, tenant, &foreign, StatusCode::FORBIDDEN).await?;
    let mut tx = f.owner_transaction().await?;
    sqlx::query("LOCK TABLE instances IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await?;
    let revoke = async {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))",
            )
            .bind(pid)
            .fetch_one(&f.owner)
            .await?
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("list query did not wait on instances")??;
        let result = sqlx::query(
            "UPDATE grants SET enabled=false WHERE tenant_id=$1 AND principal_id=$2 AND action='instances:read'",
        )
        .bind(tenant)
        .bind(f.actor.principal_id)
        .execute(&mut *tx)
        .await?;
        assert_eq!(result.rows_affected(), 1);
        tx.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    let (result, withdrawal) = tokio::join!(
        get(&app, &token, tenant, &path, StatusCode::FORBIDDEN),
        revoke
    );
    withdrawal?;
    result?;
    keys.abort();
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated, migrated PostgreSQL and a loopback JWKS listener"]
async fn instance_tags_are_scoped_versioned_searchable_and_revocable() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let f = Fixture::new(10).await?;
    let tenant = f.actor.tenant_id;
    let project = f.request.project_id;
    let id = f
        .create("tag-target")
        .await
        .map_err(support::api_failure)?
        .body
        .resource
        .id;
    let (app, token, keys) = signed_app(
        &f,
        ScopeProfile::ActionScopes,
        "sandbox:access instances:read instances:tag",
    )
    .await?;
    let details = format!("/v1/instances/{id}/details");
    let initial = get(&app, &token, tenant, &details, StatusCode::OK).await?;
    assert_eq!(initial["tag_set"], json!({"version":"1","tags":[]}));
    assert_eq!(initial["maintenance_impact"], "NONE_RECORDED");
    let put = |key: &'static str, version: u32, tags: Value, expected: StatusCode| {
        let service = app.clone();
        let request = Request::builder()
            .method("PUT")
            .uri(format!("/v1/instances/{id}/tags"))
            .header("authorization", format!("Bearer {token}"))
            .header("x-tenant-id", tenant.to_string())
            .header("content-type", "application/json")
            .header("idempotency-key", key)
            .header("if-match", format!("\"{version}\""))
            .body(Body::from(json!({"tags":tags}).to_string()));
        async move {
            let response = service.oneshot(request?).await?;
            let status = response.status();
            let value: Value =
                serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
            assert_eq!(status, expected, "{value}");
            anyhow::Ok(value)
        }
    };
    let change = json!(["nightly", "ci"]);
    put("change", 1, change.clone(), StatusCode::NOT_FOUND).await?;
    let mut tx = f.owner_transaction().await?;
    sqlx::query("INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,'instances:tag')")
        .bind(tenant).bind(project).bind(f.actor.principal_id).execute(&mut *tx).await?;
    tx.commit().await?;
    for bad in [
        json!(["foo", "foo"]),
        json!(["a b"]),
        json!([""]),
        json!(["-"]),
        json!(["t".repeat(33)]),
        json!(vec!["tag"; 17]),
    ] {
        put("bad", 1, bad, StatusCode::BAD_REQUEST).await?;
    }
    let first = put("change", 1, change.clone(), StatusCode::OK).await?;
    assert_eq!(
        first["tag_set"],
        json!({"version":"2","tags":["ci","nightly"]})
    );
    assert_eq!(first["instance_id"], json!(id));
    assert_eq!(first["project_id"], json!(project));
    put("change", 1, json!([]), StatusCode::CONFLICT).await?;
    put("stale", 1, json!([]), StatusCode::PRECONDITION_FAILED).await?;
    let path = format!("/v1/instances?project_id={project}&tag=ci&limit=1");
    let result = get(&app, &token, tenant, &path, StatusCode::OK).await?;
    assert_eq!(result["items"][0]["id"], json!(id));
    let current = get(&app, &token, tenant, &details, StatusCode::OK).await?;
    assert_eq!(current["tag_set"], first["tag_set"]);
    assert_eq!(
        current["instance"]["spec_version"],
        initial["instance"]["spec_version"]
    );
    let reset = put("clear", 2, json!([]), StatusCode::OK).await?;
    assert_eq!(reset["tag_set"], json!({"version":"3","tags":[]}));
    assert_eq!(
        first,
        put("change", 1, change.clone(), StatusCode::OK).await?
    );
    assert_eq!(
        get(&app, &token, tenant, &path, StatusCode::OK).await?["items"],
        json!([])
    );
    let mut tx = f.owner_transaction().await?;
    sqlx::query("UPDATE grants SET enabled=false WHERE tenant_id=$1 AND project_id=$2 AND action='instances:tag'").bind(tenant).bind(project).execute(&mut *tx).await?;
    tx.commit().await?;
    put("change", 1, change, StatusCode::NOT_FOUND).await?;
    keys.abort();
    Ok(())
}
