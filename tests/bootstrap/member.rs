use super::{apply_signed, connections, spec, tenant_tx};
use anyhow::{Context, ensure};
use sandbox_platform::{
    auth::{ScopeProfile, VerifiedIdentity},
    db::Database,
    grants::CreateGrant,
};
use serde_json::{Value, json};
use std::process::{Command, Output};
use uuid::Uuid;

const ISSUER: &str = "https://bootstrap.example.test/realms/sandbox";

fn enrollment(tenant: Uuid, epoch: Uuid) -> Value {
    json!({"cluster_epoch":epoch,"tenant_id":tenant,"registration_id":Uuid::new_v4(),
        "issuer":ISSUER,"subject":Uuid::new_v4().to_string(),"display_name":"Tenant-specific name"})
}

fn invoke(input: &Value, role: Option<&str>) -> anyhow::Result<Output> {
    let mut file = tempfile::NamedTempFile::new()?;
    serde_json::to_writer(&mut file, input)?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandbox-admin"));
    cmd.env_clear()
        .env("SANDBOX_OIDC_ISSUER", ISSUER)
        .args(["register-user", "--file"])
        .arg(file.path());
    if let Some(name) = role {
        cmd.arg("--apply")
            .env("SANDBOX_ADMIN_DATABASE_URL", std::env::var(name)?);
    } else {
        cmd.arg("--validate-only");
    }
    Ok(cmd.output()?)
}

#[test]
fn register_user_only_accepts_explicit_user_identity_and_no_grants() -> anyhow::Result<()> {
    let input = enrollment(Uuid::new_v4(), Uuid::new_v4());
    let output = invoke(&input, None)?;
    ensure!(
        output.status.success(),
        "valid offline user enrollment rejected"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout)?,
        json!({"validated":true,"database_checked":false,"changed":false})
    );
    for (key, value) in [
        ("issuer", json!("https://untrusted.example.test")),
        ("subject", json!("\n")),
        ("tenant_id", json!(Uuid::nil())),
        ("registration_id", json!(Uuid::nil())),
        ("display_name", json!(" ")),
        ("client_id", json!("client")),
        ("principal_id", json!(Uuid::new_v4())),
        ("project_actions", json!(["*"])),
    ] {
        let mut invalid = input.clone();
        invalid[key] = value;
        let refused = invoke(&invalid, None)?;
        assert!(
            !refused.status.success() && refused.stdout.is_empty(),
            "{key}"
        );
        assert!(
            !String::from_utf8_lossy(&refused.stderr).contains(input["subject"].as_str().unwrap())
        );
    }
    Ok(())
}

fn register(input: &Value) -> anyhow::Result<Value> {
    let result = invoke(input, Some("TEST_MIGRATION_DATABASE_URL"))?;
    ensure!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(serde_json::from_slice(&result.stdout)?)
}

fn rejected(input: &Value) -> anyhow::Result<()> {
    let result = invoke(input, Some("TEST_MIGRATION_DATABASE_URL"))?;
    ensure!(!result.status.success() && result.stdout.is_empty());
    ensure!(
        !String::from_utf8_lossy(&result.stderr)
            .contains(input["subject"].as_str().context("subject")?)
    );
    Ok(())
}

fn identity(subject: String, client_id: Option<String>) -> VerifiedIdentity {
    VerifiedIdentity {
        issuer: ISSUER.into(),
        subject,
        client_id,
        scopes: Vec::new(),
        scope_profile: ScopeProfile::GenericAccess,
        expires_at: chrono::Utc::now().timestamp() + 300,
    }
}

#[tokio::test]
#[ignore = "Requires a migrated disposable PostgreSQL and separate restricted login"]
async fn owner_user_registration_is_atomic_and_never_implies_a_project_grant() -> anyhow::Result<()>
{
    let (owner, app) = connections().await?;
    let mut a = spec();
    a.initial_principal
        .project_actions
        .push("grants:write".into());
    let epoch = apply_signed(&owner, &a, None, false).await?.cluster_epoch;
    let b = spec();
    apply_signed(&owner, &b, None, false).await?;
    let tenant = a.tenant.id;
    let input = enrollment(tenant, epoch);
    let subject = input["subject"].as_str().context("subject")?;
    assert!(!invoke(&input, Some("TEST_DATABASE_URL"))?.status.success());
    for (field, value) in [
        ("cluster_epoch", json!(Uuid::new_v4())),
        ("subject", json!(a.initial_principal.subject)),
        ("tenant_id", json!(Uuid::new_v4())),
    ] {
        let mut bad = input.clone();
        bad[field] = value;
        rejected(&bad)?;
    }
    let mut results = std::thread::scope(|scope| {
        let first = scope.spawn(|| register(&input));
        let second = register(&input)?;
        Ok::<_, anyhow::Error>([first.join().unwrap()?, second])
    })?;
    results.sort_by_key(|v| v["changed"] == true);
    assert_eq!(results[0]["changed"], false);
    assert_eq!(results[1]["changed"], true);
    let id: Uuid = serde_json::from_value(results[0]["principal_id"].clone())?;
    assert_eq!(results[1]["principal_id"], json!(id));
    for result in &results {
        assert_eq!(result["registration_id"], input["registration_id"]);
        assert!(!result.to_string().contains(subject));
        assert!(!result.to_string().contains("Tenant-specific"));
    }
    let mut conflict = input.clone();
    conflict["display_name"] = json!("Changed");
    rejected(&conflict)?;
    conflict = input.clone();
    let extra = Uuid::new_v4().to_string();
    conflict["subject"] = json!(extra);
    rejected(&conflict)?;
    let leftover: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM principal_identities WHERE issuer=$1 AND subject=$2)",
    )
    .bind(ISSUER)
    .bind(extra)
    .fetch_one(&owner.pool)
    .await?;
    assert!(!leftover);
    conflict = input.clone();
    conflict["registration_id"] = json!(Uuid::new_v4());
    rejected(&conflict)?;
    let user = identity(subject.to_owned(), None);
    let actor = app
        .resolve_actor(&user, tenant, Uuid::new_v4())
        .await
        .map_err(|e| anyhow::anyhow!(e.code))?;
    assert_eq!(actor.principal_id, id);
    let read = async |actor: &sandbox_platform::db::Actor, project: Uuid| -> anyhow::Result<bool> {
        let mut tx = tenant_tx(&app, actor.tenant_id).await?;
        let authorized =
            Database::authorize_resource(&mut tx, actor, project, "instances:read").await;
        tx.rollback().await?;
        if let Err(ref e) = authorized {
            ensure!(e.status.as_u16() == 404);
        }
        Ok(authorized.is_ok())
    };
    assert!(!read(&actor, a.project.id).await?);
    let svc = &a.initial_principal;
    let manager = app
        .resolve_actor(
            &identity(svc.subject.clone(), svc.client_id.clone()),
            tenant,
            Uuid::new_v4(),
        )
        .await
        .map_err(|e| anyhow::anyhow!(e.code))?;
    let grant = app
        .create_project_grant(
            &manager,
            a.project.id,
            &CreateGrant {
                principal_id: id,
                action: "instances:read".into(),
                expires_at: Some(chrono::Utc::now() + chrono::Duration::hours(1)),
            },
            "new-user-read",
        )
        .await
        .map_err(|e| anyhow::anyhow!(e.code))?
        .body
        .resource;
    assert!(read(&actor, a.project.id).await?);
    let mut second = input.clone();
    second["registration_id"] = json!(Uuid::new_v4());
    second["tenant_id"] = json!(b.tenant.id);
    second["display_name"] = json!("Independent name");
    assert_eq!(register(&second)?["principal_id"], json!(id));
    let other = app
        .resolve_actor(&user, b.tenant.id, Uuid::new_v4())
        .await
        .map_err(|e| anyhow::anyhow!(e.code))?;
    assert!(!read(&other, b.project.id).await?);
    assert!(!read(&other, a.project.id).await?);
    app.revoke_project_grant(
        &manager,
        a.project.id,
        grant.id,
        "revoke-user-read",
        grant.version,
    )
    .await
    .map_err(|e| anyhow::anyhow!(e.code))?;
    assert!(!read(&actor, a.project.id).await?);
    assert_eq!(register(&input)?["changed"], false);
    assert!(!read(&actor, a.project.id).await?);
    let mut tx = tenant_tx(&owner, tenant).await?;
    let details: Vec<Value> = sqlx::query_scalar(
        "SELECT details FROM audit_events WHERE tenant_id=$1 AND action='users:register'",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    assert_eq!(details.len(), 1);
    assert!(!details[0].to_string().contains(subject));
    assert!(!details[0].to_string().contains("Tenant-specific"));
    sqlx::query(
        "UPDATE tenant_principals SET enabled=false WHERE tenant_id=$1 AND principal_id=$2",
    )
    .bind(tenant)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    rejected(&input)?;
    assert_eq!(register(&second)?["changed"], false);
    Ok(())
}
