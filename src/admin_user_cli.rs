//! Owner registration only. Project authority always goes through grant management.
use clap::ArgGroup;
use sandbox_platform::{
    admin::{AdminError, MAX_BOOTSTRAP_BYTES},
    db::{Database, DatabaseProcessRole},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use url::Url;
use uuid::Uuid;

#[derive(clap::Args)]
#[command(group(ArgGroup::new("user_mode").required(true).args(["validate_only","apply"])))]
pub struct Args {
    #[arg(long)]
    file: PathBuf,
    /// Check the reviewed file and configured issuer without contacting either system.
    #[arg(long)]
    validate_only: bool,
    /// Use the installation owner connection in SANDBOX_ADMIN_DATABASE_URL.
    #[arg(long)]
    apply: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    cluster_epoch: Uuid,
    tenant_id: Uuid,
    registration_id: Uuid,
    issuer: String,
    subject: String,
    display_name: String,
}

impl Registration {
    fn parse(bytes: &[u8], trusted: &str) -> Result<Self, AdminError> {
        let invalid = || {
            AdminError::Invalid(
                "expected a reviewed user registration for the configured HTTPS issuer",
            )
        };
        if bytes.len() > MAX_BOOTSTRAP_BYTES {
            return Err(invalid());
        }
        let data: Self = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        let url = Url::parse(trusted).map_err(|_| invalid())?;
        if data.issuer != trusted
            || trusted.len() > 2048
            || trusted.chars().any(|c| c.is_control() || c.is_whitespace())
            || url.scheme() != "https"
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || [data.cluster_epoch, data.tenant_id, data.registration_id]
                .iter()
                .any(Uuid::is_nil)
            || [&data.subject, &data.display_name]
                .iter()
                .any(|s| s.trim().is_empty() || s.chars().any(char::is_control))
            || data.subject.chars().count() > 512
            || data.display_name.chars().count() > 128
        {
            return Err(invalid());
        }
        Ok(data)
    }

    async fn apply(&self, db: &Database) -> Result<Value, AdminError> {
        let mut tx = db.pool.begin().await?;
        sqlx::query("SET LOCAL search_path=pg_catalog,public,pg_temp")
            .execute(&mut *tx)
            .await?;
        let owner:bool=sqlx::query_scalar(
            "SELECT current_user=session_user AND count(*)=7 AND bool_and(c.relowner=current_user::regrole)
             FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relname IN
             ('platform_configuration','tenants','principals','principal_identities','tenant_principals','grants','audit_events')"
        ).fetch_one(&mut *tx).await?;
        if !owner {
            return Err(AdminError::OwnerRequired);
        }
        let installed: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(
            "SELECT version,success,checksum FROM _sqlx_migrations ORDER BY version",
        )
        .fetch_all(&mut *tx)
        .await?;
        let migrations = sqlx::migrate!("./migrations");
        if !installed
            .iter()
            .map(|(v, ok, d)| (*v, *ok, d.as_slice()))
            .eq(migrations
                .iter()
                .map(|m| (m.version, true, m.checksum.as_ref())))
        {
            return Err(AdminError::Conflict("migration ledger"));
        }
        sqlx::query("SELECT set_config('app.tenant_id',$1,true)")
            .bind(self.tenant_id.to_string())
            .execute(&mut *tx)
            .await?;
        // Share the installation bootstrap lock and lock order. Concurrent service
        // enrollment still competes on the unique (issuer,subject) constraint.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(0x5342_5842_4f4f_5401_i64)
            .execute(&mut *tx)
            .await?;
        let active:Option<bool>=sqlx::query_scalar(
            "SELECT cluster_epoch=$1 AND NOT safe_mode FROM platform_configuration WHERE singleton FOR SHARE"
        ).bind(self.cluster_epoch).fetch_optional(&mut *tx).await?;
        let enabled: Option<bool> =
            sqlx::query_scalar("SELECT enabled FROM tenants WHERE id=$1 FOR SHARE")
                .bind(self.tenant_id)
                .fetch_optional(&mut *tx)
                .await?;
        if active != Some(true) || enabled != Some(true) {
            return Err(AdminError::Conflict("cluster or tenant state"));
        }
        let bound: Option<(Uuid, bool)> = sqlx::query_as(
            "SELECT p.id, p.kind='USER' AND p.enabled AND i.enabled AND i.service_client_id IS NULL
             FROM principal_identities i JOIN principals p ON p.id=i.principal_id
             WHERE i.issuer=$1 AND i.subject=$2 FOR UPDATE OF p,i",
        )
        .bind(&self.issuer)
        .bind(&self.subject)
        .fetch_optional(&mut *tx)
        .await?;
        let principal = match bound {
            Some((id, true)) => {
                let aliases:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM principal_identities WHERE principal_id=$1 AND (issuer,subject)<>($2,$3))")
                    .bind(id).bind(&self.issuer).bind(&self.subject).fetch_one(&mut *tx).await?;
                if aliases {
                    return Err(AdminError::Conflict("ambiguous user identity"));
                }
                id
            }
            Some((_, false)) => return Err(AdminError::Conflict("user identity")),
            None => {
                // The chosen name belongs only to this tenant.
                let id: Uuid = sqlx::query_scalar(
                    "INSERT INTO principals(kind,display_name) VALUES('USER','User') RETURNING id",
                )
                .fetch_one(&mut *tx)
                .await?;
                sqlx::query("INSERT INTO principal_identities(principal_id,issuer,subject) VALUES($1,$2,$3)")
                    .bind(id).bind(&self.issuer).bind(&self.subject).execute(&mut *tx).await?;
                id
            }
        };
        let existing: Option<bool> = sqlx::query_scalar(
            "SELECT id=$3 AND display_name=$4 AND enabled AND service_identity_id IS NULL
             FROM tenant_principals WHERE tenant_id=$1 AND principal_id=$2 FOR UPDATE",
        )
        .bind(self.tenant_id)
        .bind(principal)
        .bind(self.registration_id)
        .bind(&self.display_name)
        .fetch_optional(&mut *tx)
        .await?;
        match existing {
            Some(false) => return Err(AdminError::Conflict("tenant registration")),
            Some(true) => (),
            None => {
                // A missing historical membership must never revive old grants.
                let prior: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM grants WHERE tenant_id=$1 AND principal_id=$2)",
                )
                .bind(self.tenant_id)
                .bind(principal)
                .fetch_one(&mut *tx)
                .await?;
                if prior {
                    return Err(AdminError::Conflict("existing permissions"));
                }
                sqlx::query("INSERT INTO tenant_principals(id,tenant_id,principal_id,display_name) VALUES($1,$2,$3,$4)")
                    .bind(self.registration_id).bind(self.tenant_id).bind(principal).bind(&self.display_name).execute(&mut *tx).await?;
                sqlx::query(
                    "INSERT INTO audit_events(tenant_id,request_id,resource_id,action,outcome,details)
                     VALUES($1,$2,$2,'users:register','SUCCEEDED',jsonb_build_object('principal_id',$3::uuid,'database_role',session_user))"
                ).bind(self.tenant_id).bind(self.registration_id).bind(principal).execute(&mut *tx).await?;
            }
        }
        tx.commit().await?;
        Ok(
            json!({"tenant_id":self.tenant_id,"registration_id":self.registration_id,"principal_id":principal,"changed":existing.is_none()}),
        )
    }
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let issuer = std::env::var("SANDBOX_OIDC_ISSUER")
        .map_err(|_| anyhow::anyhow!("SANDBOX_OIDC_ISSUER required"))?;
    let request = Registration::parse(&super::read_enrollment(&args.file)?, &issuer)?;
    if args.validate_only {
        println!(
            "{}",
            json!({"validated":true,"database_checked":false,"changed":false})
        );
        return Ok(());
    }
    let url = std::env::var("SANDBOX_ADMIN_DATABASE_URL")
        .map_err(|_| anyhow::anyhow!("SANDBOX_ADMIN_DATABASE_URL required"))?;
    let db = Database::connect_for_process(&url, 1, DatabaseProcessRole::Admin).await?;
    let result = request.apply(&db).await;
    db.pool.close().await;
    println!("{}", result?);
    Ok(())
}
