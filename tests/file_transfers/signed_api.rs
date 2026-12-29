use super::cloud_support;
use crate::support::Fixture;
use anyhow::Context;
use sandbox_platform::file_transfer::path::MAX_FILE_BYTES;
use std::sync::Arc;
use uuid::Uuid;

pub(super) struct SignedApi {
    pub(super) origin: String,
    pub(super) token: String,
    shutdown: tokio_util::sync::CancellationToken,
    api: tokio::task::JoinHandle<std::io::Result<()>>,
    jwks_task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for SignedApi {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.api.abort();
        self.jwks_task.abort();
    }
}

pub(super) async fn signed_api(
    f: &Fixture,
    cloud: &cloud_support::Cloud,
    output_reader: Option<Arc<sandbox_platform::output_store::OssOutputReader>>,
) -> anyhow::Result<SignedApi> {
    use axum::{Router, routing::get};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use sandbox_platform::{
        api::{AppState, router_with_components},
        auth::{AuthConfig, JwtAuthenticator},
        file_api::FileApiRuntime,
    };
    let mut tx = f.owner_transaction().await?;
    sqlx::query("INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,'capabilities:read')")
        .bind(f.actor.tenant_id).bind(f.request.project_id).bind(f.actor.principal_id).execute(&mut *tx).await?;
    tx.commit().await?;
    let jwk: serde_json::Value = serde_json::from_str(include_str!("../fixtures/auth/jwk-a.json"))?;
    let kid = jwk["kid"].as_str().context("kid")?.to_owned();
    let keys = serde_json::json!({"keys":[jwk]});
    let jwks = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let jwks_addr = jwks.local_addr()?;
    let jwks_task = tokio::spawn(async move {
        axum::serve(
            jwks,
            Router::new().route(
                "/jwks",
                get(move || {
                    let keys = keys.clone();
                    async move { axum::Json(keys) }
                }),
            ),
        )
        .await
    });
    let auth = JwtAuthenticator::new(AuthConfig {
        scope_profile: Default::default(),
        issuer: "https://issuer.example.test".into(),
        audience: "sandbox-api".into(),
        jwks_url: format!("http://{jwks_addr}/jwks"),
        required_scopes: vec!["sandbox:access".into()],
        jwks_ttl_seconds: 300,
        clock_skew_seconds: 0,
        allow_loopback_http: true,
        max_token_lifetime_seconds: 300,
    })?;
    let app = Arc::new(AppState {
        output_reader,
        metrics: None,
        cursor_signer: sandbox_platform::history::CursorSigner::from_json(include_str!(
            "../fixtures/history/cursor-keys.json"
        ))?,
        database: f.database.clone(),
        auth,
        default_ttl_seconds: 300,
        max_ttl_seconds: 86400,
    });
    let files = Arc::new(FileApiRuntime {
        app: app.clone(),
        writer: cloud.writer(),
        reader: cloud.reader(),
        max_file_bytes: MAX_FILE_BYTES,
    });
    files.check_schema().await?;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let routes = router_with_components(app, shutdown.clone(), None, Some(files));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let api = tokio::spawn(async move { axum::serve(listener, routes).await });
    let mut header = Header::new(Algorithm::RS256);
    header.typ = Some("at+jwt".into());
    header.kid = Some(kid);
    let now = chrono::Utc::now().timestamp();
    let token = encode(
        &header,
        &serde_json::json!({"iss":"https://issuer.example.test","sub":f.actor.principal_id.to_string(),"aud":"sandbox-api","client_id":"file-transfer-fixture","jti":Uuid::new_v4(),"iat":now,"exp":now+300,"scope":"sandbox:access"}),
        &EncodingKey::from_rsa_der(include_bytes!("../fixtures/auth/rsa-a.der")),
    )?;
    Ok(SignedApi {
        origin,
        token,
        api,
        jwks_task,
        shutdown,
    })
}
