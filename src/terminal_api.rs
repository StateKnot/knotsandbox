//! Independent bearer-only terminal listener. It never accepts browser cookies
//! or a user-selected cluster destination. The management API owns no kube client.
use crate::{
    api::{request_boundary, verify_bearer},
    auth::JwtAuthenticator,
    db::{Actor, Database},
    error::ApiError,
    gateway_runtime::GatewayRuntime,
    request,
    runtime::KubernetesRuntime,
    runtime_manifest::RuntimeManifestConfig,
    terminal_ledger::PortTarget,
    terminal_transport::{PORT_PROTOCOL, PROTOCOL},
};
use axum::extract::{FromRequestParts, ws::WebSocketUpgrade};
use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode, Uri},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use uuid::Uuid;

pub struct TerminalGateway {
    database: Database,
    auth: JwtAuthenticator,
    verifier: GatewayRuntime,
    kube: kube::Client,
    permits: Arc<Semaphore>,
    shutdown: CancellationToken,
    sessions: TaskTracker,
}
impl TerminalGateway {
    pub async fn new(
        database: Database,
        auth: JwtAuthenticator,
        runtime: KubernetesRuntime,
        manifests: RuntimeManifestConfig,
        certification: String,
        limit: usize,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            (1..=32).contains(&limit),
            "Terminal concurrency must be 1..=32"
        );
        anyhow::ensure!(
            !certification.trim().is_empty()
                && certification.len() <= 128
                && !certification.chars().any(char::is_control),
            "Terminal deployment certification required"
        );
        let allowed:bool=sqlx::query_scalar("SELECT current_user='sandbox_terminal' AND session_user=current_user
            AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE current_user::regrole IN (member,roleid))
            AND has_column_privilege('terminal_sessions','request_key_hash','INSERT')
            AND has_column_privilege('terminal_sessions','port_approval_id','INSERT')
            AND has_table_privilege('instance_port_approvals','SELECT')
            AND NOT has_any_column_privilege('instance_port_approvals','INSERT,UPDATE')
            AND NOT has_table_privilege('instance_port_approvals','DELETE,TRUNCATE')
            AND has_column_privilege('terminal_sessions','supervisor_until','UPDATE')
            AND NOT has_column_privilege('terminal_sessions','exec_admitted_at','UPDATE')
            AND NOT has_column_privilege('terminal_sessions','termination_proof_id','UPDATE')
            AND NOT has_any_column_privilege('grants','INSERT,UPDATE')
            AND NOT has_any_column_privilege('quota_accounts','UPDATE')")
            .fetch_one(&database.pool).await?;
        anyhow::ensure!(
            allowed,
            "terminal requires dedicated sandbox_terminal grants"
        );
        let kube = runtime.client_clone();
        Ok(Self {
            database,
            auth,
            kube,
            verifier: GatewayRuntime::new(runtime, manifests, certification),
            permits: Arc::new(Semaphore::new(limit)),
            shutdown,
            sessions: TaskTracker::new(),
        })
    }
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/health/live", get(|| async { StatusCode::NO_CONTENT }))
            .route("/health/ready", get(ready))
            .route("/v1/instances/{id}/terminal-sessions", post(issue))
            .route(
                "/v1/instances/{id}/terminal-sessions/{sid}/connect",
                get(connect::<false>),
            )
            .route("/v1/instances/{id}/port-sessions", post(issue_port))
            .route(
                "/v1/instances/{id}/port-sessions/{sid}/connect",
                get(connect::<true>),
            )
            .layer(DefaultBodyLimit::max(1024))
            .layer(middleware::from_fn(request_boundary))
            .with_state(self.clone())
    }
    pub async fn drain(&self) {
        self.shutdown.cancel();
        self.sessions.close();
        self.sessions.wait().await;
    }
    async fn actor(&self, headers: &HeaderMap, uri: &Uri) -> Result<Actor, ApiError> {
        if self.shutdown.is_cancelled() {
            return Err(unavailable());
        }
        if uri.query().is_some() || headers.contains_key("origin") || headers.contains_key("cookie")
        {
            return Err(ApiError::invalid(
                "Terminal requests require a direct bearer client without query parameters",
            ));
        }
        let identity = verify_bearer(&self.auth, headers).await?;
        self.database
            .resolve_actor(
                &identity,
                request::tenant_id(headers)?,
                crate::error::request_id(),
            )
            .await
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    duration_seconds: i64,
}

async fn issue(
    State(service): State<Arc<TerminalGateway>>,
    headers: HeaderMap,
    uri: Uri,
    path: Result<Path<Uuid>, PathRejection>,
    body: Result<Json<Issue>, JsonRejection>,
) -> Result<Response, ApiError> {
    let actor = service.actor(&headers, &uri).await?;
    let Path(id) = path.map_err(|_| ApiError::invalid("Invalid instance ID"))?;
    let Json(body) = body
        .map_err(|e| ApiError::new(e.status(), "INVALID_JSON", "Expected duration_seconds only"))?;
    issue_for(&service, &headers, &actor, id, body.duration_seconds, None).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortIssue {
    approval_id: Uuid,
    port: u16,
    duration_seconds: i64,
}

async fn issue_port(
    State(service): State<Arc<TerminalGateway>>,
    headers: HeaderMap,
    uri: Uri,
    path: Result<Path<Uuid>, PathRejection>,
    body: Result<Json<PortIssue>, JsonRejection>,
) -> Result<Response, ApiError> {
    let actor = service.actor(&headers, &uri).await?;
    let Path(id) = path.map_err(|_| ApiError::invalid("Invalid instance ID"))?;
    let Json(body) = body.map_err(|error| {
        let status = match error.status() {
            StatusCode::UNPROCESSABLE_ENTITY => StatusCode::BAD_REQUEST,
            status => status,
        };
        ApiError::new(
            status,
            "INVALID_JSON",
            "Expected approval_id, port and duration_seconds",
        )
    })?;
    if body.approval_id.is_nil() || body.port < 1024 {
        return Err(ApiError::invalid("Invalid approved port"));
    }
    let target = PortTarget {
        approval_id: body.approval_id,
        port: body.port,
    };
    issue_for(
        &service,
        &headers,
        &actor,
        id,
        body.duration_seconds,
        Some(target),
    )
    .await
}

async fn issue_for(
    service: &TerminalGateway,
    headers: &HeaderMap,
    actor: &Actor,
    id: Uuid,
    seconds: i64,
    target: Option<PortTarget>,
) -> Result<Response, ApiError> {
    let t = service
        .database
        .issue_ticket(
            actor,
            id,
            request::expected_version(headers)?,
            seconds,
            Some(request::idempotency_key(headers)?),
            target,
        )
        .await?;
    Ok((StatusCode::CREATED,Json(serde_json::json!({
         "session_id":t.session_id,"ticket":t.secret(),"ticket_expires_at":t.ticket_expires_at,"expires_at":t.expires_at
    }))).into_response())
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "TERMINAL_UNAVAILABLE",
        "Terminal runtime is unavailable",
    )
}
async fn ready(State(service): State<Arc<TerminalGateway>>) -> Result<StatusCode, ApiError> {
    let enabled = sqlx::query_scalar::<_, bool>(
        "SELECT NOT safe_mode FROM platform_configuration WHERE singleton",
    )
    .fetch_optional(&service.database.pool)
    .await?;
    if service.shutdown.is_cancelled() || enabled != Some(true) {
        return Err(unavailable());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn connect<const PORT: bool>(
    State(service): State<Arc<TerminalGateway>>,
    path: Result<Path<(Uuid, Uuid)>, PathRejection>,
    request: axum::extract::Request,
) -> Result<Response, ApiError> {
    let Path((id, sid)) = path.map_err(|_| ApiError::invalid("Invalid terminal path"))?;
    let (mut parts, _) = request.into_parts();
    let headers = &parts.headers;
    let actor = service.actor(headers, &parts.uri).await?;
    let invalid = || ApiError::invalid("Expected a matching v1 WebSocket upgrade");
    let (protocol, header, other) = if PORT {
        (PORT_PROTOCOL, "x-port-ticket", "x-terminal-ticket")
    } else {
        (PROTOCOL, "x-terminal-ticket", "x-port-ticket")
    };
    // Reject ambiguous, body-carrying and malformed handshakes before
    // consuming a ticket. Even an abandoned upgrade could force a VM stop.
    if parts.method != axum::http::Method::GET
        || parts.version != axum::http::Version::HTTP_11
        || headers.contains_key("transfer-encoding")
        || headers.contains_key("content-length")
            && request::single_header(headers, "content-length")? != "0"
        || request::single_header(headers, "sec-websocket-protocol")? != protocol
        || headers.contains_key(other)
        || request::single_header(headers, "sec-websocket-version")? != "13"
        || !request::single_header(headers, "upgrade")?.eq_ignore_ascii_case("websocket")
        || !request::single_header(headers, "connection")?
            .split(',')
            .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
        || STANDARD
            .decode(request::single_header(headers, "sec-websocket-key")?)
            .map_err(|_| invalid())?
            .len()
            != 16
    {
        return Err(invalid());
    }
    let ticket = request::single_header(headers, header)?.to_owned();
    let ws = WebSocketUpgrade::from_request_parts(&mut parts, &())
        .await
        .map_err(|_| invalid())?;
    let permit = service.permits.clone().try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "TERMINAL_CAPACITY",
            "Terminal concurrency limit reached",
        )
    })?;
    let db = &service.database;
    let (context, known) = db.terminal_runtime(&actor, id, sid, &ticket, PORT).await?;
    let (verified, node_uid) = Box::pin(service.verifier.verify_with_node(&context, &known))
        .await
        .map_err(|_| unavailable())?;
    if service.shutdown.is_cancelled() {
        return Err(unavailable());
    }
    let mut lease = db.redeem_ticket(&actor, id, sid, &ticket, PORT).await?;
    let cancel = service.shutdown.child_token();
    let upgraded = lease.take_interactive().and_then(|(attempt, port)| {
        attempt
            .upgrade_for(ws, service.kube.clone(), &verified, cancel.clone(), port)
            .ok()
    });
    let Some((response, watch)) = upgraded else {
        db.interrupt_terminal(&lease).await?;
        return Err(unavailable());
    };
    let database = db.clone();
    let gateway = service.clone();
    service.sessions.spawn(async move{
        let _permit=permit;
        let mut supervisor=Box::pin(database.supervise_terminal(&lease,watch));
        // No SQL transaction or client input participates in live verification.
        // Keep supervising the cancelled relay until it records an interruption.
        let monitor=async {
            use tokio::time::{sleep,timeout,Duration};
            loop {
                sleep(Duration::from_secs(2)).await;
                let verify=gateway.verifier.verify_with_node(&context,&known);
                match timeout(Duration::from_secs(5),Box::pin(verify)).await{
                    Ok(Ok((current,uid))) if current.identity==verified.identity && uid==node_uid=>{},
                    _=>break,
                }
            }
        };
        let outcome=tokio::select!{
            result=&mut supervisor=>result,
            _=monitor, if PORT=>{cancel.cancel();supervisor.await}
        };
        if outcome.is_err(){
            tracing::warn!(session_id=%lease.session_id(),"terminal ended without verified settlement");
        }
    });
    Ok(response)
}
