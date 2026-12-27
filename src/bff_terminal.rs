//! Same-origin terminal adapter. Only the dedicated terminal gateway owns
//! admission, execution, the activity slot and recovery after an uncertain exit.
use super::*;
use crate::{
    event_stream::StreamRuntime,
    request::single_header,
    terminal_transport::{PROTOCOL, resize},
};
use axum::{
    Extension,
    extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::SinkExt;
use tokio::time::{Instant, timeout};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message as Remote,
        handshake::{client::generate_key, derive_accept_key},
        protocol::Role,
    },
};

const BROWSER: &str = "knotsandbox.console.v1";
const WAIT: Duration = Duration::from_secs(5);
const DENIED: u16 = 4403;
const FAILED: u16 = 4503;
type Upstream = WebSocketStream<reqwest::Upgraded>;

#[derive(Clone)]
pub(crate) struct Available;

pub(crate) struct Gateway {
    origin: String,
    client: reqwest::Client,
}

impl Gateway {
    pub(crate) fn new(origin: String, public: &str, ca: &[u8]) -> anyhow::Result<Self> {
        let url = url::Url::parse(&origin)?;
        anyhow::ensure!(
            url.scheme() == "https"
                && url.host().is_some()
                && url.port() != Some(0)
                && url.origin().ascii_serialization() == origin
                && url.origin() != url::Url::parse(public)?.origin(),
            "terminal gateway requires a distinct canonical HTTPS origin"
        );
        let client = reqwest::Client::builder()
            .https_only(true)
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_pem(ca)?)
            .connect_timeout(Duration::from_secs(3))
            .build()?;
        Ok(Self { origin, client })
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Frame {
    Start {
        tenant_id: Uuid,
        principal_id: Uuid,
        csrf_token: String,
        instance_id: Uuid,
        confirm_stop_instance_id: Uuid,
        spec_version: i64,
        idempotency_key: Uuid,
        duration_seconds: i64,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ticket {
    session_id: Uuid,
    ticket: String,
    ticket_expires_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

pub(super) async fn connect(
    State(runtime): State<Arc<BrowserRuntime>>,
    Extension(streams): Extension<StreamRuntime>,
    method: Method,
    uri: axum::http::Uri,
    version: axum::http::Version,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    runtime.origin(&headers, true)?;
    if method != Method::GET
        || uri.query().is_some()
        || version != axum::http::Version::HTTP_11
        || ["authorization", "x-terminal-ticket", "transfer-encoding"]
            .iter()
            .any(|&k| headers.contains_key(k))
        || headers.contains_key("content-length")
            && single_header(&headers, "content-length")? != "0"
        || headers.contains_key("sec-fetch-site")
            && single_header(&headers, "sec-fetch-site")? != "same-origin"
        || single_header(&headers, "sec-websocket-protocol")? != BROWSER
        || single_header(&headers, "sec-websocket-version")? != "13"
        || !single_header(&headers, "upgrade")?.eq_ignore_ascii_case("websocket")
        || !single_header(&headers, "connection")?
            .split(',')
            .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
        || !matches!(STANDARD.decode(single_header(&headers,"sec-websocket-key")?),Ok(key) if key.len()==16)
    {
        return Err(ApiError::forbidden());
    }
    let hash = hash_cookie(&cookie(&headers, SESSION_COOKIE)?.ok_or_else(rejected)?)?;
    let record = runtime
        .app
        .database
        .browser_session_read(&hash, false)
        .await?
        .filter(|r| r.status == "ACTIVE")
        .ok_or_else(rejected)?;
    let permit = streams.acquire_for(record.tenant_id, record.principal_id)?;
    let shutdown = streams.shutdown_token();
    let binding = Binding {
        runtime,
        hash,
        id: record.id,
        tenant: record.tenant_id,
        principal: record.principal_id,
        epoch: record.cluster_epoch,
    };
    Ok(ws
        .protocols([BROWSER])
        .read_buffer_size(8192)
        .write_buffer_size(0)
        .max_write_buffer_size(128 * 1024)
        .max_frame_size(32768)
        .max_message_size(32768)
        .on_upgrade(move |mut socket| async move {
            let _permit = permit;
            let result = tokio::select! {
                biased;
                () = shutdown.cancelled() => Err(FAILED),
                result = binding.run(&mut socket, &record.csrf_hash) => result,
            };
            // Drop upstream first. A close is never a process-exit receipt.
            let _ = timeout(
                WAIT,
                socket.send(Message::Close(Some(CloseFrame {
                    code: result.err().unwrap_or(1000),
                    reason: "".into(),
                }))),
            )
            .await;
        }))
}

struct Binding {
    runtime: Arc<BrowserRuntime>,
    hash: String,
    id: Uuid,
    tenant: Uuid,
    principal: Uuid,
    epoch: Uuid,
}
impl Binding {
    fn matches(&self, r: &SessionRecord) -> bool {
        r.status == "ACTIVE"
            && r.id == self.id
            && r.tenant_id == self.tenant
            && r.principal_id == self.principal
            && r.cluster_epoch == self.epoch
    }
    async fn check(&self) -> Result<(), u16> {
        match timeout(
            Duration::from_secs(2),
            self.runtime
                .app
                .database
                .browser_session_read(&self.hash, false),
        )
        .await
        {
            Ok(Ok(Some(r))) if self.matches(&r) => Ok(()),
            _ => Err(DENIED),
        }
    }
    async fn watch(&self) -> Result<(), u16> {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            self.check().await?;
        }
    }
    async fn run(&self, socket: &mut WebSocket, csrf: &str) -> Result<(), u16> {
        let first = match timeout(WAIT, socket.recv()).await {
            Ok(Some(Ok(Message::Text(text)))) if text.len() <= 1024 => text,
            _ => return Err(DENIED),
        };
        let frame = serde_json::from_str(&first).map_err(|_| DENIED)?;
        let (mut upstream, expiry) = tokio::select! {
            biased;
            _ = socket.recv() => return Err(DENIED),
            result = timeout(Duration::from_secs(15), self.open(frame, csrf)) => result.map_err(|_| FAILED)??,
        };
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(expiry) => Err(4408),
            result = self.watch() => result,
            result = relay(socket, &mut upstream) => result,
        }
    }
    async fn open(&self, frame: Frame, csrf: &str) -> Result<(Upstream, Instant), u16> {
        let Frame::Start {
            tenant_id,
            principal_id,
            csrf_token,
            instance_id,
            confirm_stop_instance_id,
            spec_version,
            idempotency_key,
            duration_seconds,
        } = frame;
        if hash_cookie(&csrf_token).map_err(|_| DENIED)? != csrf
            || tenant_id != self.tenant
            || principal_id != self.principal
            || instance_id.is_nil()
            || instance_id != confirm_stop_instance_id
            || spec_version < 1
            || idempotency_key.is_nil()
            || !(1..=3600).contains(&duration_seconds)
        {
            return Err(DENIED);
        }
        let gateway = self.runtime.config.terminal.as_ref().ok_or(FAILED)?;
        let (session, payload) = self
            .runtime
            .credentials(&self.hash)
            .await
            .map_err(|_| DENIED)?;
        let bound = session
            .access_expires_at
            .min(session.absolute_expires_at)
            .min(session.idle_expires_at);
        if !self.matches(&session)
            || session.csrf_hash != csrf
            || Utc::now() + chrono::Duration::seconds(duration_seconds) > bound
        {
            return Err(DENIED);
        }
        let base = format!(
            "{}/v1/instances/{instance_id}/terminal-sessions",
            gateway.origin
        );
        let auth = |req: reqwest::RequestBuilder| {
            req.bearer_auth(&payload.tokens.access_token)
                .header("x-tenant-id", tenant_id.to_string())
        };
        let response = auth(gateway.client.post(&base))
            .header("if-match", format!("\"{spec_version}\""))
            .header("idempotency-key", idempotency_key.to_string())
            .json(&serde_json::json!({"duration_seconds":duration_seconds}))
            .send()
            .await
            .map_err(|_| FAILED)?;
        let ticket = read_ticket(response).await?;
        self.check().await?;
        let now = Utc::now();
        if ticket.session_id.is_nil()
            || ticket.ticket_expires_at <= now
            || ticket.ticket_expires_at > ticket.expires_at
            || ticket.expires_at > bound
            || ticket.expires_at > now + chrono::Duration::seconds(duration_seconds)
            || token_hash(ticket.ticket.strip_prefix("kst1.").ok_or(FAILED)?).is_err()
        {
            return Err(FAILED);
        }
        let expiry = Instant::now() + (ticket.expires_at - now).to_std().map_err(|_| FAILED)?;
        let key = generate_key();
        let mut secret = HeaderValue::from_str(&ticket.ticket).map_err(|_| FAILED)?;
        secret.set_sensitive(true);
        let response = auth(
            gateway
                .client
                .get(format!("{base}/{}/connect", ticket.session_id)),
        )
        .header("x-terminal-ticket", secret)
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", &key)
        .header("sec-websocket-protocol", PROTOCOL)
        .send()
        .await
        .map_err(|_| FAILED)?;
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            return Err(failure(response.status()));
        }
        let h = response.headers();
        let one = |name| single_header(h, name).map_err(|_| FAILED);
        if !one("connection")?.eq_ignore_ascii_case("upgrade")
            || !one("upgrade")?.eq_ignore_ascii_case("websocket")
            || one("sec-websocket-protocol")? != PROTOCOL
            || h.contains_key("sec-websocket-extensions")
            || one("sec-websocket-accept")? != derive_accept_key(key.as_bytes())
        {
            return Err(FAILED);
        }
        let io = response.upgrade().await.map_err(|_| FAILED)?;
        let remote = WebSocketStream::from_raw_socket(
            io,
            Role::Client,
            Some(crate::gateway_transport::bounded_config()),
        )
        .await;
        self.check().await?;
        Ok((remote, expiry))
    }
}

fn failure(status: StatusCode) -> u16 {
    match status.as_u16() {
        401 | 403 => DENIED,
        409 | 412 => 4409,
        429 => 4429,
        _ => FAILED,
    }
}

async fn read_ticket(mut response: reqwest::Response) -> Result<Ticket, u16> {
    if response.status() != StatusCode::CREATED {
        return Err(failure(response.status()));
    }
    let h = response.headers();
    if single_header(h, "cache-control").map_err(|_| FAILED)? != "no-store"
        || single_header(h, "content-type").map_err(|_| FAILED)? != "application/json"
    {
        return Err(FAILED);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| FAILED)? {
        if body.len() + chunk.len() > 4096 {
            return Err(FAILED);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| FAILED)
}

async fn send<E>(write: impl Future<Output = Result<(), E>>) -> Result<(), u16> {
    timeout(WAIT, write)
        .await
        .map_err(|_| FAILED)?
        .map_err(|_| FAILED)
}

async fn relay(browser: &mut WebSocket, remote: &mut Upstream) -> Result<(), u16> {
    send(browser.send(Message::Text(r#"{"type":"ready"}"#.into()))).await?;
    loop {
        tokio::select! {
            message = browser.recv() => {
                let outgoing = match message {
                    Some(Ok(Message::Binary(data))) if !data.is_empty() => Remote::Binary(data),
                    Some(Ok(Message::Text(text))) if resize(&text).is_ok() => Remote::Text(text.as_str().into()),
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    Some(Ok(Message::Close(_))) | None => return Ok(()),
                    _ => return Err(4400),
                };
                send(remote.send(outgoing)).await?;
            }
            message = remote.next() => {
                let data = match message {
                    Some(Ok(Remote::Binary(data))) if !data.is_empty() => data,
                    Some(Ok(Remote::Ping(_) | Remote::Pong(_))) => continue,
                    Some(Ok(Remote::Close(_))) => return Ok(()),
                    _ => return Err(FAILED),
                };
                send(browser.send(Message::Binary(data))).await?;
            }
        }
    }
}
