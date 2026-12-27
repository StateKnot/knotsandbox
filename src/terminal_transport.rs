//! One authorized PTY or approved loopback TCP attempt. The caller owns ticket redemption, launch
//! verification, the activity slot, revocation and durable safety-stop recovery.
//! No local disconnect, guest output or WebSocket close proves a remote exit.
use crate::{
    execution::DispatchIdentity,
    gateway_protocol::process_exit_from_kubernetes_status,
    gateway_runtime::VerifiedRuntime,
    gateway_transport::bounded_config,
    runtime_manifest::{container_name, pod_name},
};
use axum::{
    extract::ws::{Message as User, WebSocket, WebSocketUpgrade},
    response::Response,
};
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use k8s_openapi::{api::core::v1::Pod, apimachinery::pkg::apis::meta::v1::Status};
use kube::{Api, Client, api::AttachParams};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::oneshot,
    time::{Duration, timeout},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message as Remote, protocol::Role},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const PORT_PROTOCOL: &str = "knotsandbox.port.v1";
pub const PROTOCOL: &str = "knotsandbox.terminal.v1";
const INPUT: usize = 32 * 1024;
const STATUS: usize = 16 * 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Trusted persisted fields. Never deserialize this from the client.
pub struct TerminalAttempt {
    pub session_id: Uuid,
    pub dispatch_attempt_id: Uuid,
    pub workspace_id: Uuid,
    pub namespace: String,
    pub identity: DispatchIdentity,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TerminalError {
    #[error("terminal launch binding does not match")]
    Binding,
    #[error("terminal expired")]
    Expired,
    #[error("terminal authorization ended")]
    Revoked,
    #[error("terminal protocol violation")]
    Protocol,
    #[error("terminal disconnected without verified exit")]
    Interrupted,
    #[error("terminal peer did not drain output")]
    SlowPeer,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TerminalExit {
    session_id: Uuid,
    dispatch_attempt_id: Uuid,
    identity: DispatchIdentity,
    process_exit_code: i32,
}

impl TerminalExit {
    /// Compare with the locked session and current launch before settling.
    /// This proves the exit of the attached process only.
    pub fn exit_for(
        &self,
        session_id: Uuid,
        attempt: Uuid,
        identity: DispatchIdentity,
    ) -> Option<i32> {
        (self.session_id == session_id
            && self.dispatch_attempt_id == attempt
            && self.identity == identity)
            .then_some(self.process_exit_code)
    }
}

type Outcome = Result<TerminalExit, TerminalError>;

/// The supervisor must keep polling until the outcome is durably reconciled.
/// Dropping the receiver also tears down the upgraded transport.
#[must_use]
pub struct TerminalWatch {
    result: oneshot::Receiver<Outcome>,
    session_id: Uuid,
    dispatch_attempt_id: Uuid,
}
impl TerminalWatch {
    pub(crate) fn belongs_to(&self, session_id: Uuid, attempt_id: Uuid) -> bool {
        (self.session_id, self.dispatch_attempt_id) == (session_id, attempt_id)
    }
    pub async fn wait(self) -> Outcome {
        self.result.await.unwrap_or(Err(TerminalError::Interrupted))
    }
}

impl TerminalAttempt {
    /// Consume one already authorized attempt. Use a non-retrying Kubernetes
    /// client. A failed upgrade does not entitle the caller to retry this ID.
    pub fn upgrade(
        self,
        ws: WebSocketUpgrade,
        client: Client,
        verified: &VerifiedRuntime,
        revoked: CancellationToken,
    ) -> Result<(Response, TerminalWatch), TerminalError> {
        self.upgrade_for(ws, client, verified, revoked, None)
    }
    pub(crate) fn upgrade_for(
        self,
        ws: WebSocketUpgrade,
        client: Client,
        verified: &VerifiedRuntime,
        revoked: CancellationToken,
        port: Option<u16>,
    ) -> Result<(Response, TerminalWatch), TerminalError> {
        let remaining = (self.expires_at - Utc::now())
            .to_std()
            .map_err(|_| TerminalError::Expired)?;
        if remaining.is_zero() || remaining > Duration::from_secs(3600) {
            return Err(TerminalError::Expired);
        }
        let deadline = tokio::time::Instant::now() + remaining;
        if revoked.is_cancelled() {
            return Err(TerminalError::Revoked);
        }
        let ws = ws.protocols([if port.is_some() {
            PORT_PROTOCOL
        } else {
            PROTOCOL
        }]);
        if ws.selected_protocol().is_none() {
            return Err(TerminalError::Protocol);
        }
        let request = self.exec_request(client.clone(), verified, port)?;
        let (mut tx, rx) = oneshot::channel();
        let watch = TerminalWatch {
            result: rx,
            session_id: self.session_id,
            dispatch_attempt_id: self.dispatch_attempt_id,
        };
        let response = ws
            .read_buffer_size(8192)
            .write_buffer_size(0)
            .max_write_buffer_size(128 * 1024)
            .max_message_size(INPUT)
            .max_frame_size(INPUT)
            .on_upgrade(move |socket| async move {
                let transfer = async {
                    let connection = client
                        .connect(request)
                        .await
                        .map_err(|_| TerminalError::Interrupted)?;
                    if !connection.supports_stream_close() {
                        return Err(TerminalError::Protocol);
                    }
                    let remote = WebSocketStream::from_raw_socket(
                        connection.into_stream().into_inner(),
                        Role::Client,
                        Some(bounded_config()),
                    )
                    .await;
                    let process_exit_code = relay(socket, remote, port.is_some()).await?;
                    Ok(TerminalExit {
                        session_id: self.session_id,
                        dispatch_attempt_id: self.dispatch_attempt_id,
                        identity: self.identity,
                        process_exit_code,
                    })
                };
                let outcome = tokio::select! {
                    biased;
                    _ = tx.closed() => return,
                    _ = revoked.cancelled() => Err(TerminalError::Revoked),
                    _ = tokio::time::sleep_until(deadline) => Err(TerminalError::Expired),
                    result = transfer => result,
                };
                let _ = tx.send(outcome);
            });
        Ok((response, watch))
    }

    fn exec_request(
        &self,
        client: Client,
        verified: &VerifiedRuntime,
        port: Option<u16>,
    ) -> Result<axum::http::Request<Vec<u8>>, TerminalError> {
        let id = self.identity;
        let namespace = self.namespace.as_bytes();
        if id != verified.identity
            || id.runtime_generation < 1
            || [
                self.workspace_id,
                self.session_id,
                self.dispatch_attempt_id,
                id.launch_id,
                id.pod_uid,
                id.cluster_epoch,
            ]
            .iter()
            .any(Uuid::is_nil)
            || namespace.is_empty()
            || namespace.len() > 63
            || namespace.first() == Some(&b'-')
            || namespace.last() == Some(&b'-')
            || !namespace
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            || verified.namespace != self.namespace
            || verified.container != container_name(id.launch_id)
            || verified.pod_name != pod_name(self.workspace_id)
        {
            return Err(TerminalError::Binding);
        }
        let api: Api<Pod> = Api::namespaced(client, &self.namespace);
        let params = AttachParams {
            container: Some(verified.container.clone()),
            stdin: true,
            stdout: true,
            stderr: false,
            tty: port.is_none(),
            ..Default::default()
        };
        let mut command = vec![
            "/usr/local/bin/sandbox-runner".to_owned(),
            if port.is_some() { "port" } else { "terminal" }.into(),
            "--session-id".into(),
            self.session_id.to_string(),
            "--dispatch-attempt-id".into(),
            self.dispatch_attempt_id.to_string(),
        ];
        if let Some(port) = port {
            command.extend([
                "--port".into(),
                port.to_string(),
                "--expires-at-ms".into(),
                self.expires_at.timestamp_millis().to_string(),
            ]);
        }
        kube::core::Request::new(api.resource_url())
            .exec(&verified.pod_name, command, &params)
            .map_err(|_| TerminalError::Binding)
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Control {
    Resize { cols: u16, rows: u16 },
}

pub(crate) fn resize(json: &str) -> Result<(u16, u16), TerminalError> {
    if json.len() > 128 {
        return Err(TerminalError::Protocol);
    }
    let Control::Resize { cols, rows } =
        serde_json::from_str(json).map_err(|_| TerminalError::Protocol)?;
    if !(1..=4096).contains(&cols) || !(1..=4096).contains(&rows) {
        return Err(TerminalError::Protocol);
    }
    Ok((cols, rows))
}

fn input(message: User) -> Result<Option<Remote>, TerminalError> {
    let mut bytes = Vec::new();
    match message {
        User::Binary(raw) if !raw.is_empty() && raw.len() <= INPUT => {
            bytes.push(0);
            bytes.extend_from_slice(&raw);
        }
        User::Text(json) => {
            let (cols, rows) = resize(json.as_str())?;
            bytes.push(4);
            serde_json::to_writer(
                &mut bytes,
                &kube::api::TerminalSize {
                    width: cols,
                    height: rows,
                },
            )
            .map_err(|_| TerminalError::Protocol)?;
        }
        User::Ping(_) | User::Pong(_) => return Ok(None),
        User::Close(_) => return Err(TerminalError::Interrupted),
        _ => return Err(TerminalError::Protocol),
    }
    Ok(Some(Remote::Binary(bytes.into())))
}

#[derive(Default)]
struct Output {
    status: Vec<u8>,
    stdout_closed: bool,
    status_closed: bool,
}

impl Output {
    fn decode(&mut self, bytes: axum::body::Bytes) -> Result<Option<User>, TerminalError> {
        let (&channel, data) = bytes.split_first().ok_or(TerminalError::Protocol)?;
        match channel {
            1 if !self.stdout_closed => return Ok(Some(User::Binary(bytes.slice(1..)))),
            3 if !self.status_closed && self.status.len() + data.len() <= STATUS => {
                self.status.extend_from_slice(data);
            }
            255 if data == [1] && !self.stdout_closed => self.stdout_closed = true,
            255 if data == [3] && !self.status_closed => self.status_closed = true,
            _ => return Err(TerminalError::Protocol),
        }
        Ok(None)
    }

    fn exit_code(self) -> Result<i32, TerminalError> {
        let status: Status =
            serde_json::from_slice(&self.status).map_err(|_| TerminalError::Interrupted)?;
        process_exit_from_kubernetes_status(&status).ok_or(TerminalError::Interrupted)
    }
}

// No per-client queue. Backpressure propagates through a single bounded
// message in either direction. The supervisor's cancellation covers writes.
async fn relay<S: AsyncRead + AsyncWrite + Unpin>(
    mut user: WebSocket,
    mut remote: WebSocketStream<S>,
    port: bool,
) -> Result<i32, TerminalError> {
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
    let mut output = Output::default();
    let mut ended = false;
    loop {
        tokio::select! {
            item = user.recv() => {
                let message = item.and_then(Result::ok).ok_or(TerminalError::Interrupted)?;
                let frame=match message{
                    User::Text(text) if port && !ended && text.as_str()==r#"{"type":"end"}"#=>{
                        ended=true;
                        Some(Remote::Binary(vec![255,0].into()))
                    }
                    User::Text(_) if port=>return Err(TerminalError::Protocol),
                    User::Binary(_) if ended=>return Err(TerminalError::Protocol),
                    other=>input(other)?,
                };
                if let Some(frame) = frame {
                    timeout(WRITE_TIMEOUT, remote.send(frame)).await
                        .map_err(|_| TerminalError::SlowPeer)?
                        .map_err(|_| TerminalError::Interrupted)?;
                }
            }
            item = remote.next() => {
                match item {
                    Some(Ok(Remote::Binary(bytes))) => {
                        if let Some(frame) = output.decode(bytes)? {
                            timeout(WRITE_TIMEOUT, user.send(frame)).await
                                .map_err(|_| TerminalError::SlowPeer)?
                                .map_err(|_| TerminalError::Interrupted)?;
                        }
                    }
                    Some(Ok(Remote::Ping(_) | Remote::Pong(_))) => {}
                    Some(Ok(Remote::Close(frame))) => {
                        if frame.is_some_and(|f| f.code != CloseCode::Normal) {
                            return Err(TerminalError::Interrupted);
                        }
                        break;
                    }
                    Some(Ok(_)) => return Err(TerminalError::Protocol),
                    _ => return Err(TerminalError::Interrupted),
                }
            }
        }
    }
    let code = output.exit_code()?;
    let _ = timeout(WRITE_TIMEOUT, user.send(User::Close(None))).await;
    Ok(code)
}
