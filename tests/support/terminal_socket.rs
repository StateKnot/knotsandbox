//! Two loopback WebSocket upgrades. Kubernetes is a protocol peer only.

use axum::{
    Router, extract::WebSocketUpgrade, http::StatusCode, response::IntoResponse, routing::get,
};

use sandbox_platform::{
    gateway_runtime::VerifiedRuntime,
    terminal_transport::{TerminalAttempt, TerminalWatch},
};
use std::sync::{Arc, Mutex};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async, client_async,
    tungstenite::{
        client::IntoClientRequest,
        handshake::server::{Callback, ErrorResponse, Request, Response},
    },
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const PROTOCOL: &str = "knotsandbox.terminal.v1";
pub type Socket = WebSocketStream<TcpStream>;

pub struct Peer {
    pub user: Socket,
    pub remote: Socket,
    pub watch: TerminalWatch,
    pub cancel: CancellationToken,
}

pub async fn open(
    attempt: TerminalAttempt,
    verified: VerifiedRuntime,
    protocol: &str,
) -> anyhow::Result<Peer> {
    let session_id = attempt.session_id;
    let dispatch_attempt_id = attempt.dispatch_attempt_id;
    let namespace = attempt.namespace.clone();
    let pod = format!("sbx-ws-{}", attempt.workspace_id);
    let container = format!("workload-{}", attempt.identity.launch_id);
    let api = TcpListener::bind("127.0.0.1:0").await?;
    let mut config = kube::Config::new(format!("http://{}", api.local_addr()?).parse()?);
    config.default_retry = false;
    let kube = kube::Client::try_from(config)?;
    let (tx, result) = oneshot::channel();
    let cancel = CancellationToken::new();
    let ticket = Arc::new(Mutex::new(Some((attempt, verified, tx, cancel.clone()))));
    let handler = move |ws: WebSocketUpgrade| {
        let ticket = ticket.clone();
        let kube = kube.clone();
        async move {
            let Some((attempt, verified, report, revocation)) =
                ticket.lock().ok().and_then(|mut state| state.take())
            else {
                return StatusCode::CONFLICT.into_response();
            };
            let Ok((response, watch)) = attempt.upgrade(ws, kube, &verified, revocation) else {
                return StatusCode::FORBIDDEN.into_response();
            };
            let _ = report.send(watch);
            response
        }
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut request = format!("ws://{}/terminal", listener.local_addr()?).into_client_request()?;
    request
        .headers_mut()
        .insert("sec-websocket-protocol", protocol.parse()?);
    let stream = TcpStream::connect(listener.local_addr()?).await?;
    let server = tokio::spawn(async move {
        axum::serve(listener, Router::new().route("/terminal", get(handler))).await
    });
    let handshake = client_async(request, stream).await;
    server.abort();
    let (user, upgrade) = handshake?;
    assert_eq!(upgrade.headers()["sec-websocket-protocol"], PROTOCOL);
    let (tcp, _) = api.accept().await?;
    let remote = accept_hdr_async(
        tcp,
        VerifyExec {
            namespace,
            pod,
            container,
            session_id,
            dispatch_attempt_id,
        },
    )
    .await?;
    Ok(Peer {
        user,
        remote,
        watch: result.await?,
        cancel,
    })
}

struct VerifyExec {
    namespace: String,
    pod: String,
    container: String,
    session_id: Uuid,
    dispatch_attempt_id: Uuid,
}

impl Callback for VerifyExec {
    fn on_request(
        self,
        request: &Request,
        mut response: Response,
    ) -> Result<Response, ErrorResponse> {
        let Self {
            namespace,
            pod,
            container,
            session_id,
            dispatch_attempt_id,
        } = self;
        assert_eq!(
            request.uri().path(),
            format!("/api/v1/namespaces/{namespace}/pods/{pod}/exec")
        );
        let pairs: Vec<_> =
            url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
                .into_owned()
                .collect();
        let field = |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(field("container"), Some(container.as_str()));
        assert_eq!(field("stdin"), Some("true"));
        assert_eq!(field("stdout"), Some("true"));
        assert_eq!(field("tty"), Some("true"));
        assert_ne!(field("stderr"), Some("true"));
        assert_eq!(
            pairs
                .iter()
                .filter(|(k, _)| k == "command")
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>(),
            [
                "/usr/local/bin/sandbox-runner",
                "terminal",
                "--session-id",
                &session_id.to_string(),
                "--dispatch-attempt-id",
                &dispatch_attempt_id.to_string()
            ]
        );
        response.headers_mut().insert(
            "sec-websocket-protocol",
            axum::http::HeaderValue::from_static("v5.channel.k8s.io"),
        );
        Ok(response)
    }
}
