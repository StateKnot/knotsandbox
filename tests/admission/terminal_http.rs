//! Real signed client requests to the terminal gateway, disposable PostgreSQL.
use super::*;
use axum::{Router, routing::get};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use std::{
    process::Stdio,
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

struct Server {
    runtime: ConnectRuntime,
    base: String,
    header: Header,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    child: tokio::process::Child,
    client: reqwest::Client,
    ca: std::path::PathBuf,
    tls: tokio_rustls::TlsConnector,
    _files: tempfile::TempDir,
    replaced: Arc<AtomicBool>,
    replaced_node: Arc<AtomicBool>,
}
impl Drop for Server {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
impl Server {
    async fn start() -> anyhow::Result<Self> {
        let runtime = Box::pin(connect_runtime(
            chrono::Utc::now() + chrono::Duration::days(2),
        ))
        .await?;
        runtime.f.bind_client_id("terminal-client").await?;
        delegate_terminal(&runtime).await?;
        let jwk: Value = serde_json::from_str(include_str!("../fixtures/auth/jwk-a.json"))?;
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(jwk["kid"].as_str().unwrap().into());
        header.typ = Some("at+jwt".into());
        let keys = json!({"keys":[jwk]});
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let jwks_url = format!("http://{}/jwks", listener.local_addr()?);
        let jwks = Router::new().route("/jwks", get(move || async move { axum::Json(keys) }));
        let url = std::env::var("TEST_TERMINAL_DATABASE_URL")?;
        let parsed = url::Url::parse(&url)?;
        let expected = url::Url::parse(&runtime.gateway_url)?;
        anyhow::ensure!(
            parsed.username() == "sandbox_terminal"
                && parsed.host() == expected.host()
                && parsed.port() == expected.port()
                && parsed.path() == expected.path()
                && parsed.path().ends_with("_test")
        );
        let files = tempfile::tempdir()?;
        let ca = if let Some(path) = std::env::var_os("TEST_AUTOMATION_TLS_ROOTCERT") {
            std::path::PathBuf::from(path)
        } else {
            // dev-dependencies.sh provisions the LOGIN. Direct Cargo runs use
            // a fresh disposable leaf just like the isolated review fixture.
            sqlx::raw_sql(include_str!("../../scripts/sql/terminal-role.sql"))
                .execute(&runtime.f.owner)
                .await?;
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
            let result=tokio::process::Command::new("python3")
                .args(["-B","-c","import runpy,sys,pathlib; runpy.run_path(sys.argv[1])['fixture_tls'](pathlib.Path(sys.argv[2]))"])
                .arg(root.join("scripts/test-automation.py")).arg(files.path())
                .env_clear().env("PATH",std::env::var_os("PATH").unwrap_or_default())
                .kill_on_drop(true).output().await?;
            anyhow::ensure!(
                result.status.success(),
                "cannot generate disposable terminal TLS fixture"
            );
            files.path().join("tls/ca.crt")
        };
        let cert = ca.with_file_name("server.crt");
        let key = ca.with_file_name("server.key");
        let pem = std::fs::read(&ca)?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_pem(&pem)?)
            .build()?;
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&pem)?)?;
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let kubeconfig = files.path().join("config");
        let kube_tls = sandbox_platform::api_tls::ApiTlsFiles {
            certificate: cert.clone(),
            private_key: key.clone(),
            ca: ca.clone(),
            server_name: "127.0.0.1".into(),
        }
        .load()?;
        let replaced = Arc::new(AtomicBool::new(false));
        let replaced_node = Arc::new(AtomicBool::new(false));
        let (address, peer) =
            cluster(&runtime, kube_tls, replaced.clone(), replaced_node.clone()).await?;
        std::fs::write(
            &kubeconfig,
            serde_json::to_vec(&json!({
               "apiVersion":"v1","kind":"Config","current-context":"test",
               "clusters":[{"name":"test","cluster":{"server":format!("https://{address}"),"certificate-authority":ca}}],
               "contexts":[{"name":"test","context":{"cluster":"test","user":"test"}}],
               "users":[{"name":"test","user":{}}]
            }))?,
        )?;
        let addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
        let tasks = vec![
            peer,
            tokio::spawn(async move {
                let _ = axum::serve(listener, jwks).await;
            }),
        ];
        let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_sandboxd"))
            .env_clear()
            .env("SANDBOX_DATABASE_URL", url)
            .env("KUBECONFIG", &kubeconfig)
            .env("SANDBOX_API_TLS_CERT_FILE", cert)
            .env("SANDBOX_API_TLS_KEY_FILE", key)
            .env("SANDBOX_API_TLS_CA_FILE", &ca)
            .env("SANDBOX_API_TLS_SERVER_NAME", "127.0.0.1")
            .args([
                "--role",
                "terminal",
                "--listen",
                &addr.to_string(),
                "--allow-loopback-http",
                "--oidc-jwks-url",
                &jwks_url,
                "--oidc-issuer",
                "https://issuer.example.test",
                "--oidc-scope-profile",
                "action-scopes",
                "--deployment-certification-id",
                &runtime.service.config.certification_id,
                "--gateway-concurrency",
                "2",
                "--db-max-connections",
                "6",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let parsed_id = runtime.instance.id;
        let mut server = Self {
            runtime,
            base: format!(
                "https://{addr}/v1/instances/{}/terminal-sessions",
                parsed_id
            ),
            child,
            client,
            ca,
            header,
            replaced,
            replaced_node,
            tls: Arc::new(tls).into(),
            tasks,
            _files: files,
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = server.child.try_wait()? {
                    anyhow::bail!("terminal gateway exited before readiness: {status}");
                }
                if server
                    .client
                    .get(format!("https://{addr}/health/ready"))
                    .send()
                    .await
                    .is_ok_and(|r| r.status() == 204)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await??;
        Ok(server)
    }
    async fn stop(&mut self) -> anyhow::Result<()> {
        #[cfg(unix)]
        {
            use nix::{
                sys::signal::{Signal, kill},
                unistd::Pid,
            };
            let id = self
                .child
                .id()
                .ok_or_else(|| anyhow::anyhow!("terminal prematurely stopped"))?;
            kill(Pid::from_raw(id as i32), Signal::SIGTERM)?;
            let status = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await??;
            anyhow::ensure!(status.success(), "terminal gateway drain failed");
            use tokio::io::AsyncReadExt;
            let mut logs = Vec::new();
            self.child
                .stdout
                .take()
                .unwrap()
                .read_to_end(&mut logs)
                .await?;
            self.child
                .stderr
                .take()
                .unwrap()
                .read_to_end(&mut logs)
                .await?;
            let logs = String::from_utf8_lossy(&logs);
            assert!(
                !logs.contains("kst1.")
                    && !logs.contains("ksp1.")
                    && !logs.contains("Bearer ")
                    && !logs.contains("hello")
            );
        }
        Ok(())
    }
    fn token(&self, scope: &str) -> anyhow::Result<String> {
        let now = chrono::Utc::now().timestamp();
        Ok(encode(
            &self.header,
            &json!({"iss":"https://issuer.example.test","sub":self.runtime.f.actor.principal_id.to_string(),
        "aud":"sandbox-api","client_id":"terminal-client","jti":Uuid::new_v4().to_string(),
        "iat":now,"exp":now+300,"scope":scope}),
            &EncodingKey::from_rsa_der(include_bytes!("../fixtures/auth/rsa-a.der")),
        )?)
    }
    fn issue(&self, key: &str, scope: &str) -> anyhow::Result<reqwest::RequestBuilder> {
        Ok(self
            .client
            .post(&self.base)
            .header("x-tenant-id", self.runtime.f.actor.tenant_id.to_string())
            .header("idempotency-key", key)
            .header(
                "if-match",
                format!("\"{}\"", self.runtime.instance.spec_version),
            )
            .bearer_auth(self.token(scope)?)
            .json(&json!({"duration_seconds":45})))
    }
}
const FULL: &str = "sandbox:access sessions:create instances:hard_stop";

#[tokio::test]
#[ignore = "dedicated terminal gateway with signed HTTP and local PostgreSQL"]
async fn ticket_issuer_requires_authority_and_rejects_replay() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let mut server = Box::pin(Server::start()).await?;
    let a = server.issue("terminal-one", FULL)?;
    let b = server.issue("terminal-one", FULL)?;
    let (a, b) = tokio::try_join!(a.send(), b.send())?;
    let (created, replay) = if a.status() == 201 { (a, b) } else { (b, a) };
    assert_eq!(created.status(), 201);
    assert_eq!(created.headers()["cache-control"], "no-store");
    assert!(created.headers().contains_key("x-request-id"));
    let body = created.json::<Value>().await?;
    let secret = body["ticket"].as_str().unwrap();
    assert!(secret.starts_with("kst1."));
    assert_eq!(replay.status(), 409);
    assert!(!replay.text().await?.contains(secret));
    for scope in [
        "sandbox:access sessions:create",
        "sandbox:access instances:hard_stop",
    ] {
        assert_eq!(
            server.issue("terminal-two", scope)?.send().await?.status(),
            404
        );
    }
    let bad = server
        .issue("terminal-two", FULL)?
        .json(&json!({"duration_seconds":45,"command":"sh"}))
        .send()
        .await?;
    assert_eq!(bad.status(), 422);
    assert_eq!(
        server.issue("terminal-two", FULL)?.send().await?.status(),
        201
    );
    for key in 3..=8 {
        assert_eq!(
            server
                .issue(&format!("bound-{key}"), FULL)?
                .send()
                .await?
                .status(),
            201
        );
    }
    assert_eq!(server.issue("full", FULL)?.send().await?.status(), 429);
    server.stop().await
}

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{
    client_async,
    tungstenite::{Error, Message, client::IntoClientRequest},
};

impl Server {
    async fn connect(
        &self,
        receipt: &Value,
        scope: &str,
        protocol: &str,
    ) -> anyhow::Result<
        Result<
            tokio_tungstenite::WebSocketStream<
                tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
            >,
            u16,
        >,
    > {
        self.connect_as(receipt, scope, protocol, false).await
    }
    async fn connect_as(
        &self,
        receipt: &Value,
        scope: &str,
        protocol: &str,
        port: bool,
    ) -> anyhow::Result<
        Result<
            tokio_tungstenite::WebSocketStream<
                tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
            >,
            u16,
        >,
    > {
        let sid = Uuid::parse_str(receipt["session_id"].as_str().unwrap())?;
        let mut base = self.base.replacen("https:", "wss:", 1);
        if port {
            base = base.replace("/terminal-sessions", "/port-sessions");
        }
        let mut upgrade = format!("{base}/{sid}/connect").into_client_request()?;
        let headers = upgrade.headers_mut();
        headers.insert(
            "authorization",
            format!("Bearer {}", self.token(scope)?).parse()?,
        );
        headers.insert(
            "x-tenant-id",
            self.runtime.f.actor.tenant_id.to_string().parse()?,
        );
        headers.insert(
            if port {
                "x-port-ticket"
            } else {
                "x-terminal-ticket"
            },
            receipt["ticket"].as_str().unwrap().parse()?,
        );
        headers.insert("sec-websocket-protocol", protocol.parse()?);
        let remote =
            tokio::net::TcpStream::connect(upgrade.uri().authority().unwrap().as_str()).await?;
        let remote = self.tls.connect("127.0.0.1".try_into()?, remote).await?;
        match client_async(upgrade, remote).await {
            Ok((socket, response)) => {
                assert_eq!(response.headers()["sec-websocket-protocol"], protocol);
                assert_eq!(response.headers()["cache-control"], "no-store");
                Ok(Ok(socket))
            }
            Err(Error::Http(r)) => Ok(Err(r.status().as_u16())),
            _ => anyhow::bail!("unexpected WebSocket transport failure"),
        }
    }
}

#[tokio::test]
#[ignore = "signed terminal HTTP with PostgreSQL, admission and a Kubernetes protocol peer"]
async fn websocket_authenticates_before_redemption_and_settles_verified_exit() -> anyhow::Result<()>
{
    let _serial = support::serial().await;
    tokio::time::timeout(Duration::from_secs(12), Box::pin(round_trip())).await?
}

async fn round_trip() -> anyhow::Result<()> {
    let mut server = Box::pin(Server::start()).await?;
    let receipt = server
        .issue("terminal", FULL)?
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let protocol = "knotsandbox.terminal.v1";
    assert_eq!(
        server.connect(&receipt, FULL, "other").await?.err(),
        Some(400)
    );
    assert_eq!(
        server
            .connect(&receipt, "sandbox:access sessions:create", protocol)
            .await?
            .err(),
        Some(404)
    );
    let mut wrong = receipt.clone();
    wrong["ticket"] = json!(format!("kst1.{}", "A".repeat(43)));
    assert_eq!(
        server.connect(&wrong, FULL, protocol).await?.err(),
        Some(404)
    );
    let mut socket = server
        .connect(&receipt, FULL, protocol)
        .await?
        .map_err(|s| anyhow::anyhow!("unexpected status {s}"))?;
    socket
        .send(Message::Binary(b"hello".to_vec().into()))
        .await?;
    assert_eq!(
        socket.next().await.unwrap()?,
        Message::Binary(b"hello".to_vec().into())
    );
    assert!(server.connect(&receipt, FULL, protocol).await?.is_err());
    socket
        .send(Message::Binary(b"exit".to_vec().into()))
        .await?;
    assert!(matches!(socket.next().await, Some(Ok(Message::Close(_)))));
    verify_slot_returned(&mut server).await
}

async fn verify_slot_returned(server: &mut Server) -> anyhow::Result<()> {
    loop {
        let mut request = server.issue("after-exit", FULL)?.build()?;
        request.headers_mut().insert(
            "if-match",
            format!("\"{}\"", server.runtime.instance.spec_version + 2).parse()?,
        );
        let result = server.client.execute(request).await?;
        if result.status() == 201 {
            break;
        }
        assert_eq!(result.status(), 412);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    server.stop().await
}

#[tokio::test]
#[ignore = "actual Node terminal SDK, signed TLS gateway, admission and local PostgreSQL"]
async fn terminal_sdk_exchanges_binary_and_resize_before_verified_slot_return() -> anyhow::Result<()>
{
    let _serial = support::serial().await;
    tokio::time::timeout(Duration::from_secs(12), Box::pin(sdk_round_trip(false))).await?
}

#[tokio::test]
#[ignore = "actual Node port SDK, approved instance port and signed TLS gateway"]
async fn port_sdk_reads_tail_after_half_close_and_returns_slot() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    tokio::time::timeout(Duration::from_secs(12), Box::pin(sdk_round_trip(true))).await?
}

async fn sdk_round_trip(port: bool) -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut server = Box::pin(Server::start()).await?;
    let approval = port.then(Uuid::new_v4);
    if let Some(id) = approval {
        server.approve(id, 0).await?;
    }
    let input = json!({
        "approvalId": approval,
        "baseUrl": url::Url::parse(&server.base)?.origin().ascii_serialization(),
        "tenantId": server.runtime.f.actor.tenant_id,
        "instanceId": server.runtime.instance.id,
        "ifMatch": format!("\"{}\"", server.runtime.instance.spec_version),
        "tokens": [server.token(FULL)?, server.token(FULL)?]
    });
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut child = tokio::process::Command::new("node")
        .arg(root.join("tests/fixtures/terminal-sdk.mjs"))
        .current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("NODE_EXTRA_CA_CERTS", &server.ca)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&serde_json::to_vec(&input)?).await?;
    stdin.shutdown().await?;
    drop(stdin);
    let result = child.wait_with_output().await?;
    let reason = std::str::from_utf8(&result.stderr).unwrap_or_default();
    let reason = if reason.len() < 96
        && reason.starts_with("TERMINAL_SDK_FAILED_")
        && reason
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        reason
    } else {
        "terminal SDK round trip failed"
    };
    anyhow::ensure!(
        result.status.success() && result.stdout == b"TERMINAL_SDK_ROUND_TRIP",
        "{reason}"
    );
    verify_slot_returned(&mut server).await
}

use axum::{
    extract::{FromRequestParts, State, WebSocketUpgrade},
    http::StatusCode,
    response::IntoResponse,
};

struct Peer {
    replaced: Arc<AtomicBool>,
    replaced_node: Arc<AtomicBool>,
    admission: Arc<AdmissionService>,
    context: RuntimeManifestContext,
    objects: std::collections::BTreeMap<String, Value>,
}
async fn cluster(
    runtime: &ConnectRuntime,
    tls: sandbox_platform::api_tls::ApiTls,
    replaced: Arc<AtomicBool>,
    replaced_node: Arc<AtomicBool>,
) -> anyhow::Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>)> {
    let mut objects = runtime.objects.clone();
    let c = &runtime.context;
    let ns = &c.namespace;
    let pvc_name = sandbox_platform::runtime_manifest::pvc_name(c.workspace_id);
    let pvc = objects
        .get_mut(&format!(
            "/api/v1/namespaces/{ns}/persistentvolumeclaims/{pvc_name}"
        ))
        .unwrap();
    pvc["spec"]["volumeName"] = json!("workspace-volume");
    let uid = pvc["metadata"]["uid"].clone();
    objects.insert(format!("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/sandbox-default-deny"),
       json!({"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"sandbox-default-deny","namespace":ns},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}}));
    objects.get_mut("/api/v1/nodes/kata-ready").unwrap()["spec"] = json!({"taints":[{"key":"sandbox.platform/untrusted","value":"true","effect":"NoSchedule"}]});
    objects.insert("/api/v1/persistentvolumes/workspace-volume".into(),
        json!({"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"workspace-volume","uid":Uuid::new_v4()},"spec":{"accessModes":["ReadWriteOnce"],"volumeMode":"Filesystem","storageClassName":c.storage_class,"csi":{"driver":"fixture-csi-driver","volumeHandle":"fixture-volume"},"claimRef":{"kind":"PersistentVolumeClaim","name":pvc_name,"namespace":ns,"uid":uid}},"status":{"phase":"Bound"}}));
    objects.extend(support::runtime_class_guard::objects(None));
    let peer = Arc::new(Peer {
        replaced,
        replaced_node,
        admission: runtime.service.clone(),
        context: c.clone(),
        objects,
    });
    let app = Router::new().fallback(kube_request).with_state(peer);
    let api = TcpListener::bind("127.0.0.1:0").await?;
    let address = api.local_addr()?;
    let task = tokio::spawn(async move {
        let _ =
            sandbox_platform::api_tls::serve(api, Some(tls), app, CancellationToken::new()).await;
    });
    Ok((address, task))
}
async fn kube_request(
    State(peer): State<Arc<Peer>>,
    request: axum::extract::Request,
) -> axum::response::Response {
    if let Some(object) = peer.objects.get(request.uri().path()) {
        if object["kind"] == "Pod" && peer.replaced.load(Ordering::SeqCst)
            || request.uri().path() == "/api/v1/nodes/kata-ready"
                && peer.replaced_node.load(Ordering::SeqCst)
        {
            let mut changed = object.clone();
            changed["metadata"]["uid"] = json!(Uuid::new_v4());
            return axum::Json(changed).into_response();
        }
        return axum::Json(object).into_response();
    }
    let c = &peer.context;
    let pod = sandbox_platform::runtime_manifest::pod_name(c.workspace_id);
    if request.uri().path() != format!("/api/v1/namespaces/{}/pods/{pod}/exec", c.namespace) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let pairs = url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
        .into_owned()
        .collect::<Vec<_>>();
    let commands: Vec<_> = pairs
        .iter()
        .filter(|(name, _)| name == "command")
        .map(|(_, v)| v)
        .collect();
    let mut review = exec_request(&peer.admission.config, c, Uuid::nil(), Uuid::nil());
    let o = review.object.as_mut().unwrap();
    o["command"] = json!(commands);
    for (k, v) in &pairs {
        if k == "container" {
            o[k] = json!(v);
        }
    }
    for key in ["stdin", "stdout", "stderr", "tty"] {
        o[key] = json!(pairs.iter().any(|(k, v)| k == key && v == "true"));
    }
    let port = commands.get(1).is_some_and(|v| v.as_str() == "port");
    if port {
        assert_eq!(commands.len(), 10);
        assert_eq!(commands[7], "8080");
        for (index, replacement) in [(7, "8081"), (7, "08080"), (9, "1"), (1, "terminal")] {
            let mut tampered = review.clone();
            tampered.uid = Uuid::new_v4().to_string();
            let opts = tampered.object.as_mut().unwrap();
            opts["command"][index] = json!(replacement);
            if replacement == "terminal" {
                opts["command"].as_array_mut().unwrap().truncate(6);
                opts["tty"] = json!(true);
            }
            assert!(Box::pin(peer.admission.decide(&tampered)).await.is_err());
        }
    }
    if Box::pin(peer.admission.decide(&review)).await.is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (mut parts, _) = request.into_parts();
    let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &()).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    upgrade
        .protocols(["v5.channel.k8s.io"])
        .on_upgrade(move |mut socket| async move {
            use axum::extract::ws::Message as Wire;
            while let Some(Ok(Wire::Binary(bytes))) = socket.recv().await {
                if let Some(size) = bytes.strip_prefix(&[4]) {
                    // Only acknowledge the exact Kubernetes resize shape. The
                    // Node SDK must never see or control a channel prefix.
                    if serde_json::from_slice::<Value>(size).ok()
                        != Some(json!({"Width":113,"Height":42}))
                        || socket
                            .send(Wire::Binary(b"\x01resized".to_vec().into()))
                            .await
                            .is_err()
                    {
                        return;
                    }
                    continue;
                }
                let ended = port && bytes.as_ref() == [255, 0];
                if ended || !port && bytes.as_ref() == b"\x00exit" {
                    if ended {
                        let _ = socket.send(Wire::Binary(b"\x01tail".to_vec().into())).await;
                    }
                    let _ = socket
                        .send(Wire::Binary(
                            b"\x03{\"status\":\"Success\"}".to_vec().into(),
                        ))
                        .await;
                    let _ = socket.send(Wire::Close(None)).await;
                    return;
                }
                let Some(data) = bytes.strip_prefix(&[0]) else {
                    return;
                };
                let mut frame = vec![1];
                frame.extend_from_slice(data);
                if socket.send(Wire::Binary(frame.into())).await.is_err() {
                    return;
                }
            }
        })
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "real TLS listener, SIGTERM, signed HTTP, PostgreSQL and a Kubernetes protocol peer"]
async fn pod_replacement_does_not_consume_the_ticket_and_shutdown_keeps_the_slot()
-> anyhow::Result<()> {
    let _serial = support::serial().await;
    let mut server = Box::pin(Server::start()).await?;
    for name in ["origin", "cookie"] {
        let rejected = server
            .issue("stale", FULL)?
            .header(name, "https://example.invalid")
            .send()
            .await?;
        assert_eq!(rejected.status(), 400);
    }
    let receipt = server
        .issue("stale", FULL)?
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let protocol = "knotsandbox.terminal.v1";
    server.replaced.store(true, Ordering::SeqCst);
    assert_eq!(
        server.connect(&receipt, FULL, protocol).await?.err(),
        Some(503)
    );
    server.replaced.store(false, Ordering::SeqCst);
    let mut socket = server
        .connect(&receipt, FULL, protocol)
        .await?
        .map_err(|s| anyhow::anyhow!("unexpected status {s}"))?;
    socket
        .send(Message::Binary(b"hello".to_vec().into()))
        .await?;
    let reply = tokio::time::timeout(Duration::from_secs(4), socket.next()).await?;
    assert_eq!(reply.unwrap()?, Message::Binary(b"hello".to_vec().into()));
    server.stop().await?;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), socket.next()).await?,
        None | Some(Err(_)) | Some(Ok(Message::Close(_)))
    ));
    let f = &server.runtime.f;
    let after = f
        .database
        .get_instance(&f.actor, server.runtime.instance.id)
        .await
        .map_err(api_failure)?;
    assert!(after.slot_held);
    assert_eq!(after.spec_version, server.runtime.instance.spec_version + 1);
    assert_eq!(
        after.compute_lease_id,
        server.runtime.instance.compute_lease_id
    );
    Ok(())
}

impl Server {
    fn port_request(&self, body: Value, scope: &str) -> anyhow::Result<reqwest::RequestBuilder> {
        Ok(self
            .client
            .post(self.base.replace("/terminal-sessions", "/port-sessions"))
            .header("x-tenant-id", self.runtime.f.actor.tenant_id.to_string())
            .header("idempotency-key", Uuid::new_v4().to_string())
            .header(
                "if-match",
                format!("\"{}\"", self.runtime.instance.spec_version),
            )
            .bearer_auth(self.token(scope)?)
            .json(&body))
    }
}

#[tokio::test]
#[ignore = "signed port session gateway with disposable PostgreSQL and admission"]
async fn port_tickets_require_exact_product_approval() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let mut server = Box::pin(Server::start()).await?;
    let approval = Uuid::new_v4();
    let body = json!({"approval_id":approval,"port":8080,"duration_seconds":45});
    let mut injected = body.clone();
    injected["url"] = json!("https://other.invalid");
    assert_eq!(
        server.port_request(injected, FULL)?.send().await?.status(),
        400
    );
    assert_eq!(
        server
            .port_request(body.clone(), FULL)?
            .send()
            .await?
            .status(),
        404
    );
    server.approve(approval, 1).await?;
    assert_eq!(
        server
            .port_request(body.clone(), FULL)?
            .send()
            .await?
            .status(),
        404
    );
    let approval = Uuid::new_v4();
    server.approve(approval, 0).await?;
    for (port, seconds, scope, status) in [
        (80, 45, FULL, 400),
        (8081, 45, FULL, 404),
        (8080, 180, FULL, 404),
        (8080, 45, "sandbox:access sessions:create", 404),
        (8080, 45, FULL, 201),
    ] {
        let request = json!({"approval_id":approval,"port":port,"duration_seconds":seconds});
        assert_eq!(
            server.port_request(request, scope)?.send().await?.status(),
            status
        );
    }
    server.stop().await
}

const PORT: &str = "knotsandbox.port.v1";

impl Server {
    async fn approve(&self, approval: Uuid, offset: i64) -> anyhow::Result<()> {
        let f = &self.runtime.f;
        let mut tx = f.owner_transaction().await?;
        let result=sqlx::query("INSERT INTO instance_port_approvals
            (tenant_id,id,project_id,instance_id,principal_id,runtime_generation,launch_id,pod_uid,cluster_epoch,port,expires_at)
            SELECT tenant_id,$3,project_id,id,$4,runtime_generation+$5,launch_id,pod_uid,cluster_epoch,8080,clock_timestamp()+interval '2 minutes'
            FROM instances WHERE tenant_id=$1 AND id=$2")
            .bind(f.actor.tenant_id).bind(self.runtime.instance.id).bind(approval).bind(f.actor.principal_id).bind(offset)
            .execute(&mut *tx).await?;
        assert_eq!(result.rows_affected(), 1);
        tx.commit().await?;
        Ok(())
    }
    async fn port_ticket(&self, approval: Uuid) -> anyhow::Result<Value> {
        self.approve(approval, 0).await?;
        let response = self
            .port_request(
                json!({"approval_id":approval,"port":8080,"duration_seconds":45}),
                FULL,
            )?
            .send()
            .await?;
        assert_eq!(response.status(), 201);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let receipt = response.json::<Value>().await?;
        assert!(receipt["ticket"].as_str().unwrap().starts_with("ksp1."));
        Ok(receipt)
    }
    async fn revoke(&self, id: Uuid) -> anyhow::Result<()> {
        let f = &self.runtime.f;
        let mut tx = f.owner_transaction().await?;
        assert_eq!(sqlx::query("UPDATE instance_port_approvals SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2")
            .bind(f.actor.tenant_id).bind(id).execute(&mut *tx).await?.rows_affected(),1);
        tx.commit().await?;
        Ok(())
    }
}

#[tokio::test]
#[ignore = "real signed WSS gateway, PostgreSQL admission and v5 Kubernetes peer"]
async fn port_approval_cannot_be_replayed_or_converted_into_pty() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    tokio::time::timeout(Duration::from_secs(12), Box::pin(port_round_trip())).await?
}
async fn port_round_trip() -> anyhow::Result<()> {
    let mut server = Box::pin(Server::start()).await?;
    let approval = Uuid::new_v4();
    let rejected = server.port_ticket(approval).await?;
    server.revoke(approval).await?;
    assert_eq!(
        server.connect_as(&rejected, FULL, PORT, true).await?.err(),
        Some(409)
    );
    let receipt = server.port_ticket(Uuid::new_v4()).await?;
    let mut forged = receipt.clone();
    forged["ticket"] = json!(
        receipt["ticket"]
            .as_str()
            .unwrap()
            .replace("ksp1.", "kst1.")
    );
    let pty = "knotsandbox.terminal.v1";
    assert_eq!(server.connect(&forged, FULL, pty).await?.err(), Some(404));
    assert_eq!(
        server.connect_as(&receipt, FULL, pty, true).await?.err(),
        Some(400)
    );
    assert_eq!(
        server
            .connect_as(&receipt, "sandbox:access sessions:create", PORT, true)
            .await?
            .err(),
        Some(404)
    );
    let mut socket = server
        .connect_as(&receipt, FULL, PORT, true)
        .await?
        .map_err(|s| anyhow::anyhow!("unexpected status {s}"))?;
    assert_eq!(
        server.connect_as(&receipt, FULL, PORT, true).await?.err(),
        Some(404)
    );
    let frame = Message::Binary(vec![0, 1, 3, 4, 255, 0].into());
    socket.send(frame.clone()).await?;
    assert_eq!(socket.next().await.unwrap()?, frame);
    socket
        .send(Message::Text(r#"{"type":"end"}"#.into()))
        .await?;
    assert_eq!(
        socket.next().await.unwrap()?,
        Message::Binary(b"tail".to_vec().into())
    );
    assert!(matches!(socket.next().await, Some(Ok(Message::Close(_)))));
    verify_slot_returned(&mut server).await?;
    verify_port_history(
        &server,
        Uuid::parse_str(receipt["session_id"].as_str().unwrap())?,
    )
    .await
}

async fn verify_port_history(server: &Server, id: Uuid) -> anyhow::Result<()> {
    use sandbox_platform::{
        event_stream::{EventStreamQuery, Replay},
        history::{CursorSigner, HistoryQuery},
    };
    let f = &server.runtime.f;
    let i = &server.runtime.instance;
    let mut tx = f.owner_transaction().await?;
    for action in ["audit:read", "events:read"] {
        sqlx::query("INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING")
            .bind(i.tenant_id).bind(i.project_id).bind(f.actor.principal_id).bind(action).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    let signer = CursorSigner::from_json(include_str!("../fixtures/history/cursor-keys.json"))?;
    let q = HistoryQuery {
        project_id: i.project_id,
        instance_id: Some(i.id),
        limit: Some(100),
        cursor: None,
    };
    let audit = f
        .database
        .list_audit_records(&f.actor, &q, &signer)
        .await
        .map_err(api_failure)?;
    let events = f
        .database
        .list_events(&f.actor, &q, &signer)
        .await
        .map_err(api_failure)?;
    let stream = EventStreamQuery {
        project_id: i.project_id,
        instance_id: Some(i.id),
        replay: Replay::All,
    };
    let pos = f
        .database
        .open_event_stream(&f.actor, &stream, None, &signer)
        .await
        .map_err(api_failure)?;
    let batch = f
        .database
        .read_event_batch(&f.actor, &stream, &pos)
        .await
        .map_err(api_failure)?;
    for name in ["port.ticket_issued", "port.redeemed", "port.exited"] {
        let row = audit
            .items
            .iter()
            .find(|r| r.action == name && r.resource_id == Some(id))
            .ok_or_else(|| anyhow::anyhow!("missing {name} in the instance audit"))?;
        if name != "port.exited" {
            let approval = row
                .runtime_approval
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing runtime approval"))?;
            assert_eq!(approval.template_version_id, i.template_version_id);
            assert_eq!(
                approval.security_policy_version_id,
                i.security_policy_version_id
            );
        }
        let event = events
            .items
            .iter()
            .find(|v| v.event_type == name && v.aggregate_id == id)
            .ok_or_else(|| anyhow::anyhow!("missing {name} in the instance events"))?;
        assert_eq!(event.request_id, row.request_id);
        assert_eq!(
            batch
                .iter()
                .filter_map(|v| v.event.as_ref())
                .filter(|v| v.id == event.id)
                .count(),
            1
        );
    }
    Ok(())
}

enum Loss {
    Template,
    Approval,
    Pod,
    Node,
}
async fn lost_port_authority(loss: Loss) -> anyhow::Result<()> {
    let mut server = Box::pin(Server::start()).await?;
    let approval = Uuid::new_v4();
    let receipt = server.port_ticket(approval).await?;
    let mut socket = server
        .connect_as(&receipt, FULL, PORT, true)
        .await?
        .map_err(|s| anyhow::anyhow!("unexpected status {s}"))?;
    let frame = Message::Binary(b"hello".to_vec().into());
    socket.send(frame.clone()).await?;
    assert_eq!(socket.next().await.unwrap()?, frame);
    match loss {
        Loss::Approval => server.revoke(approval).await?,
        Loss::Template => {
            let f = &server.runtime.f;
            let mut tx = f.owner_transaction().await?;
            let changed = sqlx::query(
                "UPDATE template_versions SET status='REVOKED' WHERE tenant_id=$1 AND id=$2",
            )
            .bind(f.actor.tenant_id)
            .bind(server.runtime.instance.template_version_id)
            .execute(&mut *tx)
            .await?;
            assert_eq!(changed.rows_affected(), 1);
            tx.commit().await?;
        }
        Loss::Pod => server.replaced.store(true, Ordering::SeqCst),
        Loss::Node => server.replaced_node.store(true, Ordering::SeqCst),
    }
    assert!(matches!(
        socket.next().await,
        None | Some(Err(_)) | Some(Ok(Message::Close(_)))
    ));
    server.stop().await?;
    let f = &server.runtime.f;
    let after = f
        .database
        .get_instance(&f.actor, server.runtime.instance.id)
        .await
        .map_err(api_failure)?;
    assert!(after.slot_held);
    assert_eq!(after.spec_version, server.runtime.instance.spec_version + 1);
    let mut tx = f.owner_transaction().await?;
    assert!(sqlx::query_scalar::<_,bool>("SELECT interrupted_at IS NOT NULL AND process_exited_at IS NULL AND termination_proof_id IS NULL FROM terminal_sessions WHERE tenant_id=$1 AND id=$2")
        .bind(f.actor.tenant_id).bind(Uuid::parse_str(receipt["session_id"].as_str().unwrap())?).fetch_one(&mut *tx).await?);
    Ok(())
}

#[tokio::test]
#[ignore = "active approved port against disposable PostgreSQL and Kubernetes peer"]
async fn port_closes_on_approval_loss_without_releasing_the_slot() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    tokio::time::timeout(
        Duration::from_secs(12),
        Box::pin(lost_port_authority(Loss::Approval)),
    )
    .await?
}

#[tokio::test]
#[ignore = "active approved port against disposable PostgreSQL and Kubernetes peer"]
async fn port_closes_on_pod_loss_without_releasing_the_slot() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    tokio::time::timeout(
        Duration::from_secs(12),
        Box::pin(lost_port_authority(Loss::Pod)),
    )
    .await?
}

#[tokio::test]
#[ignore = "active approved port against disposable PostgreSQL and Kubernetes peer"]
async fn port_closes_on_node_loss_without_releasing_the_slot() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    tokio::time::timeout(
        Duration::from_secs(12),
        Box::pin(lost_port_authority(Loss::Node)),
    )
    .await?
}

#[tokio::test]
#[ignore = "active approved port against disposable PostgreSQL and Kubernetes peer"]
async fn port_closes_on_template_withdrawal_without_releasing_the_slot() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    tokio::time::timeout(
        Duration::from_secs(12),
        Box::pin(lost_port_authority(Loss::Template)),
    )
    .await?
}
