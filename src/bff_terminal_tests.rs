//! Real BFF, browser login, revocation and TLS. Only the separate terminal
//! process is a protocol peer here. Its admission has a separate test suite.
use super::*;
use axum::extract::ws::{Message as GatewayMessage, WebSocketUpgrade};
use futures_util::SinkExt;
use tokio_tungstenite::{
    client_async,
    tungstenite::{Error, Message, client::IntoClientRequest},
};

const BROWSER: &str = "knotsandbox.console.v1";

#[tokio::test]
#[ignore = "requires local disposable PostgreSQL and loopback TCP"]
async fn browser_terminal_authenticates_both_hops_and_drops_on_logout() -> anyhow::Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let gateway = terminal::Gateway::new(
        format!("https://{}", listener.local_addr()?),
        ORIGIN,
        include_bytes!("../tests/fixtures/admission/server-ca.pem"),
    )?;
    let mut f = Fixture::with_terminal(Some(gateway)).await?;
    let (cookie, csrf) = f.login().await?;
    f.owner_sql("INSERT INTO grants(tenant_id,project_id,principal_id,action) SELECT tenant_id,project_id,principal_id,'capabilities:read' FROM grants WHERE action='instances:read'").await?;
    let caps: Value = f
        .client
        .get(format!(
            "{}/v1/capabilities?project_id={}",
            f.base, f.project
        ))
        .header("cookie", &cookie)
        .header("x-tenant-id", f.tenant.to_string())
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(caps["api_features"]["terminal_sessions"], true);
    let instance = Uuid::new_v4();
    let sid = Uuid::new_v4();
    let key = Uuid::new_v4();
    let calls = Arc::new(AtomicUsize::new(0));
    let attempts = calls.clone();
    let tenant = f.tenant.to_string();
    let app = f.runtime.app.clone();
    let auth = move |headers: HeaderMap| {
        let app = app.clone();
        let tenant = tenant.clone();
        async move {
            for name in ["cookie", "origin", "x-csrf-token"] {
                assert!(!headers.contains_key(name));
            }
            assert_eq!(headers["x-tenant-id"], tenant);
            let bearer = headers["authorization"]
                .to_str()
                .unwrap()
                .strip_prefix("Bearer ")
                .unwrap();
            assert_eq!(
                app.auth.verify(bearer).await.unwrap().subject,
                "browser-user"
            );
        }
    };
    let verify = auth.clone();
    let ticket = format!("kst1.{}", URL_SAFE_NO_PAD.encode([37; 32]));
    let expected = ticket.clone();
    let path = format!("/v1/instances/{instance}/terminal-sessions");
    let (closed, observed) = tokio::sync::oneshot::channel();
    let closed = Arc::new(Mutex::new(Some(closed)));
    let issue = post(move |h: HeaderMap, Json(body): Json<Value>| async move {
        attempts.fetch_add(1, Ordering::SeqCst);
        assert_eq!(body, json!({"duration_seconds":45}));
        if h["if-match"] == "\"6\"" {
            return (StatusCode::PRECONDITION_FAILED, "internal error detail").into_response();
        }
        assert_eq!(h["idempotency-key"], key.to_string());
        assert_eq!(h["if-match"], "\"7\"");
        verify(h).await;
        let now = Utc::now();
        let receipt = json!({
            "session_id": sid, "ticket": ticket,
            "ticket_expires_at": now + chrono::Duration::seconds(30),
            "expires_at": now + chrono::Duration::seconds(45)
        });
        (StatusCode::CREATED, Json(receipt)).into_response()
    });
    let upgrade = get(move |h: HeaderMap, ws: WebSocketUpgrade| async move {
        assert!(h["x-terminal-ticket"] == expected);
        assert_eq!(
            h["sec-websocket-protocol"],
            crate::terminal_transport::PROTOCOL
        );
        auth(h).await;
        ws.protocols([crate::terminal_transport::PROTOCOL])
            .on_upgrade(move |mut stream| async move {
                let Some(Ok(GatewayMessage::Text(control))) = stream.recv().await else {
                    return;
                };
                assert_eq!(
                    serde_json::from_str::<Value>(&control).unwrap(),
                    json!({"type":"resize","cols":98,"rows":32})
                );
                let Some(Ok(GatewayMessage::Binary(data))) = stream.recv().await else {
                    return;
                };
                stream.send(GatewayMessage::Binary(data)).await.unwrap();
                assert!(!matches!(
                    stream.recv().await,
                    Some(Ok(GatewayMessage::Text(_) | GatewayMessage::Binary(_)))
                ));
                closed.lock().await.take().unwrap().send(()).unwrap();
            })
    });
    let peer = Router::new()
        .route(&path, issue)
        .route(&format!("{path}/{sid}/connect"), upgrade)
        .layer(middleware::from_fn(crate::api::request_boundary));
    f.tasks
        .push(super::super::live_tests::serve_https(listener, peer).await?);
    let connect = |suffix: &str, origin: &str, bearer: bool| {
        let mut req = format!(
            "{}/auth/terminal{suffix}",
            f.base.replace("http://", "ws://")
        )
        .into_client_request()
        .unwrap();
        let headers = req.headers_mut();
        headers.insert("cookie", cookie.parse().unwrap());
        headers.insert("origin", origin.parse().unwrap());
        headers.insert("sec-websocket-protocol", BROWSER.parse().unwrap());
        if bearer {
            headers.insert("authorization", "Bearer mixed".parse().unwrap());
        }
        let host = f.base.trim_start_matches("http://");
        async move { client_async(req, tokio::net::TcpStream::connect(host).await.unwrap()).await }
    };
    for (suffix, origin, mixed) in [
        ("?x=1", ORIGIN, false),
        ("", "https://other.invalid", false),
        ("", ORIGIN, true),
    ] {
        assert!(
            matches!(connect(suffix,origin,mixed).await,Err(Error::Http(r)) if r.status()==StatusCode::FORBIDDEN)
        );
    }
    let start = json!({"type":"start","instance_id":instance,"confirm_stop_instance_id":instance,"tenant_id":f.tenant,
        "principal_id":f.principal,"csrf_token":csrf,"spec_version":7,"duration_seconds":45,"idempotency_key":key});
    for field in [
        "csrf_token",
        "tenant_id",
        "principal_id",
        "confirm_stop_instance_id",
        "command",
    ] {
        let (mut socket, _) = connect("", ORIGIN, false).await?;
        let mut invalid = start.clone();
        invalid[field] = json!(Uuid::new_v4());
        socket
            .send(Message::Text(invalid.to_string().into()))
            .await?;
        assert!(
            matches!(socket.next().await,Some(Ok(Message::Close(Some(frame)))) if u16::from(frame.code)==4403)
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let (mut stale, _) = connect("", ORIGIN, false).await?;
    let mut outdated = start.clone();
    outdated["spec_version"] = json!(6);
    outdated["idempotency_key"] = json!(Uuid::new_v4());
    stale
        .send(Message::Text(outdated.to_string().into()))
        .await?;
    assert!(
        matches!(stale.next().await, Some(Ok(Message::Close(Some(frame))))
        if u16::from(frame.code) == 4409 && frame.reason.is_empty())
    );
    drop(stale);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let (mut socket, _) = connect("", ORIGIN, false).await?;
    socket.send(Message::Text(start.to_string().into())).await?;
    assert_eq!(
        socket.next().await.transpose()?,
        Some(Message::Text(r#"{"type":"ready"}"#.into()))
    );
    socket
        .send(Message::Text(
            r#"{"type":"resize","cols":98,"rows":32}"#.into(),
        ))
        .await?;
    let binary = Message::Binary(vec![0, 255, 27, 91, 65].into());
    socket.send(binary.clone()).await?;
    assert_eq!(socket.next().await.transpose()?, Some(binary));
    let response = f
        .client
        .post(format!("{}/auth/logout", f.base))
        .header("cookie", &cookie)
        .header("origin", ORIGIN)
        .header("x-csrf-token", &csrf)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let next = tokio::time::timeout(Duration::from_secs(5), socket.next()).await?;
    assert!(matches!(next,Some(Ok(Message::Close(Some(frame)))) if u16::from(frame.code)==4403));
    tokio::time::timeout(Duration::from_secs(5), observed).await??;
    assert!(
        matches!(connect("",ORIGIN,false).await,Err(Error::Http(r)) if r.status()==StatusCode::UNAUTHORIZED)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    drop(socket);
    f.close().await
}
