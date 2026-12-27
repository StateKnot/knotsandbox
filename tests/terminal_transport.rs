//! Two loopback WebSocket upgrades. Kubernetes is a protocol peer only.
#[path = "support/terminal_socket.rs"]
mod terminal_socket;
use anyhow::Context;
use axum::http::StatusCode;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use sandbox_platform::{
    execution::DispatchIdentity,
    gateway_runtime::VerifiedRuntime,
    terminal_transport::{TerminalAttempt, TerminalError, TerminalExit},
};
use std::time::Duration;
use terminal_socket::{PROTOCOL, Socket};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type Report = Result<TerminalExit, TerminalError>;

struct TestSession {
    binding: (Uuid, Uuid),
    identity: DispatchIdentity,
    user: Socket,
    remote: Socket,
    result: oneshot::Receiver<Report>,
    cancel: CancellationToken,
}

async fn session() -> anyhow::Result<TestSession> {
    configured(|_, _| {}, PROTOCOL).await
}

async fn configured(
    configure: impl FnOnce(&mut TerminalAttempt, &mut VerifiedRuntime),
    protocol: &str,
) -> anyhow::Result<TestSession> {
    let session_id = Uuid::new_v4();
    let dispatch_attempt_id = Uuid::new_v4();
    let workspace_id = Uuid::new_v4();
    let identity = DispatchIdentity {
        runtime_generation: 7,
        launch_id: Uuid::new_v4(),
        pod_uid: Uuid::new_v4(),
        cluster_epoch: Uuid::new_v4(),
    };
    let pod = format!("sbx-ws-{workspace_id}");
    let container = format!("workload-{}", identity.launch_id);
    let mut verified = VerifiedRuntime {
        identity,
        namespace: "sandbox-test".into(),
        pod_name: pod,
        container,
    };
    let mut attempt = TerminalAttempt {
        session_id,
        dispatch_attempt_id,
        workspace_id,
        namespace: "sandbox-test".into(),
        identity,
        expires_at: Utc::now() + chrono::Duration::seconds(30),
    };
    configure(&mut attempt, &mut verified);
    let terminal_socket::Peer {
        user,
        remote,
        watch,
        cancel,
    } = terminal_socket::open(attempt, verified, protocol).await?;
    let (tx, result) = oneshot::channel();
    tokio::spawn(async move {
        let _ = tx.send(watch.wait().await);
    });
    Ok(TestSession {
        binding: (session_id, dispatch_attempt_id),
        identity,
        user,
        remote,
        result,
        cancel,
    })
}

async fn next(socket: &mut Socket) -> anyhow::Result<Message> {
    Ok(socket.next().await.context("unexpected end of stream")??)
}

#[tokio::test]
async fn interactive_bytes_and_resize_use_the_bound_launch_and_only_status_confirms_exit()
-> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), exercise_channels()).await?
}

async fn exercise_channels() -> anyhow::Result<()> {
    let mut s = session().await?;
    s.user
        .send(Message::Binary(vec![3, 0, 0xff, 0x04].into()))
        .await?;
    assert_eq!(
        next(&mut s.remote).await?,
        Message::Binary(vec![0, 3, 0, 0xff, 4].into())
    );
    s.user
        .send(Message::Text(
            r#"{"type":"resize","cols":113,"rows":42}"#.into(),
        ))
        .await?;
    let dimensions = next(&mut s.remote).await?.into_data();
    assert_eq!(dimensions[0], 4);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&dimensions[1..])?,
        serde_json::json!({"Height":42,"Width":113})
    );
    s.remote
        .send(Message::Binary(vec![1, 0xff, 0, 0x1b].into()))
        .await?;
    assert_eq!(
        next(&mut s.user).await?,
        Message::Binary(vec![0xff, 0, 0x1b].into())
    );
    let mut exit = vec![3];
    serde_json::to_writer(
        &mut exit,
        &serde_json::json!({
            "status":"Failure","reason":"NonZeroExitCode",
            "details":{"causes":[{"reason":"ExitCode","message":"17"}]}
        }),
    )?;
    s.remote.send(Message::Binary(exit.into())).await?;
    s.remote.close(None).await?;
    let status = s.result.await??;
    let (session_id, attempt_id) = s.binding;
    assert_eq!(
        status.exit_for(session_id, attempt_id, s.identity),
        Some(17)
    );
    assert_eq!(
        status.exit_for(Uuid::new_v4(), attempt_id, s.identity),
        None
    );
    assert_eq!(
        status.exit_for(session_id, Uuid::new_v4(), s.identity),
        None
    );
    let mut replaced = s.identity;
    replaced.pod_uid = Uuid::new_v4();
    assert_eq!(status.exit_for(session_id, attempt_id, replaced), None);
    assert!(!s.cancel.is_cancelled());
    Ok(())
}

#[tokio::test]
async fn an_error_close_after_a_status_frame_cannot_settle_the_activity() -> anyhow::Result<()> {
    use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut s = session().await?;
        let mut status = vec![3];
        status.extend_from_slice(br#"{"status":"Success"}"#);
        s.remote.send(Message::Binary(status.into())).await?;
        s.remote
            .close(Some(CloseFrame {
                code: CloseCode::Error,
                reason: "interrupted".into(),
            }))
            .await?;
        assert_eq!(s.result.await?, Err(TerminalError::Interrupted));
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn stale_identity_or_expired_attempt_is_denied_before_switching_protocols()
-> anyhow::Result<()> {
    use tokio_tungstenite::tungstenite::Error;
    type Change = fn(&mut TerminalAttempt, &mut VerifiedRuntime);
    let cases: &[Change] = &[
        |_, v| v.identity.runtime_generation += 1,
        |_, v| v.identity.pod_uid = Uuid::new_v4(),
        |_, v| v.identity.cluster_epoch = Uuid::new_v4(),
        |_, v| v.identity.launch_id = Uuid::new_v4(),
        |_, v| v.container = "workload-stale".into(),
        |a, _| a.workspace_id = Uuid::new_v4(),
        |a, _| a.namespace = "other-project".into(),
        |a, _| a.expires_at = Utc::now() - chrono::Duration::seconds(1),
        |a, _| a.session_id = Uuid::nil(),
        |a, _| a.dispatch_attempt_id = Uuid::nil(),
    ];
    let wrong_protocol: (Change, &str) = (|_, _| {}, "v5.channel.k8s.io");
    tokio::time::timeout(Duration::from_secs(5), async {
        let changes = cases.iter().map(|e| (*e, PROTOCOL)).chain([wrong_protocol]);
        for (edit, proto) in changes {
            let err = configured(edit, proto)
                .await
                .err()
                .context("unexpected upgrade")?;
            assert!(matches!(err.downcast_ref::<Error>(),
                Some(Error::Http(r)) if r.status()==StatusCode::FORBIDDEN
            ));
        }
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn slow_client_stops_the_relay_without_buffering_an_unbounded_stream() -> anyhow::Result<()> {
    let s = tokio::time::timeout(Duration::from_secs(5), session()).await??;
    let TestSession {
        mut remote,
        user,
        result,
        ..
    } = s;
    let feed = tokio::spawn(async move {
        let message = Message::Binary(vec![1; 32 * 1024].into());
        // Beyond the TCP window. The client intentionally never calls recv.
        for _ in 0..1024 {
            if remote.send(message.clone()).await.is_err() {
                break;
            }
        }
        remote
    });
    let outcome = tokio::time::timeout(Duration::from_secs(8), result).await;
    feed.abort();
    drop(user);
    assert_eq!(outcome??, Err(TerminalError::SlowPeer));
    Ok(())
}

#[tokio::test]
async fn a_guest_receipt_and_client_disconnect_do_not_prove_process_exit() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut s = session().await?;
        let mut spoof = vec![1];
        spoof.extend_from_slice(br#"{"status":"Success"}"#);
        s.remote.send(Message::Binary(spoof.into())).await?;
        assert!(matches!(next(&mut s.user).await?, Message::Binary(_)));
        s.remote.close(None).await?;
        assert_eq!(s.result.await?, Err(TerminalError::Interrupted));
        let mut s = session().await?;
        s.user.close(None).await?;
        assert_eq!(s.result.await?, Err(TerminalError::Interrupted));
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn cancellation_and_absolute_deadline_close_even_a_silent_connection() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let s = session().await?;
        s.cancel.cancel();
        assert_eq!(s.result.await?, Err(TerminalError::Revoked));
        let s = configured(
            |attempt, _| attempt.expires_at = Utc::now() + chrono::Duration::seconds(1),
            PROTOCOL,
        )
        .await?;
        assert_eq!(s.result.await?, Err(TerminalError::Expired));
        anyhow::Ok(())
    })
    .await?
}

#[tokio::test]
async fn clients_cannot_send_commands_as_control_messages_or_exceed_frame_limits()
-> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        for bad in [
            r#"{"type":"resize","cols":0,"rows":20}"#,
            r#"{"type":"resize","cols":90,"rows":4097}"#,
            r#"{"type":"resize","cols":90,"rows":10,"argv":["true"]}"#,
            r#"{"type":"exit","code":0}"#,
        ] {
            let mut s = session().await?;
            s.user.send(Message::Text(bad.into())).await?;
            assert_eq!(s.result.await?, Err(TerminalError::Protocol));
        }
        let mut s = session().await?;
        s.user
            .send(Message::Binary(vec![0; 32 * 1024 + 1].into()))
            .await?;
        assert_eq!(s.result.await?, Err(TerminalError::Interrupted));
        let mut s = session().await?;
        s.remote
            .send(Message::Binary(vec![3; 16 * 1024 + 2].into()))
            .await?;
        assert_eq!(s.result.await?, Err(TerminalError::Protocol));
        anyhow::Ok(())
    })
    .await?
}

/// Run inside an isolated workload container with the built Runner and PTY
/// probe. Both WebSocket hops are real. The API server and kubelet are simulated.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires isolated Docker UID 1000 and a disposable /workspace"]
async fn web_socket_to_linux_runner_round_trip() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(10), linux_round_trip()).await?
}

#[cfg(target_os = "linux")]
async fn linux_round_trip() -> anyhow::Result<()> {
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = session().await?;
    let mut probe = tokio::process::Command::new("/usr/bin/python3")
        .args([
            "-B",
            "/pty-test.py",
            "--gateway-probe",
            &s.binding.0.to_string(),
            &s.binding.1.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut input = probe.stdin.take().context("probe stdin")?;
    let mut output = probe.stdout.take().context("probe stdout")?;
    s.user
        .send(Message::Text(
            r#"{"type":"resize","cols":113,"rows":42}"#.into(),
        ))
        .await?;
    let resize = next(&mut s.remote).await?.into_data();
    assert_eq!(resize[0], 4);
    input.write_all(&resize[1..]).await?;
    input.write_all(b"\n").await?;
    s.user
        .send(Message::Binary(
            b"printf 'cwd=%s\\n' \"$PWD\"; stty size\n"
                .as_slice()
                .into(),
        ))
        .await?;
    let line = next(&mut s.remote).await?.into_data();
    assert_eq!(line[0], 0);
    input.write_all(&line[1..]).await?;
    let len = output.read_u32().await? as usize;
    anyhow::ensure!((1..=8192).contains(&len), "bad PTY output length");
    let mut reply = vec![1; len + 1];
    output.read_exact(&mut reply[1..]).await?;
    s.remote.send(Message::Binary(reply.into())).await?;
    let body = next(&mut s.user).await?.into_data();
    let text = std::str::from_utf8(&body)?;
    assert!(text.contains("cwd=/workspace\r\n"));
    assert!(text.contains("42 113\r\n"));
    s.user
        .send(Message::Binary(b"exit 17\n".as_slice().into()))
        .await?;
    let exit = next(&mut s.remote).await?.into_data();
    assert_eq!(exit[0], 0);
    input.write_all(&exit[1..]).await?;
    let code = probe.wait().await?.code().context("runner interrupted")?;
    assert_eq!(code, 17);
    let mut status = vec![3];
    serde_json::to_writer(
        &mut status,
        &serde_json::json!({"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":code.to_string()}]}}),
    )?;
    s.remote.send(Message::Binary(status.into())).await?;
    s.remote.close(None).await?;
    assert_eq!(
        s.result
            .await??
            .exit_for(s.binding.0, s.binding.1, s.identity),
        Some(code)
    );
    Ok(())
}
