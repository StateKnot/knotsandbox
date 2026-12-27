use super::*;
#[path = "terminal_http.rs"]
mod http;
use sandbox_platform::{
    auth::{ScopeProfile, VerifiedIdentity},
    db::Actor,
    grants::{CreateGrant, ProjectGrant},
    terminal_ledger::TerminalLease,
    terminal_transport::TerminalAttempt,
};

struct Session {
    runtime: ConnectRuntime,
    actor: Actor,
    manager: Actor,
    grant: ProjectGrant,
    lease: TerminalLease,
    attempt: TerminalAttempt,
    request: AdmissionRequest,
}

impl Session {
    async fn new() -> anyhow::Result<Self> {
        let runtime = Box::pin(connect_runtime(
            chrono::Utc::now() + chrono::Duration::days(2),
        ))
        .await?;
        let f = &runtime.f;
        f.bind_client_id("terminal-client").await?;
        let mut actor = f.actor.clone();
        actor.authorization = Some(VerifiedIdentity {
            issuer: "https://issuer.example.test".into(),
            subject: actor.principal_id.to_string(),
            client_id: Some("terminal-client".into()),
            scope_profile: ScopeProfile::ActionScopes,
            scopes: vec!["sessions:create".into(), "instances:hard_stop".into()],
            expires_at: chrono::Utc::now().timestamp() + 120,
        });
        let (manager, grant) = delegate_terminal(&runtime).await?;
        let instance = &runtime.instance;
        let ticket = f
            .database
            .issue_terminal_ticket(&actor, instance.id, instance.spec_version, 60)
            .await
            .map_err(api_failure)?;
        let mut lease = f
            .database
            .redeem_terminal_ticket(&actor, instance.id, ticket.session_id, ticket.secret())
            .await
            .map_err(api_failure)?;
        let attempt = lease.take_attempt().unwrap();
        let mut request = exec_request(
            &runtime.service.config,
            &runtime.context,
            attempt.session_id,
            attempt.dispatch_attempt_id,
        );
        let o = request.object.as_mut().unwrap();
        o["command"][1] = json!("terminal");
        o["command"][2] = json!("--session-id");
        o["tty"] = json!(true);
        o["stderr"] = json!(false);
        Ok(Self {
            runtime,
            actor,
            manager,
            grant,
            lease,
            attempt,
            request,
        })
    }
}

// Only the manager's initial authority comes from the owner. The terminal
// service must pass the same delegation checks as an API caller.
async fn delegate_terminal(runtime: &ConnectRuntime) -> anyhow::Result<(Actor, ProjectGrant)> {
    let f = &runtime.f;
    let tenant = f.actor.tenant_id;
    let project = runtime.instance.project_id;
    let id = Uuid::new_v4();
    let mut tx = f.owner_transaction().await?;
    sqlx::query(
        "INSERT INTO principals(id,kind,display_name) VALUES($1,'USER','Terminal manager')",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO principal_identities(principal_id,issuer,subject) VALUES($1,'https://issuer.example.test',$2)")
        .bind(id).bind(id.to_string()).execute(&mut *tx).await?;
    for action in ["grants:write", "sessions:create"] {
        sqlx::query(
            "INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,$4)",
        )
        .bind(tenant)
        .bind(project)
        .bind(id)
        .bind(action)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    let manager = Actor {
        tenant_id: tenant,
        principal_id: id,
        request_id: Uuid::new_v4(),
        authorization: Some(VerifiedIdentity {
            issuer: "https://issuer.example.test".into(),
            subject: id.to_string(),
            client_id: None,
            scope_profile: ScopeProfile::ActionScopes,
            scopes: vec!["grants:write".into(), "sessions:create".into()],
            expires_at: chrono::Utc::now().timestamp() + 120,
        }),
    };
    let request = CreateGrant {
        principal_id: f.actor.principal_id,
        action: "sessions:create".into(),
        expires_at: Some(chrono::Utc::now() + chrono::Duration::seconds(90)),
    };
    let granted = f
        .database
        .create_project_grant(&manager, project, &request, "grant-terminal")
        .await
        .map_err(api_failure)?;
    Ok((manager, granted.body.resource))
}

#[tokio::test]
#[ignore = "requires real PostgreSQL and separate admission/gateway roles"]
async fn terminal_connect_is_bound_to_one_live_review() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let s = Box::pin(Session::new()).await?;
    let service = &s.runtime.service;
    let mut tx = service
        .database
        .begin(s.actor.tenant_id)
        .await
        .map_err(api_failure)?;
    let id = s.attempt.identity;
    let stale: bool =
        sqlx::query_scalar("SELECT sandbox_admit_terminal_connect($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
            .bind(s.runtime.instance.project_id)
            .bind(s.runtime.instance.id)
            .bind(s.attempt.session_id)
            .bind(s.attempt.dispatch_attempt_id)
            .bind(Uuid::new_v4())
            .bind(id.runtime_generation)
            .bind(id.launch_id)
            .bind(Uuid::new_v4())
            .bind(id.cluster_epoch)
            .bind(&s.attempt.namespace)
            .fetch_one(&mut *tx)
            .await?;
    assert!(!stale, "replaced Pod cannot use the observed attempt");
    tx.commit().await?;
    for (field, value) in [
        ("tty", json!(false)),
        ("stderr", json!(true)),
        ("stdin", json!(false)),
        ("container", json!("stale")),
    ] {
        let mut bad = s.request.clone();
        bad.object.as_mut().unwrap()[field] = value;
        assert!(Box::pin(service.decide(&bad)).await.is_err());
    }
    let mut dry = s.request.clone();
    dry.dry_run = true;
    assert!(Box::pin(service.decide(&dry)).await.is_err());
    let mut wrong = s.request.clone();
    wrong.object.as_mut().unwrap()["command"][5] = json!(Uuid::new_v4());
    assert!(Box::pin(service.decide(&wrong)).await.is_err());
    let mut rival = s.request.clone();
    rival.uid = Uuid::new_v4().to_string();
    let (one, two) = tokio::join!(
        Box::pin(service.decide(&s.request)),
        Box::pin(service.decide(&rival))
    );
    assert_ne!(
        one.is_ok(),
        two.is_ok(),
        "exactly one live CONNECT: {one:?} {two:?}"
    );
    let (winner, loser) = if one.is_ok() {
        (&s.request, &rival)
    } else {
        (&rival, &s.request)
    };
    assert!(Box::pin(service.decide(winner)).await.is_ok());
    assert!(Box::pin(service.decide(loser)).await.is_err());
    let mut tx = s.runtime.f.owner_transaction().await?;
    sqlx::query(
        "UPDATE grants SET version=version+1 WHERE principal_id=$1 AND action='sessions:create'",
    )
    .bind(s.actor.principal_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    assert!(Box::pin(service.decide(winner)).await.is_err());
    assert!(
        s.runtime
            .f
            .database
            .heartbeat_terminal(&s.lease)
            .await
            .is_err()
    );
    assert_eq!(s.attempt.session_id, s.lease.session_id());
    Ok(())
}

async fn peer(attempt: TerminalAttempt) -> anyhow::Result<terminal_socket::Peer> {
    let verified = sandbox_platform::gateway_runtime::VerifiedRuntime {
        identity: attempt.identity,
        namespace: attempt.namespace.clone(),
        pod_name: format!("sbx-ws-{}", attempt.workspace_id),
        container: format!("workload-{}", attempt.identity.launch_id),
    };
    terminal_socket::open(attempt, verified, terminal_socket::PROTOCOL).await
}

async fn send_exit(socket: &mut terminal_socket::Socket) -> anyhow::Result<()> {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let mut exit = vec![3];
    serde_json::to_writer(
        &mut exit,
        &json!({"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"17"}]}}),
    )?;
    socket.send(Message::Binary(exit.into())).await?;
    socket.close(None).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL, admission role and two loopback WebSockets"]
async fn admitted_exit_returns_only_its_activity_slot() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let s = Box::pin(Session::new()).await?;
    let f = &s.runtime.f;
    let db = &f.database;
    let instance = &s.runtime.instance;
    assert!(Box::pin(s.runtime.service.decide(&s.request)).await.is_ok());
    let mut raw = db.begin(s.actor.tenant_id).await.map_err(api_failure)?;
    let denied=sqlx::query("UPDATE instances SET slot_held=false,activity_kind=NULL,activity_id=NULL,activity_generation=NULL WHERE id=$1")
        .bind(instance.id).execute(&mut *raw).await.unwrap_err();
    assert_eq!(
        denied.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    raw.rollback().await?;
    let mut link = Box::pin(peer(s.attempt)).await?;
    send_exit(&mut link.remote).await?;
    assert_eq!(
        Box::pin(db.supervise_terminal(&s.lease, link.watch))
            .await
            .map_err(|e| anyhow::anyhow!("terminal settlement failed: {e:?}"))?,
        17
    );
    assert!(!link.cancel.is_cancelled());
    assert!(
        Box::pin(s.runtime.service.decide(&s.request))
            .await
            .is_err()
    );
    let mut tx = f.owner_transaction().await?;
    let settled:bool=sqlx::query_scalar("SELECT s.process_exit_code=17 AND s.process_exited_at IS NOT NULL AND s.termination_proof_id IS NULL
  AND NOT i.slot_held AND i.activity_id IS NULL AND i.idle_since IS NOT NULL AND i.desired_state='RUNNING'
  AND i.compute_lease_id=$2 AND i.compute_lease_expires_at=$3
  AND (SELECT count(*) FROM domain_events WHERE aggregate_id=s.id AND event_type='terminal.exited')=1
  AND (SELECT count(*) FROM audit_events WHERE resource_id=s.id AND action='terminal.exited')=1
  FROM terminal_sessions s JOIN instances i ON i.id=s.instance_id WHERE s.id=$1")
  .bind(s.lease.session_id()).bind(instance.compute_lease_id).bind(instance.compute_lease_expires_at)
  .fetch_one(&mut *tx).await?;
    tx.commit().await?;
    assert!(settled);
    let ticket = db
        .issue_terminal_ticket(&s.actor, instance.id, instance.spec_version + 2, 60)
        .await
        .map_err(api_failure)?;
    let next = db
        .redeem_terminal_ticket(&s.actor, instance.id, ticket.session_id, ticket.secret())
        .await
        .map_err(api_failure)?;
    assert!(!db.interrupt_terminal(&s.lease).await.map_err(api_failure)?);
    assert!(db.heartbeat_terminal(&s.lease).await.is_err());
    db.heartbeat_terminal(&next).await.map_err(api_failure)?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL, admission role and two loopback WebSockets"]
async fn missing_review_or_socket_loss_cannot_release_the_slot() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    for admitted in [false, true] {
        let s = Box::pin(Session::new()).await?;
        let f = &s.runtime.f;
        if admitted {
            assert!(Box::pin(s.runtime.service.decide(&s.request)).await.is_ok());
        }
        let mut link = Box::pin(peer(s.attempt)).await?;
        if admitted {
            drop(link.user);
        } else {
            send_exit(&mut link.remote).await?;
        }
        assert!(
            Box::pin(f.database.supervise_terminal(&s.lease, link.watch))
                .await
                .is_err()
        );
        let mut tx = f.owner_transaction().await?;
        let held:bool=sqlx::query_scalar("SELECT i.slot_held AND s.interrupted_at IS NOT NULL AND s.process_exited_at IS NULL AND s.termination_proof_id IS NULL
   FROM terminal_sessions s JOIN instances i ON i.activity_id=s.id AND i.id=s.instance_id WHERE s.id=$1")
 .bind(s.lease.session_id()).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        assert!(held);
        assert!(
            Box::pin(s.runtime.service.decide(&s.request))
                .await
                .is_err()
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires real PostgreSQL event contention and loopback WebSockets"]
async fn revocation_while_recording_exit_rolls_back_the_release() -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let s = Box::pin(Session::new()).await?;
    let f = &s.runtime.f;
    assert!(Box::pin(s.runtime.service.decide(&s.request)).await.is_ok());
    let mut link = Box::pin(peer(s.attempt)).await?;
    send_exit(&mut link.remote).await?;
    let mut blocker = f.owner_transaction().await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await?;
    sqlx::query(
        "SELECT project_id FROM event_stream_heads WHERE tenant_id=$1 AND project_id=$2 FOR UPDATE",
    )
    .bind(s.actor.tenant_id)
    .bind(s.runtime.instance.project_id)
    .fetch_one(&mut *blocker)
    .await?;
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(2),async {
            loop {
                let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))")
                    .bind(pid).fetch_one(&f.owner).await?;
                if waiting {break;}
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<_,anyhow::Error>(())
        }).await??;
        sqlx::query("UPDATE grants SET enabled=false WHERE tenant_id=$1 AND principal_id=$2 AND action='sessions:create'")
            .bind(s.actor.tenant_id).bind(s.actor.principal_id).execute(&mut *blocker).await?;
        blocker.commit().await?;
        Ok::<_, anyhow::Error>(())
    };

    let (result, revoked) = tokio::join!(
        Box::pin(f.database.supervise_terminal(&s.lease, link.watch)),
        revoke
    );
    revoked?;
    assert!(result.is_err());
    let mut tx = f.owner_transaction().await?;
    let held:bool=sqlx::query_scalar("SELECT i.slot_held AND s.interrupted_at IS NOT NULL AND s.process_exit_code IS NULL
        AND NOT EXISTS(SELECT 1 FROM domain_events WHERE aggregate_id=s.id AND event_type='terminal.exited')
        AND NOT EXISTS(SELECT 1 FROM audit_events WHERE resource_id=s.id AND action='terminal.exited')
        FROM terminal_sessions s JOIN instances i ON i.activity_id=s.id AND i.id=s.instance_id WHERE s.id=$1")
        .bind(s.lease.session_id()).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    assert!(held);
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL, admission role and two loopback WebSockets"]
async fn live_supervisor_closes_both_sockets_when_grant_changes() -> anyhow::Result<()> {
    check_live_revocation(false).await
}

#[tokio::test]
#[ignore = "requires PostgreSQL, admission role and two loopback WebSockets"]
async fn managed_terminal_revocation_interrupts_the_active_relay() -> anyhow::Result<()> {
    check_live_revocation(true).await
}

async fn check_live_revocation(revoke_session: bool) -> anyhow::Result<()> {
    use futures_util::StreamExt;
    let _serial = support::serial().await;
    let s = Box::pin(Session::new()).await?;
    let f = &s.runtime.f;
    assert!(Box::pin(s.runtime.service.decide(&s.request)).await.is_ok());
    let mut link = Box::pin(peer(s.attempt)).await?;
    let revoke = async {
        // Wait for a committed heartbeat after redemption, then revoke.
        let mut tx = f.owner_transaction().await?;
        loop {
            let live:bool=sqlx::query_scalar("SELECT supervisor_until>redeemed_at+interval '15 seconds' AND exec_admitted_at IS NOT NULL AND supervisor_until>exec_admitted_at+interval '15 seconds'
                FROM terminal_sessions WHERE id=$1")
                .bind(s.lease.session_id()).fetch_one(&mut *tx).await?;
            if live {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if revoke_session {
            tx.commit().await?;
            let revoked = f
                .database
                .revoke_project_grant(
                    &s.manager,
                    s.runtime.instance.project_id,
                    s.grant.id,
                    "revoke-terminal",
                    s.grant.version,
                )
                .await
                .map_err(api_failure)?;
            assert!(revoked.body.resource.revoked_at.is_some());
        } else {
            sqlx::query("UPDATE grants SET enabled=false WHERE principal_id=$1 AND action='instances:hard_stop'")
            .bind(s.actor.principal_id).execute(&mut *tx).await?;
            tx.commit().await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(8), async {
        let (result, revoked) = tokio::join!(
            Box::pin(f.database.supervise_terminal(&s.lease, link.watch)),
            revoke
        );
        revoked?;
        assert!(result.is_err());
        for socket in [&mut link.user, &mut link.remote] {
            assert!(matches!(
                socket.next().await,
                None | Some(Err(_)) | Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_)))
            ));
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert!(
        !f.database
            .interrupt_terminal(&s.lease)
            .await
            .map_err(api_failure)?
    );
    Ok(())
}
