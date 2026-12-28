use super::{CompletedFileProcess, DispatchIdentity, FileTerminal, api_failure, checksum};
use super::{Ready, cloud_support, signed_api, support};
use anyhow::{Context, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use sandbox_platform::{
    gateway_ledger::NormalProcessCompletion,
    output_store::{OssOutputStore, SegmentPayload},
    runner::RunSummary,
};
use serde_json::{Value, json};
use std::{os::unix::fs::PermissionsExt, process::Stdio, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};
use uuid::Uuid;

async fn deliver(input: &Value, crash: bool) -> anyhow::Result<Value> {
    let mut command = Command::new("node");
    if crash {
        command.args(["--import", "./tests/fixtures/catalog/job-http.mjs"]);
    }
    let mut child = command
        .arg("sdk/typescript/examples/checksum-worker.mjs")
        .arg(input["directory"].as_str().context("directory")?)
        .arg(input["baseUrl"].as_str().context("origin")?)
        .arg("--loopback")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").context("PATH")?)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    child
        .stdin
        .take()
        .context("stdin")?
        .write_all(&serde_json::to_vec(input)?)
        .await?;
    let output = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output()).await??;
    ensure!(
        output.status.code() == Some(if crash { 73 } else { 0 }),
        "unexpected checksum worker exit"
    );
    serde_json::from_slice(&output.stdout).context("missing worker receipt")
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL, signed loopback HTTP, local OSS fixture and built Node 24 SDK"]
async fn signed_checksum_job_resumes_after_process_exit_and_commits_one_upload()
-> anyhow::Result<()> {
    let _serial = support::serial().await;
    let r = Ready::new(4, 4096).await?;
    let cloud = cloud_support::Cloud::new().await?;
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let output_cloud = cloud_support::Cloud::new().await?;
    let (store, reader) = output_cloud.outputs()?;
    let server = signed_api(&r, &cloud, Some(Arc::new(reader))).await?;
    let job = json!({
        "baseUrl": server.origin, "token": server.token, "tenantId": r.f.actor.tenant_id,
        "projectId": r.f.request.project_id, "directory": dir.path(), "jobId": Uuid::new_v4(),
        "template": {"name":"integration-template","version":"1","digest":format!("sha256:{}", "a".repeat(64))},
        "profile": {"name":"integration-policy","version":"1"},
        "inputBase64": STANDARD.encode(b"abc")
    });
    let lost = deliver(&job, true).await?;
    let saved = deliver(&job, false).await?;
    assert_eq!(saved["phase"], "WAIT_CREATE");
    assert_eq!(saved["instanceId"], lost["instanceId"]);
    assert_eq!(saved["operations"]["CREATE"], lost["operationId"]);
    assert_eq!(deliver(&job, false).await?, saved);
    let id: Uuid = serde_json::from_value(saved["instanceId"].clone())?;
    // Synthetic worker readiness; this fixture never asserts a guest launched.
    r.f.seed_observed_state(id, "RUNNING").await?;
    let mut tx = r.f.owner_transaction().await?;
    sqlx::query("UPDATE instances SET pod_uid=$3,ready_generation=runtime_generation,ready_launch_id=launch_id,ready_pod_uid=$3,ready_cluster_epoch=cluster_epoch,ready_observed_at=clock_timestamp(), observed_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2")
        .bind(r.f.actor.tenant_id).bind(id).bind(Uuid::new_v4()).execute(&mut *tx).await?;
    let (runtime_generation,launch_id,pod_uid,cluster_epoch) = sqlx::query_as("SELECT runtime_generation,launch_id,pod_uid,cluster_epoch FROM instances WHERE tenant_id=$1 AND id=$2")
        .bind(r.f.actor.tenant_id).bind(id).fetch_one(&mut *tx).await?;
    let identity = DispatchIdentity {
        runtime_generation,
        launch_id,
        pod_uid,
        cluster_epoch,
    };
    for action in [
        "executions:create",
        "executions:read",
        "executions:output:read",
    ] {
        sqlx::query(
            "INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,$4)",
        )
        .bind(r.f.actor.tenant_id)
        .bind(r.f.request.project_id)
        .bind(r.f.actor.principal_id)
        .bind(action)
        .execute(&mut *tx)
        .await?;
    }
    for project in [None, Some(r.f.request.project_id)] {
        sqlx::query("INSERT INTO quota_accounts(tenant_id,project_id,dimension,limit_value) VALUES($1,$2,'EXECUTIONS',1)")
            .bind(r.f.actor.tenant_id).bind(project).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    r.f.seed_test_launch_certification(id, chrono::Utc::now() + chrono::Duration::days(2))
        .await?;
    let mut current = saved;
    for _ in 0..6 {
        current = deliver(&job, false).await?;
        if current["phase"] == "WAIT_FILE" {
            break;
        }
    }
    assert_eq!(current["phase"], "WAIT_FILE");
    assert!(current["operations"]["FILE_TRANSFER"].is_string());
    assert_eq!(
        current["operations"]["FILE_TRANSFER"],
        current["operations"]["COMMIT"]
    );
    assert_eq!(deliver(&job, false).await?, current);
    assert_eq!(
        cloud
            .wire
            .methods
            .lock()
            .await
            .iter()
            .filter(|m| *m == "PUT")
            .count(),
        1
    );
    finish_upload(&r, &current, identity).await?;
    let run = deliver(&job, false).await?;
    assert_eq!(run["phase"], "WAIT_EXECUTE");
    assert_eq!(deliver(&job, false).await?, run);
    finish_execution(&r, &run, identity, &store).await?;
    for phase in ["OUTPUT", "OUTPUT", "CLEANUP", "WAIT_STOP"] {
        let next = deliver(&job, false).await?;
        assert_eq!(next["phase"], phase, "{}", next["reason"]);
        assert_eq!(next["executionId"], run["executionId"]);
    }
    // Synthetic control-plane convergence only. No physical termination assertion.
    r.f.seed_observed_state(id, "STOPPED").await?;
    let delete = deliver(&job, false).await?;
    assert_eq!(delete["phase"], "WAIT_DELETE");
    assert_eq!(delete["result"], "VERIFIED");
    assert_eq!(delete["workspaceId"], current["workspaceId"]);
    assert_eq!(
        delete["operations"]
            .as_object()
            .context("operations")?
            .len(),
        6
    );
    assert_eq!(deliver(&job, false).await?, delete);
    Ok(())
}

async fn finish_upload(
    r: &Ready,
    snapshot: &Value,
    identity: DispatchIdentity,
) -> anyhow::Result<()> {
    let transfer = serde_json::from_value(snapshot["transferId"].clone())?;
    let operation = serde_json::from_value(snapshot["operations"]["FILE_TRANSFER"].clone())?;
    let (engine, claim) = r.claim(operation).await?;
    let prepared = r
        .gateway
        .begin_file_transfer_dispatch(&engine, &claim, transfer, identity)
        .await
        .map_err(api_failure)?;
    let attempt = prepared.request.dispatch_attempt_id;
    ensure!(r.admit(transfer, attempt, Uuid::new_v4()).await?);
    r.gateway
        .complete_file_transfer_process(
            &engine,
            &claim,
            transfer,
            attempt,
            &CompletedFileProcess {
                trusted_exit_code: 0,
                terminal: FileTerminal::Complete {
                    byte_length: 3,
                    sha256: checksum(b"abc"),
                },
            },
        )
        .await
        .map_err(api_failure)?;
    Ok(())
}

// A controlled guest report through the actual gateway ledger, local object wire and output SSE.
async fn finish_execution(
    r: &Ready,
    snapshot: &Value,
    identity: DispatchIdentity,
    store: &OssOutputStore,
) -> anyhow::Result<()> {
    let tenant_id = r.f.actor.tenant_id;
    let execution_id: Uuid = serde_json::from_value(snapshot["executionId"].clone())?;
    let operation = serde_json::from_value(snapshot["operations"]["EXECUTE"].clone())?;
    let (engine, claim) = r.claim(operation).await?;
    let prepared = r
        .gateway
        .begin_execution_dispatch(&engine, &claim, execution_id, identity)
        .await
        .map_err(api_failure)?;
    assert_eq!(
        prepared.request.argv,
        ["/usr/bin/sha256sum", "--", "input.bin"]
    );
    let dispatch_attempt_id = prepared.dispatch_attempt_id;
    let admitted: bool = sqlx::query_scalar("SELECT sandbox_admit_execution_connect($1,$2,$3,$4)")
        .bind(tenant_id)
        .bind(execution_id)
        .bind(dispatch_attempt_id)
        .bind(Uuid::new_v4())
        .fetch_one(&r.f.owner)
        .await?;
    ensure!(admitted);
    let stdout = format!("{}  input.bin\n", checksum(b"abc"));
    let mut ndjson = serde_json::to_vec(
        &json!({"sequence":0,"stream":"stdout","offset":0,"data":STANDARD.encode(&stdout)}),
    )?;
    ndjson.push(b'\n');
    let segment = store
        .put_segment(SegmentPayload {
            tenant_id,
            execution_id,
            dispatch_attempt_id,
            sequence: 0,
            first_frame_sequence: 0,
            last_frame_sequence: 0,
            raw_bytes: i64::try_from(stdout.len())?,
            ndjson,
        })
        .await?;
    r.gateway
        .record_execution_output_segment(&engine, &claim, &segment)
        .await
        .map_err(api_failure)?;
    let manifest = store.put_manifest(tenant_id,execution_id,dispatch_attempt_id,serde_json::to_vec(&json!({
        "schema_version":1,"tenant_id":tenant_id,"execution_id":execution_id,"dispatch_attempt_id":dispatch_attempt_id,
        "output_status":"COMPLETE","segments":[{"sequence":0,"first_frame_sequence":0,"last_frame_sequence":0,
        "raw_bytes":segment.raw_bytes,"object_bytes":segment.object_bytes,"sha256":segment.sha256}]
    }))?).await?;
    let bytes = u64::try_from(stdout.len())?;
    r.gateway
        .complete_execution_process(
            &engine,
            &claim,
            execution_id,
            dispatch_attempt_id,
            &NormalProcessCompletion {
                trusted_process_exit_code: 0,
                output_status: "COMPLETE".into(),
                manifest: Some(manifest),
                guest_report: RunSummary {
                    exit_code: Some(0),
                    signal: None,
                    timed_out: false,
                    cancelled: false,
                    output_complete: true,
                    output_truncated: false,
                    bytes_observed: bytes,
                    bytes_emitted: bytes,
                    termination_confirmed: true,
                },
            },
        )
        .await
        .map_err(api_failure)?;
    Ok(())
}
