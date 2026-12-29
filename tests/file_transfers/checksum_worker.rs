// Signed API, real worker/termination/gateway roles, TLS host and Kubernetes protocol fixtures.
#[path = "../file_transfer_http_support.rs"]
mod cloud_support;
mod signed_api;
#[allow(dead_code)]
#[path = "../worker_support/mod.rs"]
mod worker_support;

use crate::{
    db::Database,
    engine::OperationEngine,
    execution::DispatchIdentity,
    file_transfer::transport::{CompletedFileProcess, FileTerminal},
    gateway_ledger::NormalProcessCompletion,
    nodeguard::protocol::{LaunchBinding, LaunchPurpose},
    output_store::{OssOutputStore, SegmentPayload},
    runner::RunSummary,
    termination_client::test_support::{FixtureGuard, node},
    termination_ledger::{
        TerminationCompletion,
        tests::{FixtureRuntime, cleanup_runtime, enroll_node},
    },
    test_support_db::{self as support, api_failure},
};
use anyhow::{Context, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{os::unix::fs::PermissionsExt, process::Stdio, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command};
use uuid::Uuid;
use worker_support::{MockKube, stage, worker};

async fn deliver(input: &Value, crash: bool) -> anyhow::Result<Value> {
    deliver_with_fault(input, crash, None).await
}

async fn deliver_with_fault(
    input: &Value,
    crash: bool,
    fault: Option<&str>,
) -> anyhow::Result<Value> {
    let mut command = Command::new("node");
    if crash || fault.is_some() {
        command.args(["--import", "./tests/fixtures/catalog/job-http.mjs"]);
    }
    let mut child = command
        .arg(if input["runId"].is_string() {
            "sdk/typescript/examples/lifecycle-acceptance.mjs"
        } else {
            "sdk/typescript/examples/checksum-worker.mjs"
        })
        .arg(input["directory"].as_str().context("directory")?)
        .arg(input["baseUrl"].as_str().context("origin")?)
        .arg("--loopback")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env_clear()
        .env("LIFECYCLE_TEST_FAULT", fault.unwrap_or_default())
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
    lifecycle(false, false).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL, signed loopback HTTP, local OSS fixture and built Node 24 SDK"]
async fn signed_checksum_job_reopens_one_workspace_and_releases_both_launches() -> anyhow::Result<()>
{
    lifecycle(true, false).await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL, signed loopback HTTP, ECS/OSS fixtures and built Node 24 SDK"]
async fn test_cycle_counts_only_after_durable_volume_removal() -> anyhow::Result<()> {
    lifecycle(true, true).await
}

async fn recover(job: &Value, kind: &str, key: &str) -> anyhow::Result<Value> {
    let lost = deliver(job, true).await?;
    assert_eq!(lost["kind"], kind);
    let saved = deliver(job, false).await?;
    assert_eq!(saved["instanceId"], lost["instanceId"]);
    assert_eq!(saved["operations"][key], lost["operationId"]);
    assert_eq!(deliver(job, false).await?, saved);
    Ok(saved)
}

async fn lifecycle(resume: bool, disposable: bool) -> anyhow::Result<()> {
    let _serial = support::serial().await;
    let connections = support::Fixture::prepare_verified_connections().await?;
    let f = support::Fixture::new_with_verified_connections(1, &connections).await?;
    f.bind_client_id("file-transfer-fixture").await?;
    for script in [
        include_str!("../../scripts/sql/gateway-role.sql"),
        include_str!("../../scripts/sql/admission-role.sql"),
    ] {
        sqlx::raw_sql(script).execute(&f.owner).await?;
    }
    let gateway = OperationEngine::new(
        connections
            .runtime("TEST_GATEWAY_DATABASE_URL", "sandbox_gateway", 4)
            .await?
            .database(),
        "checksum-gateway".into(),
    )?;
    let admission = connections
        .runtime("TEST_ADMISSION_DATABASE_URL", "sandbox_admission", 2)
        .await?
        .database();
    let engine = OperationEngine::new(
        connections
            .runtime("TEST_TERMINATION_DATABASE_URL", "sandbox_termination", 4)
            .await?
            .database(),
        "checksum-termination".into(),
    )?;
    let mut tx = f.owner_transaction().await?;
    sqlx::query("INSERT INTO security_policy_versions(id,tenant_id,name,version,status,rules) VALUES($1,$2,'worker-deny-all',1,'APPROVED',$3)")
        .bind(Uuid::new_v4()).bind(f.actor.tenant_id).bind(json!({"profile":"deny-all","dns":true})).execute(&mut *tx).await?;
    for action in [
        "files:read",
        "files:write",
        "workspaces:read",
        "executions:create",
        "executions:read",
        "executions:output:read",
    ] {
        sqlx::query(
            "INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,$4)",
        )
        .bind(f.actor.tenant_id)
        .bind(f.request.project_id)
        .bind(f.actor.principal_id)
        .bind(action)
        .execute(&mut *tx)
        .await?;
    }
    if disposable {
        sqlx::query("INSERT INTO grants(tenant_id,project_id,principal_id,action) VALUES($1,$2,$3,'workspaces:delete')")
            .bind(f.actor.tenant_id).bind(f.request.project_id).bind(f.actor.principal_id).execute(&mut *tx).await?;
    }
    for project in [None, Some(f.request.project_id)] {
        for (dimension, limit) in [
            ("EXECUTIONS", 1),
            ("FILE_TRANSFERS", 1),
            ("FILE_TRANSFER_BYTES", 4096),
        ] {
            sqlx::query("INSERT INTO quota_accounts(tenant_id,project_id,dimension,limit_value) VALUES($1,$2,$3,$4)")
                .bind(f.actor.tenant_id).bind(project).bind(dimension).bind(limit).execute(&mut *tx).await?;
        }
    }
    tx.commit().await?;

    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let cloud = cloud_support::Cloud::new().await?;
    let output_cloud = cloud_support::Cloud::new().await?;
    let (store, reader) = output_cloud.outputs()?;
    let server = signed_api::signed_api(&f, &cloud, Some(Arc::new(reader))).await?;
    let mut job = json!({
        "baseUrl": server.origin, "token": server.token, "tenantId": f.actor.tenant_id,
        "projectId": f.request.project_id, "directory": dir.path(), "jobId": Uuid::new_v4(),
        "template": {"name":"integration-template","version":"1","digest":format!("sha256:{}", "a".repeat(64))},
        "profile": {"name":"worker-deny-all","version":"1"},
        "verifyAfterStart":resume, "inputBase64": STANDARD.encode(b"abc")
    });
    if disposable {
        let run = Uuid::new_v4();
        job["runId"] = json!(run);
        job["cycles"] = json!(2);
        job["confirmDeleteTestVolumes"] = json!(format!("{}:{run}:2", f.request.project_id));
    }
    let roles = Roles {
        gateway,
        admission,
        engine,
    };
    let mut f = f;
    for index in 0..if disposable { 2 } else { 1 } {
        let (runtime, saved) = cycle(f, &job, &roles, &store, &cloud, index).await?;
        if !disposable {
            runtime.guard.shutdown().await?;
            return Ok(());
        }
        f = remove_test_volume(&job, runtime, &saved, index).await?;
    }
    Ok(())
}

struct Roles {
    gateway: OperationEngine,
    admission: Database,
    engine: OperationEngine,
}

async fn prepare_runtime(
    f: support::Fixture,
    saved: &Value,
    engine: OperationEngine,
) -> anyhow::Result<(FixtureRuntime, MockKube, crate::worker::Worker)> {
    let id: Uuid = serde_json::from_value(saved["instanceId"].clone())?;
    let op = serde_json::from_value(saved["operations"]["CREATE"].clone())?;
    let instance = f
        .database
        .get_instance(&f.actor, id)
        .await
        .map_err(api_failure)?;
    let mock = MockKube::new(&f, &instance, op).await?;
    let w = worker(&f, &mock, "checksum-worker").await?;
    for _ in 0..3 {
        stage(&f, &w, op).await?;
    }
    let target = engine
        .database
        .load_termination_target(f.actor.tenant_id, op)
        .await
        .map_err(api_failure)?;
    let known = target.known_resources.context("recorded resources")?;
    let mut node = node();
    node.cluster_epoch = target.cluster_epoch;
    let mut tx = f.owner_transaction().await?;
    enroll_node(
        &mut tx,
        &node,
        Some(chrono::Utc::now() + chrono::Duration::days(2)),
    )
    .await?;
    tx.commit().await?;
    let launch = LaunchBinding {
        purpose: LaunchPurpose::Workload,
        tenant_id: f.actor.tenant_id,
        project_id: instance.project_id,
        instance_id: id,
        workspace_id: instance.workspace_id,
        generation: target.generation,
        launch_id: target.launch_id,
        pod_uid: known.pod_uid,
        namespace: target.namespace,
        pod_name: target.pod_name,
        pvc_uid: known.pvc_uid.parse()?,
        pv_uid: Uuid::new_v4(),
        pv_name: format!("pvc-{}", Uuid::new_v4()),
        csi_volume_handle: format!("d-{}", Uuid::new_v4().simple()),
    };
    let guard = FixtureGuard::start(node.clone()).await?;
    let runtime = FixtureRuntime {
        f,
        engine,
        node,
        launch,
        create_op: op,
        guard,
    };
    Ok((runtime, mock, w))
}

async fn resume_workspace(
    job: &Value,
    runtime: &mut FixtureRuntime,
    w: &crate::worker::Worker,
) -> anyhow::Result<()> {
    let saved = recover(job, "START", "START").await?;
    assert_eq!(saved["phase"], "WAIT_START");
    let op = serde_json::from_value(saved["operations"]["START"].clone())?;
    stage(&runtime.f, w, op).await?;
    let target = runtime
        .engine
        .database
        .load_termination_target(runtime.f.actor.tenant_id, op)
        .await
        .map_err(api_failure)?;
    let known = target.known_resources.context("resumed resources")?;
    assert_eq!(known.pvc_uid, runtime.launch.pvc_uid.to_string());
    assert_ne!(known.pod_uid, runtime.launch.pod_uid);
    assert_ne!(target.launch_id, runtime.launch.launch_id);
    assert_eq!(target.generation, runtime.launch.generation + 1);
    runtime.create_op = op;
    runtime.launch.pod_uid = known.pod_uid;
    runtime.launch.launch_id = target.launch_id;
    runtime.launch.generation = target.generation;

    Ok(())
}

// Scope ordering changes to this fixture's own operation in a shared test database.
async fn prioritize(f: &support::Fixture, op: &Value, role: &str) -> anyhow::Result<()> {
    let id: Uuid = serde_json::from_value(op.clone())?;
    let mut tx = f.owner_transaction().await?;
    let result = sqlx::query(
        "UPDATE operations SET next_attempt_at=(
        SELECT LEAST(min(eligible_at),clock_timestamp()) - interval '1 day'
        FROM operation_dispatch WHERE queue_role=$3)
        WHERE tenant_id=$1 AND id=$2",
    )
    .bind(f.actor.tenant_id)
    .bind(id)
    .bind(role)
    .execute(&mut *tx)
    .await?;
    ensure!(result.rows_affected() == 1);
    tx.commit().await?;
    Ok(())
}

async fn upload(
    f: &support::Fixture,
    job: &Value,
    saved: &Value,
    cloud: &cloud_support::Cloud,
    roles: &Roles,
    identity: DispatchIdentity,
) -> anyhow::Result<Vec<u8>> {
    let disposable = job["runId"].is_string();

    let mut current = saved.clone();
    for _ in 0..6 {
        current = deliver(job, false).await?;
        if current["phase"] == "WAIT_FILE" {
            break;
        }
    }
    assert_eq!(current["phase"], "WAIT_FILE", "{}", current["reason"]);
    assert!(current["operations"]["FILE_TRANSFER"].is_string());
    assert_eq!(
        current["operations"]["FILE_TRANSFER"],
        current["operations"]["COMMIT"]
    );
    assert_eq!(deliver(job, false).await?, current);
    let bytes = cloud
        .wire
        .objects
        .lock()
        .await
        .values()
        .find(|part| {
            !disposable
                || saved["jobId"]
                    .as_str()
                    .is_some_and(|id| part.as_slice() == id.as_bytes())
        })
        .context("uploaded part")?
        .clone();
    if disposable {
        assert_eq!(
            bytes,
            saved["jobId"].as_str().context("generated job")?.as_bytes()
        );
    } else {
        assert_eq!(bytes, b"abc");
    }
    prioritize(f, &current["operations"]["FILE_TRANSFER"], "FILE_TRANSFER").await?;
    finish_upload(&roles.gateway, &roles.admission, &current, identity, &bytes).await?;
    Ok(bytes)
}

async fn stop(
    job: &Value,
    runtime: &FixtureRuntime,
    mock: &MockKube,
    second: bool,
) -> anyhow::Result<()> {
    let stop_key = if second { "STOP_AFTER_START" } else { "STOP" };
    let stop = recover(job, "STOP", stop_key).await?;
    assert_eq!(stop["phase"], "WAIT_STOP");
    let claim = runtime
        .claim_stop(serde_json::from_value(
            stop["operations"][stop_key].clone(),
        )?)
        .await?;
    let (proof, proof_id) = runtime.proof(&claim).await?;
    mock.remove("Pod")?;
    let (cleanup, _) = cleanup_runtime(&runtime.launch, false);
    let receipt = cleanup.cleanup(&proof).await?.context("volume detached")?;
    let completion = runtime
        .engine
        .database
        .complete_termination(&runtime.engine, &claim, proof_id, &receipt)
        .await
        .map_err(api_failure)?;
    assert_eq!(completion, TerminationCompletion::Stopped);
    for dimension in ["CPU_MILLIS", "MEMORY_MIB", "EXECUTIONS", "FILE_TRANSFERS"] {
        assert_eq!(
            runtime.pending_dimension(dimension).await?,
            0,
            "{dimension}"
        );
    }
    assert_eq!(runtime.pending_dimension("INSTANCES").await?, 2);
    assert_eq!(runtime.pending_dimension("WORKSPACE_GIB").await?, 40);

    Ok(())
}

// Fork a closed, test-only SQLite checkpoint. The fault injector disallows all writes.
async fn expect_hold(
    job: &Value,
    fault: &str,
    reason: &str,
    operation: &Value,
) -> anyhow::Result<()> {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let source = std::path::Path::new(job["directory"].as_str().context("directory")?);
    std::fs::copy(source.join("jobs.sqlite"), dir.path().join("jobs.sqlite"))?;
    let mut fork = job.clone();
    fork["directory"] = json!(dir.path());
    let held = deliver_with_fault(&fork, false, Some(fault)).await?;
    assert_eq!(held["phase"], "RECONCILE", "{fault}");
    assert_eq!(held["reason"], reason, "{fault}");
    assert_eq!(&held["volumeOperationId"], operation);
    assert_eq!(held["completed"], 0);
    assert_eq!(
        deliver_with_fault(&fork, false, Some("offline")).await?,
        held
    );
    Ok(())
}

async fn remove_test_volume(
    job: &Value,
    runtime: FixtureRuntime,
    saved: &Value,
    index: usize,
) -> anyhow::Result<support::Fixture> {
    if index == 0 {
        for fault in [
            "missing-allocation",
            "wrong-launch",
            "missing-upload",
            "foreign-upload",
            "changed-account",
            "bad-transition",
            "duplicate-id",
        ] {
            expect_hold(job, fault, "EVIDENCE_MISMATCH", &Value::Null).await?;
        }
    }
    let pending = deliver(job, false).await?;
    assert!(pending["volumeOperationId"].is_null());
    assert_eq!(
        pending["phase"], "DELETE_TEST_VOLUME",
        "{}",
        pending["reason"]
    );
    let lost = deliver(job, true).await?;
    assert_eq!(lost["kind"], "DELETE_WORKSPACE");
    assert_eq!(lost["resourceId"], saved["workspaceId"]);
    let accepted = deliver(job, false).await?;
    assert_eq!(accepted["phase"], "WAIT_TEST_VOLUME");
    assert_eq!(accepted["completed"], index);
    assert_eq!(accepted["volumeOperationId"], lost["operationId"]);
    assert_eq!(deliver(job, false).await?, accepted);
    if index == 0 {
        expect_hold(
            job,
            "manual",
            "WAITING_OPERATOR_REVIEW",
            &lost["operationId"],
        )
        .await?;
    }
    let f = crate::volume_deletion::tests::finish_test_volume(
        runtime,
        serde_json::from_value(lost["operationId"].clone())?,
    )
    .await?;
    if index == 0 {
        expect_hold(
            job,
            "swapped-storage",
            "EVIDENCE_MISMATCH",
            &lost["operationId"],
        )
        .await?;
    }
    let finished = deliver(job, false).await?;
    assert_eq!(
        finished["phase"],
        if index == 0 { "JOB" } else { "DONE" },
        "{}",
        finished["reason"]
    );
    assert_eq!(finished["completed"], index + 1);
    assert_eq!(finished["thresholdMet"], false);
    if index == 0 {
        for field in [
            "volumeOperationId",
            "workspaceId",
            "instanceId",
            "result",
            "operations",
        ] {
            assert!(finished[field].is_null(), "{field}");
        }
    } else {
        assert_eq!(finished["volumeOperationId"], lost["operationId"]);
        assert_eq!(finished["workspaceId"], saved["workspaceId"]);
        assert_eq!(deliver(job, false).await?, finished);
    }
    Ok(f)
}

async fn cycle(
    f: support::Fixture,
    job: &Value,
    roles: &Roles,
    store: &OssOutputStore,
    cloud: &cloud_support::Cloud,
    index: usize,
) -> anyhow::Result<(FixtureRuntime, Value)> {
    let disposable = job["runId"].is_string();
    let resume = job["verifyAfterStart"] == true;
    let saved = recover(job, "CREATE", "CREATE").await?;
    assert_eq!(saved["phase"], "WAIT_CREATE");
    let (mut runtime, mock, w) = prepare_runtime(f, &saved, roles.engine.clone()).await?;
    let mut workspace = None;
    let launches = if resume { 2 } else { 1 };
    for round in 0..launches {
        let second = round == 1;
        if second {
            resume_workspace(job, &mut runtime, &w).await?;
        }
        runtime.register().await?;
        stage(&runtime.f, &w, runtime.create_op).await?;
        let identity = DispatchIdentity {
            runtime_generation: runtime.launch.generation,
            launch_id: runtime.launch.launch_id,
            pod_uid: runtime.launch.pod_uid,
            cluster_epoch: runtime.node.cluster_epoch,
        };
        if !second {
            workspace = Some(upload(&runtime.f, job, &saved, cloud, roles, identity).await?);
        }
        let key = if second {
            "EXECUTE_AFTER_START"
        } else {
            "EXECUTE"
        };
        let run = recover(job, "EXECUTE", key).await?;
        assert_eq!(run["phase"], "WAIT_EXECUTE");
        let execution = if second {
            "resumedExecutionId"
        } else {
            "executionId"
        };
        prioritize(&runtime.f, &run["operations"][key], "GATEWAY").await?;
        finish_execution(
            &roles.gateway,
            &roles.admission,
            &run,
            identity,
            store,
            workspace.as_deref().context("retained input")?,
        )
        .await?;
        for phase in ["OUTPUT", "OUTPUT", "CLEANUP"] {
            let next = deliver(job, false).await?;
            assert_eq!(next["phase"], phase, "{}", next["reason"]);
            assert_eq!(next[execution], run[execution]);
        }
        stop(job, &runtime, &mock, second).await?;
    }
    let delete = recover(job, "DELETE", "DELETE").await?;
    assert_eq!(delete["phase"], "WAIT_DELETE");
    assert_eq!(delete["workspaceId"], saved["workspaceId"]);
    let claim = runtime
        .claim_stop(serde_json::from_value(
            delete["operations"]["DELETE"].clone(),
        )?)
        .await?;
    runtime
        .engine
        .database
        .complete_stopped_instance_deletion(&runtime.engine, &claim)
        .await
        .map_err(api_failure)?;
    let done = deliver(job, false).await?;
    assert_eq!(
        done["phase"],
        if disposable { "CHECK_RELEASE" } else { "DONE" },
        "{}",
        done["reason"]
    );
    assert!(done["volumeOperationId"].is_null());
    assert_eq!(done["result"], "VERIFIED");
    assert_eq!(
        done["operations"].as_object().context("operations")?.len(),
        if resume { 9 } else { 6 }
    );
    if !disposable {
        assert_eq!(deliver(job, false).await?, done);
    }
    assert_eq!(runtime.pending_dimension("INSTANCES").await?, 0);
    assert_eq!(runtime.pending_dimension("WORKSPACE_GIB").await?, 40);
    assert_eq!(mock.posts("PersistentVolumeClaim")?, 1);
    assert_eq!(mock.posts("Pod")?, launches);
    assert_eq!(
        cloud
            .wire
            .methods
            .lock()
            .await
            .iter()
            .filter(|m| *m == "PUT")
            .count(),
        index + 1
    );

    Ok((runtime, saved))
}

fn checksum(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

async fn finish_upload(
    engine: &OperationEngine,
    admission: &Database,
    snapshot: &Value,
    identity: DispatchIdentity,
    bytes: &[u8],
) -> anyhow::Result<()> {
    let transfer = serde_json::from_value(snapshot["transferId"].clone())?;
    let operation: Uuid = serde_json::from_value(snapshot["operations"]["FILE_TRANSFER"].clone())?;
    let claim = engine
        .database
        .claim_file_transfer(engine.worker_id())
        .await
        .map_err(api_failure)?
        .context("file claim")?;
    ensure!(claim.operation_id == operation);
    let prepared = engine
        .database
        .begin_file_transfer_dispatch(engine, &claim, transfer, identity)
        .await
        .map_err(api_failure)?;
    let attempt = prepared.request.dispatch_attempt_id;
    let admitted: bool = sqlx::query_scalar("SELECT sandbox_check_file_connect($1,$2,$3,$4,true)")
        .bind(claim.tenant_id)
        .bind(transfer)
        .bind(attempt)
        .bind(Uuid::new_v4())
        .fetch_one(&admission.pool)
        .await?;
    ensure!(admitted);
    engine
        .database
        .complete_file_transfer_process(
            engine,
            &claim,
            transfer,
            attempt,
            &CompletedFileProcess {
                trusted_exit_code: 0,
                terminal: FileTerminal::Complete {
                    byte_length: bytes.len() as u64,
                    sha256: checksum(bytes),
                },
            },
        )
        .await
        .map_err(api_failure)?;
    Ok(())
}

// A controlled guest report through the actual gateway ledger, local object wire and output SSE.
async fn finish_execution(
    engine: &OperationEngine,
    admission: &Database,
    snapshot: &Value,
    identity: DispatchIdentity,
    store: &OssOutputStore,
    bytes: &[u8],
) -> anyhow::Result<()> {
    let second = snapshot["resumedExecutionId"].is_string();
    let execution_id: Uuid = serde_json::from_value(
        snapshot[if second {
            "resumedExecutionId"
        } else {
            "executionId"
        }]
        .clone(),
    )?;
    let claim = engine
        .claim_execution()
        .await
        .map_err(api_failure)?
        .context("execution claim")?;
    let tenant_id = claim.tenant_id;
    assert_eq!(
        snapshot["operations"][if second {
            "EXECUTE_AFTER_START"
        } else {
            "EXECUTE"
        }],
        json!(claim.operation_id)
    );
    let prepared = engine
        .database
        .begin_execution_dispatch(engine, &claim, execution_id, identity)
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
        .fetch_one(&admission.pool)
        .await?;
    ensure!(admitted);
    let stdout = format!("{}  input.bin\n", checksum(bytes));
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
    engine
        .database
        .record_execution_output_segment(engine, &claim, &segment)
        .await
        .map_err(api_failure)?;
    let manifest = store.put_manifest(tenant_id,execution_id,dispatch_attempt_id,serde_json::to_vec(&json!({
        "schema_version":1,"tenant_id":tenant_id,"execution_id":execution_id,"dispatch_attempt_id":dispatch_attempt_id,
        "output_status":"COMPLETE","segments":[{"sequence":0,"first_frame_sequence":0,"last_frame_sequence":0,
        "raw_bytes":segment.raw_bytes,"object_bytes":segment.object_bytes,"sha256":segment.sha256}]
    }))?).await?;
    let bytes = u64::try_from(stdout.len())?;
    engine
        .database
        .complete_execution_process(
            engine,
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
