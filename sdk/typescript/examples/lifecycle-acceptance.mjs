// Dedicated, destructive test project only. One delivery advances one durable step.
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { ResourceAccountingQueryError, abortable, createSandboxClient, getResourceAccounting, validatedBaseUrl } from '../dist/index.js';
import { advanceChecksumJob } from './checksum-worker.mjs';
import { JobError, caller, ledger, load, read, requireThat, sha, stdinJob, uuid, version } from './job-ledger.mjs';

const goal = 10000;
const evidence = condition => requireThat(condition, 'EVIDENCE_MISMATCH');

// A single, dedicated two-launch job fits in one 100-row page. An extra page or
// unexpected reservation is a reason to investigate, never permission to delete.
async function accounting(client, tenant, project, job, removed) {
  const { instanceId, workspaceId, operations: ops } = job;
  const page = await getResourceAccounting(client, tenant, instanceId, { limit: 100 });
  const items = page.receipts?.items;
  evidence(Array.isArray(items) && items.length <= 100 && page.receipts.next_cursor === null &&
    items.every(r => uuid(r?.id)) && new Set(items.map(r => r.id)).size === items.length);
  const original = items.find(r => r.operation_id === ops.CREATE && r.dimension === 'CPU_MILLIS');
  evidence(uuid(original?.launch_id) && original.launch_id !== page.selected_launch_id);
  const first = await getResourceAccounting(client, tenant, instanceId, { launchId: original.launch_id });
  const launches = [first, page].map((data, i) => {
    const c = data.contract, pod = data.pod_resource_observation;
    evidence(data.cluster_epoch === page.cluster_epoch && data.request_evidence === 'CAPTURED' &&
      uuid(c?.id) && c.instance_id === instanceId && c.workspace_id === workspaceId &&
      c.source === 'REQUESTED_COMPUTE_QUOTA' && c.cpu_millis === '1000' && c.memory_mib === '2048' &&
      c.launch_id === data.selected_launch_id && c.operation_id === (i ? ops.START : ops.CREATE) &&
      c.generation === String(i + 1) && c.cluster_epoch === data.cluster_epoch && uuid(pod?.pod_uid));
    return { contract: c.id, launch: c.launch_id, pod: pod.pod_uid, observation: pod.id };
  });
  evidence(Object.keys(launches[0]).every(k => launches[0][k] !== launches[1][k]));

  // Pin immutable receipt identities across both reads. Only the two storage
  // releases and the separate temporary-content releases may be added.
  const reservations = new Set(), bindings = [], receipts = new Set();
  const allocated = ['PENDING', 'ALLOCATED'], released = [...allocated, 'RELEASED'];
  const transient = ['PENDING', 'RELEASED'];
  function quota(kind, dimension, purpose, amount, unit, statuses) {
    const compute = purpose === 'ORDINARY_COMPUTE';
    const contract = compute ? (kind === 'CREATE' ? first : page).contract : null;
    const accounts = new Set();
    for (const scope of ['PROJECT', 'TENANT']) {
      const rows = items.filter(r => r.operation_id === ops[kind] && r.dimension === dimension && r.account_scope === scope);
      const start = rows.find(r => r.status === 'PENDING');
      evidence(rows.length === statuses.length && uuid(start?.reservation_id) && uuid(start.quota_account_id) &&
        !reservations.has(start.reservation_id) && !accounts.has(start.quota_account_id));
      reservations.add(start.reservation_id);
      accounts.add(start.quota_account_id);
      const binding = [start.reservation_id, start.quota_account_id];
      for (const [i, status] of statuses.entries()) {
        const r = rows.find(row => row.status === status);
        evidence(r && !receipts.has(r.id) && r.previous_status === (statuses[i - 1] ?? null) &&
          r.reservation_id === start.reservation_id && r.quota_account_id === start.quota_account_id &&
          r.account_project_id === (scope === 'PROJECT' ? project : null) && r.history_start === 'CAPTURED' &&
          r.resource_id === (dimension === 'WORKSPACE_GIB' ? workspaceId : instanceId) &&
          r.operation_kind === (kind === 'EXECUTE_AFTER_START' ? 'EXECUTE' : kind) &&
          r.purpose === purpose && r.amount === amount && r.unit === unit &&
          r.contract_id === (contract?.id ?? null) && r.generation === (contract?.generation ?? null) &&
          r.launch_id === (contract?.launch_id ?? null) && r.cluster_epoch === (contract?.cluster_epoch ?? null));
        receipts.add(r.id);
        if (status !== 'RELEASED' || !['WORKSPACE_STORAGE', 'FILE_CONTENT'].includes(purpose)) binding.push(r.id);
      }
      bindings.push(binding);
    }
  }
  for (const kind of ['CREATE', 'START']) {
    quota(kind, 'CPU_MILLIS', 'ORDINARY_COMPUTE', '1000', 'MILLICORES', released);
    quota(kind, 'MEMORY_MIB', 'ORDINARY_COMPUTE', '2048', 'MIB', released);
  }
  quota('CREATE', 'INSTANCES', 'INSTANCE_LIFETIME', '1', 'COUNT', released);
  quota('CREATE', 'WORKSPACE_GIB', 'WORKSPACE_STORAGE', '20', 'GIB', removed ? released : allocated);
  for (const kind of ['EXECUTE', 'EXECUTE_AFTER_START']) quota(kind, 'EXECUTIONS', 'EXECUTION', '1', 'COUNT', transient);
  quota('FILE_TRANSFER', 'FILE_TRANSFERS', 'FILE_PROCESS', '1', 'COUNT', transient);
  const contentReleased = items.some(r => r.dimension === 'FILE_TRANSFER_BYTES' && r.status === 'RELEASED');
  quota('FILE_TRANSFER', 'FILE_TRANSFER_BYTES', 'FILE_CONTENT', '36', 'BYTES', contentReleased ? transient : ['PENDING']);
  evidence(receipts.size === items.length);
  return { bindings: sha(JSON.stringify(bindings)), launches, epoch: page.cluster_epoch,
    uploadBytes: contentReleased ? 'RELEASED' : 'PENDING' };
}

async function cleanup(client, tenant, project, state, save) {
  const { receipt, phase } = state;
  const { workspaceId: id, instanceId } = receipt;
  const path = { id };
  const scoped = r => r?.tenant_id === tenant && r.project_id === project;
  const volume = r => scoped(r) && r.id === id && r.size_gib === 20 && version(r.spec_version);
  const operation = op => scoped(op) && op.kind === 'DELETE_WORKSPACE' && op.workspace_id === id &&
    op.instance_id === null && uuid(op.id);
  if (phase === 'CHECK_RELEASE') {
    const { data: instance } = await read(client.GET('/v1/instances/{id}', { params: { path: { id: instanceId } } }));
    evidence(scoped(instance) && instance.id === instanceId && instance.workspace_id === id &&
      instance.name === 'checksum-' + state.jobId && instance.runtime_generation === 2 &&
      instance.desired_state === 'DELETED' && instance.observed_state === 'DELETED' &&
      instance.active_operation_id === null && instance.slot_held === false);
    const proof = await accounting(client, tenant, project, receipt, false);
    const { data: row, response } = await read(client.GET('/v1/workspaces/{id}', { params: { path } }));
    const etag = response.headers.get('etag');
    evidence(volume(row) && etag === '"' + row.spec_version + '"' && row.status === 'AVAILABLE' &&
      row.retention_until === null && row.automatic_delete_expires_at === null &&
      row.active_operation_id === null && row.deleted_at === null && row.delete_requested_at === null);
    return save('DELETE_TEST_VOLUME', { proof, etag, key: randomUUID(), created: Date.now() });
  }
  if (phase === 'DELETE_TEST_VOLUME') {
    const elapsed = Date.now() - state.created;
    requireThat(elapsed >= 0 && elapsed < 3600000, 'REPLAY_WINDOW');
    const { data } = await read(client.DELETE('/v1/workspaces/{id}', {
      params: { path, header: { 'If-Match': state.etag, 'Idempotency-Key': state.key } },
      body: { confirm_workspace_id: id },
    }), 202);
    evidence(operation(data.operation) && volume(data.resource) && data.resource.status === 'DELETING' &&
      data.resource.active_operation_id === data.operation.id && Date.parse(data.idempotency_expires_at) > Date.now());
    return save('WAIT_TEST_VOLUME', { volumeOperationId: data.operation.id });
  }
  evidence(phase === 'WAIT_TEST_VOLUME');
  const { data: op } = await read(client.GET('/v1/operations/{id}', {
    params: { path: { id: state.volumeOperationId } },
  }));
  evidence(operation(op) && op.id === state.volumeOperationId && op.stage !== 'OUTCOME_UNKNOWN' &&
    op.error?.code !== 'OUTCOME_UNKNOWN');
  if (op.stage === 'WAITING_OPERATOR_REVIEW' || (op.status === 'WAITING' && op.error?.retryable === false)) {
    return save('RECONCILE', { reason: 'WAITING_OPERATOR_REVIEW' });
  }
  if (['QUEUED', 'RUNNING', 'WAITING'].includes(op.status)) return;
  evidence(op.status === 'SUCCEEDED');
  const { data: row } = await read(client.GET('/v1/workspaces/{id}', { params: { path } }));
  evidence(volume(row) && row.status === 'DELETED' && row.active_operation_id === null &&
    Number.isFinite(Date.parse(row.deleted_at)));
  const proof = await accounting(client, tenant, project, receipt, true);
  evidence(proof.epoch === state.proof.epoch && proof.bindings === state.proof.bindings &&
    JSON.stringify(proof.launches) === JSON.stringify(state.proof.launches) &&
    (state.proof.uploadBytes === 'PENDING' || proof.uploadBytes === 'RELEASED'));
  return proof;
}

export async function advanceLifecycleRun(transport, run) {
  const { directory, projectId, runId, cycles, confirmDeleteTestVolumes } = run;
  requireThat(uuid(projectId) && uuid(runId) && version(cycles) && cycles <= goal &&
    confirmDeleteTestVolumes === [projectId, runId, cycles].join(':'), 'DISPOSABLE_PROJECT_REQUIRED');
  const template = { ...run.template }, profile = { ...run.profile };
  const options = { ...transport, maxAttempts: 1 };
  const base = validatedBaseUrl(options).href;
  const signal = AbortSignal.timeout(5000);
  const token = await abortable(options.tokenProvider.getToken({ forceRefresh: false, signal }), signal);
  options.tokenProvider = { async getToken() { return token; } };
  const fingerprint = sha(JSON.stringify([base, options.tenantId, caller(token), projectId, runId,
    cycles, template.name, template.version, template.digest, profile.name, profile.version]));
  const db = ledger(directory);
  try {
    // One run per private directory. Record a distinct job before the first network mutation.
    const { state, save } = load(db, 'lifecycle-run', fingerprint);
    db.exec(`CREATE TABLE IF NOT EXISTS cycles (
      cycle INTEGER PRIMARY KEY, job TEXT UNIQUE NOT NULL, instance TEXT UNIQUE NOT NULL,
      workspace TEXT UNIQUE NOT NULL, evidence TEXT NOT NULL) STRICT`);
    const summary = () => ({ runId, cycles, completed: state.completed,
      thresholdMet: state.phase === 'DONE' && state.completed === goal });
    if (state.phase === 'PREFLIGHT') save('JOB', { completed: 0, jobId: randomUUID() });
    if (state.phase === 'JOB') {
      const receipt = await advanceChecksumJob(options, { directory, jobId: state.jobId, projectId,
        template, profile, input: Buffer.from(state.jobId), verifyAfterStart: true });
      if (receipt.phase !== 'DONE') return { ...receipt, ...summary() };
      if (receipt.result !== 'VERIFIED') save('RECONCILE', { receipt, reason: 'JOB_FAILED' });
      else save('CHECK_RELEASE', { receipt });
    } else if (!['DONE', 'RECONCILE'].includes(state.phase)) {
      try {
        const proof = await cleanup(createSandboxClient(options), options.tenantId, projectId, state, save);
        if (proof) {
          const completed = state.completed + 1;
          db.exec('BEGIN IMMEDIATE');
          try {
            db.prepare('INSERT INTO cycles VALUES (?, ?, ?, ?, ?)').run(completed, state.jobId,
              state.receipt.instanceId, state.receipt.workspaceId, JSON.stringify({ ...state.receipt,
                volumeOperationId: state.volumeOperationId, ...proof, finishedAt: new Date() }));
            if (completed === cycles) {
              evidence(db.prepare('SELECT count(*) AS n FROM cycles').get().n === cycles);
              save('DONE', { completed, proof, key: undefined });
            } else {
              save('JOB', { completed, jobId: randomUUID(), receipt: undefined, proof: undefined,
                volumeOperationId: undefined, key: undefined, created: undefined, etag: undefined });
            }
            db.exec('COMMIT');
          } catch (error) { db.exec('ROLLBACK'); throw error; }
        }
      } catch (error) {
        if (error instanceof JobError && /^(EVIDENCE_MISMATCH|REPLAY_WINDOW|HTTP_(409|410|412))$/.test(error.message)) {
          save('RECONCILE', { reason: error.message });
        } else if (error.message === 'RESOURCE_ACCOUNTING_RESPONSE_INVALID' ||
          (error instanceof ResourceAccountingQueryError && [404, 409, 410].includes(error.status))) {
          save('RECONCILE', { reason: 'EVIDENCE_MISMATCH' });
        } else throw error;
      }
    }
    return { ...state.receipt, ...summary(), phase: state.phase, reason: state.reason,
      volumeOperationId: state.volumeOperationId, uploadBytes: state.proof?.uploadBytes };
  } finally { db.close(); }
}

// The caller owns the deadline, credentials and restart policy. An interrupt
// stops scheduling after the current bounded delivery, never rolls it back.
export async function runLifecycle(transport, run, { signal, onProgress = () => {} }) {
  requireThat(signal instanceof AbortSignal && typeof onProgress === 'function', 'INVALID_INPUT');
  const fixed = { ...run, template: { ...run.template }, profile: { ...run.profile } };
  for (;;) {
    signal.throwIfAborted();
    const receipt = await advanceLifecycleRun(transport, fixed);
    const terminal = ['DONE', 'RECONCILE'].includes(receipt.phase);
    await onProgress(structuredClone(receipt));
    if (terminal) return receipt;
    await sleep(250 + Math.random() * 250, undefined, { signal });
  }
}

if (import.meta.main) {
  try {
    const [directory, baseUrl, local] = process.argv.slice(2);
    requireThat(directory && baseUrl && (local === undefined || local === '--loopback') &&
      process.argv.length <= 5, 'INVALID_INPUT');
    const { token, tenantId, ...run } = await stdinJob();
    const receipt = await advanceLifecycleRun({ baseUrl, tenantId, allowLoopbackHttp: local === '--loopback',
      tokenProvider: { async getToken() { return token; } } }, { ...run, directory });
    process.stdout.write(JSON.stringify(receipt) + '\n');
  } catch (error) {
    console.error(error instanceof JobError ? error.message : 'DELIVERY_FAILED');
    process.exitCode = 1;
  }
}
