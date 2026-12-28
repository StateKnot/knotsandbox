// A scheduler calls advanceChecksumJob once per delivery. Only this service owns its instances.
import { createHash, randomUUID } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync } from 'node:fs';
import { join, isAbsolute } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  abortable, createSandboxClient, EventStreamError, subscribeExecutionOutput, uploadFilePart, validatedBaseUrl,
} from '../dist/index.js';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const uuid = value => typeof value === 'string' && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(value);
const version = value => Number.isSafeInteger(value) && value > 0;
class JobError extends Error {}

function requireThat(condition, code = 'UNEXPECTED_RECEIPT') {
  if (!condition) throw new JobError(code);
}

// The API verifies the JWT. This local fingerprint only prevents accidental cross-principal retries.
function caller(token) {
  const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
  const fields = [claims.iss, claims.sub, claims.client_id ?? claims.azp];
  requireThat(fields.every(s => typeof s === 'string' && s.length), 'INVALID_CALLER');
  return sha(JSON.stringify(fields));
}

function ledger(directory) {
  const owned = (stat, mode) => stat.uid === process.getuid() && (stat.mode & 0o777) === mode;
  const dir = lstatSync(directory);
  requireThat(isAbsolute(directory) && dir.isDirectory() && owned(dir, 0o700), 'PRIVATE_DIRECTORY_REQUIRED');
  const path = join(directory, 'jobs.sqlite');
  const fd = openSync(path, constants.O_RDWR | constants.O_CREAT | constants.O_NOFOLLOW, 0o600);
  try {
    const file = fstatSync(fd);
    requireThat(file.isFile() && file.nlink === 1 && owned(file, 0o600), 'PRIVATE_FILE_REQUIRED');
  } finally { closeSync(fd); }
  return new DatabaseSync(path, { timeout: 2000 });
}

function load(db, jobId, fingerprint) {
  db.exec(`PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS jobs (
      job TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, revision INTEGER NOT NULL, state TEXT NOT NULL
    ) STRICT`);
  db.prepare('INSERT INTO jobs VALUES (?, ?, 0, ?) ON CONFLICT(job) DO NOTHING')
    .run(jobId, fingerprint, JSON.stringify({ phase: 'PREFLIGHT', operations: {} }));
  const row = db.prepare('SELECT * FROM jobs WHERE job=?').get(jobId);
  requireThat(row.fingerprint === fingerprint, 'JOB_CONFLICT');
  const state = JSON.parse(row.state);
  // Never hold a transaction across network IO. Only one worker can arm the single PUT.
  function save(phase, changes = {}) {
    Object.assign(state, { phase }, changes);
    const result = db.prepare('UPDATE jobs SET state=?, revision=revision+1 WHERE job=? AND revision=?')
      .run(JSON.stringify(state), jobId, row.revision);
    requireThat(result.changes === 1, 'CONCURRENT_DELIVERY');
    row.revision++;
  }
  return { state, save };
}

async function read(request, expected = 200) {
  const result = await request;
  requireThat(result.response.status === expected && result.data, 'HTTP_' + result.response.status);
  return result;
}

async function preflight(ctx) {
  const { client, projectId, template, profile, scope, jobId } = ctx;
  const query = { project_id: projectId };
  const { data } = await read(client.GET('/v1/capabilities', { params: { query } }));
  const required = ['instance_lifecycle', 'file_transfer', 'execution_acceptance', 'execution_metadata', 'execution_output_streaming'];
  requireThat(data.project_id === projectId && required.every(k => data.api_features[k] === true), 'MISSING_CAPABILITY');
  async function exact(path, { name, version }) {
    const { data: page } = await read(client.GET(path, { params: { query: { ...query, name, version } } }));
    const item = page.items[0];
    requireThat(scope(page) && page.next_cursor === null && page.items.length === 1 &&
      item.name === name && item.version === version, 'CATALOG_MISMATCH');
    return item;
  }
  const image = await exact('/v1/templates', template);
  const policy = await exact('/v1/security-profiles', profile);
  requireThat(uuid(image.template_version_id) && image.image_digest === template.digest &&
    uuid(policy.security_profile_id), 'CATALOG_MISMATCH');
  ctx.prepare('CREATE', {
    project_id: projectId, name: 'checksum-' + jobId, template_version_id: image.template_version_id,
    security_profile_id: policy.security_profile_id, flavor: 'cpu1-mem2', workspace: { size_gib: 20 }, ttl_seconds: 1800,
  });
}

const routes = {
  CREATE: '/v1/instances',
  FILE_TRANSFER: '/v1/instances/{id}/file-transfers',
  COMMIT: '/v1/file-transfers/{id}/content/commit',
  EXECUTE: '/v1/instances/{id}/executions',
  STOP: '/v1/instances/{id}/actions/stop',
  DELETE: '/v1/instances/{id}',
};

function checkOperation(ctx, op, kind, instanceId) {
  requireThat(ctx.scope(op) && op.kind === kind && op.instance_id === instanceId && uuid(op.id));
}

async function dispatch(ctx) {
  const { state: s, save, client, scope } = ctx;
  const { kind, key, body, etag, created } = s.pending;
  // A lost 202 has no known expiry yet. Limit retries to one hour inside server retention.
  if (Date.now() < created || Date.now() - created >= 3600000) return save('RECONCILE', { reason: 'REPLAY_WINDOW' });
  const header = { 'Idempotency-Key': key };
  if (etag) header['If-Match'] = etag;
  const id = kind === 'COMMIT' ? s.transferId : s.instanceId;
  const params = { header, path: { id } };
  const { data } = await read(kind === 'DELETE'
    ? client.DELETE(routes[kind], { params })
    : client.POST(routes[kind], { params, body }), 202);
  const { resource: r, operation: op } = data;
  requireThat(scope(r) && uuid(r.id) && Date.parse(data.idempotency_expires_at) > Date.now());
  checkOperation(ctx, op, kind === 'COMMIT' ? 'FILE_TRANSFER' : kind, kind === 'CREATE' ? r.id : s.instanceId);
  const accepted = { pending: null, operations: { ...s.operations, [kind]: op.id } };
  if (kind === 'CREATE') {
    requireThat(r.name === body.name && r.template_version_id === body.template_version_id &&
      r.security_policy_version_id === body.security_profile_id && uuid(r.workspace_id) && version(r.runtime_generation));
    return save('WAIT_CREATE', { ...accepted, instanceId: r.id, workspaceId: r.workspace_id, generation: r.runtime_generation });
  }
  return acceptAction(ctx, kind, r, op, accepted);
}

function checkFile(ctx, file) {
  const { state: s, digest, input } = ctx;
  requireThat(ctx.scope(file) && file.instance_id === s.instanceId && file.workspace_id === s.workspaceId &&
    file.runtime_generation === s.generation && file.direction === 'UPLOAD' && file.path === 'input.bin' &&
    file.replace === false && file.expected_sha256 === digest && file.byte_limit === input.length &&
    (!s.transferId || (file.id === s.transferId && file.operation_id === s.operations.FILE_TRANSFER)));
}

function acceptAction(ctx, kind, r, op, accepted) {
  const { state: s, save } = ctx;
  if (kind === 'STOP' || kind === 'DELETE') {
    requireThat(r.id === s.instanceId && r.workspace_id === s.workspaceId && r.runtime_generation === s.generation);
    return save('WAIT_' + kind, accepted);
  }
  requireThat(r.operation_id === op.id && r.instance_id === s.instanceId && r.runtime_generation === s.generation);
  if (kind === 'EXECUTE') return save('WAIT_EXECUTE', { ...accepted, executionId: r.id });
  checkFile(ctx, r);
  if (kind === 'COMMIT') {
    requireThat(r.content_status === 'FROZEN');
    return save('WAIT_FILE', accepted);
  }
  requireThat(r.status === 'WAITING_UPLOAD' && version(r.version));
  save('UPLOAD', { ...accepted, transferId: r.id, transferVersion: r.version });
}

async function instance(ctx) {
  const { state: s } = ctx;
  const { data, response } = await read(ctx.client.GET('/v1/instances/{id}', {
    params: { path: { id: s.instanceId } },
  }));
  const etag = response.headers.get('etag');
  requireThat(ctx.scope(data) && data.id === s.instanceId && data.workspace_id === s.workspaceId &&
    data.runtime_generation === s.generation && version(data.spec_version) && etag === '"' + data.spec_version + '"');
  return { data, etag };
}

async function plan(ctx, kind) {
  const { data: row, etag } = await instance(ctx);
  const { save, prepare } = ctx;
  const expected = kind === 'DELETE' ? 'STOPPED' : 'RUNNING';
  if (row.active_operation_id !== null || row.observed_state !== expected || row.desired_state !== expected) {
    return save('RECONCILE', { reason: 'INSTANCE_CHANGED' });
  }
  if (kind === 'FILE_TRANSFER') prepare(kind, {
    direction: 'UPLOAD', path: 'input.bin', byte_length: ctx.input.length, sha256: ctx.digest,
    replace: false, timeout_seconds: 120,
  }, etag);
  else if (kind === 'EXECUTE') prepare(kind, {
    argv: ['/usr/bin/sha256sum', '--', 'input.bin'], public_env: {}, cwd: '/workspace',
    timeout_seconds: 60, output_limit_bytes: 4096, on_timeout: 'HARD_STOP_INSTANCE',
  }, etag);
  else prepare(kind, kind === 'DELETE' ? undefined : {}, etag);
  return dispatch(ctx);
}

async function operation(ctx, kind) {
  const { state: s, save } = ctx;
  const id = s.operations[kind];
  const { data: op } = await read(ctx.client.GET('/v1/operations/{id}', { params: { path: { id } } }));
  checkOperation(ctx, op, kind, s.instanceId);
  requireThat(op.id === id);
  if (op.stage === 'OUTCOME_UNKNOWN' || op.error?.code === 'OUTCOME_UNKNOWN') return save('RECONCILE', { reason: kind });
  if (['QUEUED', 'RUNNING', 'WAITING'].includes(op.status)) return;
  if (op.status !== 'SUCCEEDED') return save('RECONCILE', { reason: kind });
  if (kind === 'DELETE') return save('DONE');
  return plan(ctx, kind === 'CREATE' ? 'FILE_TRANSFER' : 'DELETE');
}

async function put(ctx) {
  const { state: s, save } = ctx;
  const timeoutMs = 20000;
  save('CHECK_PUT', { putUntil: Date.now() + timeoutMs });
  let receipt;
  try {
    receipt = await uploadFilePart(ctx.options, {
      transferId: s.transferId, index: 0, ifMatch: '"' + s.transferVersion + '"', bytes: ctx.input, timeoutMs,
    });
  } catch (error) {
    save('CHECK_PUT', { putUntil: 0 });
    throw error;
  }
  ctx.prepare('COMMIT', {}, '"' + receipt.transfer_version + '"');
}

async function observeFile(ctx) {
  const { state: s, save } = ctx;
  if (s.phase === 'CHECK_PUT' && Date.now() < s.putUntil) return;
  const { data: file } = await read(ctx.client.GET('/v1/file-transfers/{id}', {
    params: { path: { id: s.transferId } },
  }));
  checkFile(ctx, file);
  // ACKNOWLEDGED alone does not prove this particular part is present.
  if (s.phase === 'CHECK_PUT') {
    if (file.storage_writer_status === 'PENDING') return;
    return save('RECONCILE', { reason: 'MISSING_PART_RECEIPT' });
  }
  if (file.storage_writer_status === 'OUTCOME_UNKNOWN') return save('RECONCILE', { reason: 'WRITER' });
  if (['QUEUED', 'DISPATCHING', 'RUNNING'].includes(file.status)) return;
  if (file.status === 'FAILED' && file.slot_held === false) return save('CLEANUP', { result: 'TRANSFER_FAILED' });
  requireThat(file.status === 'SUCCEEDED' && file.slot_held === false && file.storage_writer_status === 'ACKNOWLEDGED' &&
    file.observed_sha256 === ctx.digest && file.observed_bytes === ctx.input.length);
  return plan(ctx, 'EXECUTE');
}

async function observeExecution(ctx) {
  const { state: s, save } = ctx;
  const { data: run } = await read(ctx.client.GET('/v1/executions/{id}', {
    params: { path: { id: s.executionId } },
  }));
  requireThat(ctx.scope(run) && run.id === s.executionId && run.instance_id === s.instanceId &&
    run.runtime_generation === s.generation && run.operation_id === s.operations.EXECUTE);
  if (['QUEUED', 'DISPATCHING', 'RUNNING'].includes(run.status)) return;
  if (run.status === 'FAILED' && run.slot_held === false) return save('CLEANUP', { result: 'EXECUTION_FAILED' });
  if (run.status !== 'SUCCEEDED' || run.slot_held !== false || run.exit_code !== 0) {
    return save('RECONCILE', { reason: 'EXECUTION' });
  }
  if (run.output_status === 'PENDING') return;
  requireThat(run.output_status === 'COMPLETE');
  save('OUTPUT', { offset: 0, segment: -1, sequence: -1 });
}

async function verifyOutput(ctx) {
  const { state: s, save } = ctx;
  const expected = Buffer.from(ctx.digest + '  input.bin\n');
  for await (const event of subscribeExecutionOutput(ctx.options, {
    executionId: s.executionId, lastEventId: s.cursor, maxReconnects: 0, totalTimeoutMs: 10000,
  })) {
    if (event.type === 'output.segment') {
      requireThat(event.segment.sequence === s.segment + 1);
      let { offset, sequence } = s;
      for (const frame of event.segment.frames) {
        const bytes = Buffer.from(frame.data, 'base64');
        requireThat(frame.stream === 'stdout' && frame.offset === offset && frame.sequence > sequence &&
          bytes.equals(expected.subarray(offset, offset + bytes.length)));
        offset += bytes.length;
        sequence = frame.sequence;
      }
      // Save cursor and application progress together, before reading the next segment.
      return save('OUTPUT', { offset, sequence, cursor: event.cursor, segment: event.segment.sequence });
    }
    requireThat(event.afterSegment === s.segment);
    if (event.type === 'output.end') {
      requireThat(event.manifestVerified && event.outputStatus === 'COMPLETE' &&
        event.finalSegmentSequence === s.segment && s.offset === expected.length);
      return save('CLEANUP', { result: 'VERIFIED' });
    }
  }
}

async function observe(ctx) {
  switch (ctx.state.phase) {
    case 'WAIT_CREATE': return operation(ctx, 'CREATE');
    case 'UPLOAD': return put(ctx);
    case 'CHECK_PUT':
    case 'WAIT_FILE': return observeFile(ctx);
    case 'WAIT_EXECUTE': return observeExecution(ctx);
    case 'OUTPUT': return verifyOutput(ctx);
    case 'CLEANUP': return plan(ctx, 'STOP');
    case 'WAIT_STOP': return operation(ctx, 'STOP');
    case 'WAIT_DELETE': return operation(ctx, 'DELETE');
    case 'DONE':
    case 'RECONCILE': return;
    default: throw new Error('INVALID_PHASE');
  }
}

async function step(ctx) {
  const { state: s } = ctx;
  if (s.phase === 'PREFLIGHT') await preflight(ctx);
  if (s.phase === 'SEND') return dispatch(ctx);
  return observe(ctx);
}

export async function advanceChecksumJob(transport, job) {
  const { directory, jobId, projectId } = job;
  const template = { ...job.template }, profile = { ...job.profile };
  transport = { ...transport };
  requireThat(uuid(jobId) && uuid(projectId) && job.input instanceof Uint8Array &&
    job.input.length > 0 && job.input.length <= 1048576 &&
    /^sha256:[a-f0-9]{64}$/.test(template.digest) &&
    [template, profile].every(p => typeof p.name === 'string' && p.name.length &&
      typeof p.version === 'string' && /^[1-9][0-9]{0,18}$/.test(p.version)), 'INVALID_JOB');
  const input = Buffer.from(job.input);
  const digest = sha(input);
  const { tenantId, tokenProvider } = transport;
  const base = validatedBaseUrl(transport).href;
  const signal = AbortSignal.timeout(5000);
  const token = await abortable(tokenProvider.getToken({ forceRefresh: false, signal }), signal);
  const principal = caller(token);
  const options = { ...transport, maxAttempts: 1, tokenProvider: { async getToken() { return token; } } };
  const fingerprint = sha(JSON.stringify([base, tenantId, principal, projectId, template.name, template.version,
    template.digest, profile.name, profile.version, digest, input.length]));
  const db = ledger(directory);
  try {
    const { state, save } = load(db, jobId, fingerprint);
    const scope = r => r.tenant_id === tenantId && r.project_id === projectId;
    const prepare = (kind, body, etag) => save('SEND', {
      pending: { kind, body, etag, key: randomUUID(), created: Date.now() },
    });
    try {
      await step({ state, save, scope, prepare, client: createSandboxClient(options), options,
        jobId, projectId, template, profile, input, digest });
    } catch (error) {
      if (error instanceof JobError && /^(UNEXPECTED_RECEIPT|HTTP_(409|410|412))$/.test(error.message)) {
        save('RECONCILE', { reason: error.message });
      } else if (error instanceof EventStreamError && !error.retryable && error.status !== 401) {
        save('RECONCILE', { reason: 'OUTPUT_UNAVAILABLE' });
      } else throw error;
    }
    const { phase, reason, operations, instanceId, workspaceId, transferId, executionId, result } = state;
    return { jobId, phase, reason, operations, instanceId, workspaceId, transferId, executionId, result };
  } finally { db.close(); }
}

async function main() {
  const [directory, baseUrl, local] = process.argv.slice(2);
  requireThat(directory && baseUrl && (local === undefined || local === '--loopback') &&
    process.argv.length <= 5, 'INVALID_INPUT');
  const chunks = [];
  let length = 0;
  for await (const chunk of process.stdin) {
    length += chunk.length;
    requireThat(length <= 2 * 1024 * 1024, 'INVALID_INPUT');
    chunks.push(chunk);
  }
  const { token, tenantId, jobId, projectId, template, profile, inputBase64 } =
    JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
  requireThat(typeof inputBase64 === 'string' && typeof token === 'string', 'INVALID_INPUT');
  const input = Buffer.from(inputBase64, 'base64');
  requireThat(input.toString('base64') === inputBase64, 'INVALID_INPUT');
  const receipt = await advanceChecksumJob({
    baseUrl, tenantId, allowLoopbackHttp: local === '--loopback',
    tokenProvider: { async getToken() { return token; } },
  }, { directory, jobId, projectId, template, profile, input });
  process.stdout.write(JSON.stringify(receipt) + '\n');
}

if (import.meta.main) {
  try { await main(); }
  catch (error) {
    // Never serialize HTTP bodies, local paths, SQL errors or the caller's stdin.
    console.error(error instanceof JobError ? error.message : 'DELIVERY_FAILED');
    process.exitCode = 1;
  }
}
