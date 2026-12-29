import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { advanceChecksumJob } from '../examples/checksum-worker.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const json = (data, status = 200, headers) => Response.json(data, { status, headers });
const jwt = sub => 'header.' + Buffer.from(JSON.stringify({
  iss: 'https://issuer.test', sub, client_id: 'checksum',
})).toString('base64url') + '.signature';

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'checksum-'));
  t.after(() => rmSync(directory, { recursive: true }));
  const job = {
    directory, jobId: randomUUID(), projectId: randomUUID(),
    template: { name: 'runner', version: '2', digest: 'sha256:' + 'a'.repeat(64) },
    profile: { name: 'isolated', version: '3' },
    input: Buffer.from('private test payload'),
  };
  const token = jwt(randomUUID());
  const tenantId = randomUUID();
  const scope = { tenant_id: tenantId, project_id: job.projectId };
  const instance = {
    ...scope, id: randomUUID(), workspace_id: randomUUID(), runtime_generation: 1,
    name: 'checksum-' + job.jobId, template_version_id: randomUUID(),
    security_policy_version_id: randomUUID(), spec_version: 1, active_operation_id: null,
    desired_state: 'RUNNING', observed_state: 'RUNNING', slot_held: false, compute_lease_id: randomUUID(),
  };
  const seen = [];
  const transport = {
    baseUrl: 'https://sandbox.test', tenantId, tokenProvider: { getToken: async () => token },
    async fetch(request) {
      const { pathname, searchParams } = new URL(request.url);
      seen.push(request);
      assert.equal(request.headers.get('x-tenant-id'), tenantId);
      assert.equal(request.headers.get('authorization'), 'Bearer ' + token);
      if (pathname === '/v1/capabilities') return json({ project_id: job.projectId, api_features: {
        file_transfer: true, execution_acceptance: true, execution_metadata: true,
        instance_lifecycle: true, execution_output_streaming: true,
      } });
      if (['/v1/templates', '/v1/security-profiles'].includes(pathname)) {
        const template = pathname === '/v1/templates';
        const { name, version } = template ? job.template : job.profile;
        assert.equal(searchParams.get('version'), version);
        assert.equal(searchParams.get('name'), name);
        const entry = template ? { template_version_id: instance.template_version_id, image_digest: job.template.digest }
          : { security_profile_id: instance.security_policy_version_id };
        return json({ ...scope, items: [{ name, version, ...entry }], next_cursor: null });
      }
      return fx.respond(request, pathname);
    },
  };
  const fx = { transport, job, scope, instance, seen, token, run: () => advanceChecksumJob(transport, job) };
  return fx;
}

test('a lost create response replays the original request only for the same job, bytes and caller', async t => {
  const f = fixture(t);
  const { instance, scope, job, transport } = f;
  const operation = { ...scope, id: randomUUID(), instance_id: instance.id, kind: 'CREATE', status: 'QUEUED' };
  const sends = [];
  f.respond = async request => {
    sends.push([request.method, request.url, request.headers.get('idempotency-key'), await request.text()]);
    if (sends.length === 1) throw new TypeError('interrupted');
    return json({ operation, resource: instance, idempotency_expires_at: new Date(Date.now() + 86400000) }, 202);
  };
  await assert.rejects(f.run);
  assert.equal(sends.length, 1);
  const reads = f.seen.length;
  await assert.rejects(advanceChecksumJob(transport, { ...job, input: Buffer.from('changed') }), /JOB_CONFLICT/);
  await assert.rejects(advanceChecksumJob({ ...transport, tokenProvider: { getToken: async () => jwt('other') } }, job), /JOB_CONFLICT/);
  assert.equal(f.seen.length, reads);
  const saved = await f.run();
  assert.equal(saved.operations.CREATE, operation.id);
  assert.equal(saved.instanceId, instance.id);
  assert.equal(saved.phase, 'WAIT_CREATE');
  assert.ok(sends[0][2]);
  assert.deepEqual(sends[0], sends[1]);
  assert.equal(f.seen.length, reads + 1);
  const db = readFileSync(join(job.directory, 'jobs.sqlite'));
  for (const secret of [job.input, f.token]) assert.equal(db.includes(secret), false);
});

function lifecycle(t, opt = {}) {
  const f = fixture(t);
  const { job, instance, scope } = f;
  if (opt.verifyAfterStart) job.verifyAfterStart = true;
  const bind = { ...scope, instance_id: instance.id, runtime_generation: 1 };
  const digest = sha(job.input);
  const ops = {};
  for (const kind of ['CREATE', 'FILE_TRANSFER', 'EXECUTE', 'STOP', 'DELETE']) {
    ops[kind] = { ...scope, kind, id: randomUUID(), instance_id: instance.id, status: 'SUCCEEDED' };
  }
  for (const kind of ['START', 'EXECUTE', 'STOP']) {
    ops[kind === 'START' ? kind : kind + '_AFTER_START'] = {
      ...scope, kind, id: randomUUID(), instance_id: instance.id, status: 'SUCCEEDED',
    };
  }
  const file = {
    ...bind, id: randomUUID(), workspace_id: instance.workspace_id, operation_id: ops.FILE_TRANSFER.id,
    direction: 'UPLOAD', path: 'input.bin', version: 1, status: 'WAITING_UPLOAD', byte_limit: job.input.length,
    expected_sha256: digest, replace: false, storage_writer_status: 'ACKNOWLEDGED',
  };
  let execution = { ...bind, id: randomUUID(), operation_id: ops.EXECUTE.id, status: 'QUEUED' };
  const accepted = (resource, operation) => json({
    resource, operation, idempotency_expires_at: new Date(Date.now() + 86400000),
  }, 202);
  const url = '/v1/instances/' + instance.id;
  f.workspace = {
    ...scope, id: instance.workspace_id, status: 'AVAILABLE', size_gib: 20, active_operation_id: null,
    delete_requested_at: null, deleted_at: null, automatic_delete_expires_at: null,
  };
  const fileUrl = '/v1/file-transfers/' + file.id;
  let execUrl = '/v1/executions/' + execution.id;
  const frame = (name, id, data) => 'event: output.' + name + '\nid: ' + id + '\ndata: ' +
    JSON.stringify({ execution_id: execution.id, ...data }) + '\n\n';
  f.respond = async (request, path) => {
    const match = request.headers.get('if-match');
    if (path === '/v1/instances') return accepted(instance, ops.CREATE);
    if (path === '/v1/workspaces/' + instance.workspace_id) {
      assert.equal(request.method, 'GET');
      return json(f.workspace);
    }
    if (path.startsWith('/v1/operations/')) return json(Object.values(ops).find(op => path.endsWith(op.id)));
    if (path === url && request.method === 'GET') {
      return json(instance, 200, { etag: '"' + instance.spec_version + '"' });
    }
    if (path === url + '/file-transfers') {
      assert.equal(match, '"1"');
      assert.equal((await request.json()).sha256, digest);
      instance.spec_version++;
      return accepted(file, ops.FILE_TRANSFER);
    }
    if (path === fileUrl + '/content/0') {
      assert.equal(match, '"1"');
      assert.deepEqual(Buffer.from(await request.arrayBuffer()), job.input);
      if (opt.lostPut) throw new Error('connection lost');
      return json({ index: 0, byte_length: job.input.length, sha256: digest, transfer_version: 1 }, 200, { etag: '"1"' });
    }
    if (path === fileUrl + '/content/commit') {
      assert.equal(match, '"1"');
      file.status = 'QUEUED';
      file.content_status = 'FROZEN';
      return accepted(file, ops.FILE_TRANSFER);
    }
    if (path === fileUrl) return json(opt.lostPut ? file : {
      ...file, observed_bytes: job.input.length, observed_sha256: digest, slot_held: false, status: 'SUCCEEDED',
    });
    if (path === url + '/actions/start') {
      assert.equal(match, '"4"');
      assert.deepEqual(await request.json(), { ttl_seconds: 1800 });
      instance.spec_version++;
      instance.runtime_generation++;
      instance.compute_lease_id = randomUUID();
      instance.observed_state = instance.desired_state = 'RUNNING';
      return accepted(instance, ops.START);
    }
    const resumed = instance.runtime_generation === 2;
    if (path === url + '/executions') {
      assert.equal(match, resumed ? '"5"' : '"2"');
      assert.deepEqual((await request.json()).argv, ['/usr/bin/sha256sum', '--', 'input.bin']);
      instance.spec_version++;
      if (resumed) {
        execution = { ...execution, runtime_generation: 2, operation_id: ops.EXECUTE_AFTER_START.id, id: randomUUID() };
        execUrl = '/v1/executions/' + execution.id;
        return accepted(execution, ops.EXECUTE_AFTER_START);
      }
      return accepted(execution, ops.EXECUTE);
    }
    if (path === execUrl) return json({
      ...execution, status: opt.status ?? 'SUCCEEDED', slot_held: false, exit_code: 0, output_status: 'COMPLETE',
    });
    if (path === execUrl + '/output/stream') {
      const cursor = request.headers.get('last-event-id');
      const text = cursor === null
        ? frame('checkpoint', 'cp', { after_segment: -1 }) + frame('segment', 's0', {
          segment: { sequence: 0, frames: [{ sequence: 1, stream: 'stdout', offset: 0,
            data: Buffer.from((opt.badHash ? 'b'.repeat(64) : digest) + '  input.bin\n').toString('base64'),
          }] },
        })
        : frame('checkpoint', 'resume', { after_segment: 0 }) + frame('end', 'end', {
          after_segment: 0, output_status: 'COMPLETE', manifest_verified: true, final_segment_sequence: 0,
        });
      return new Response(text, { headers: { 'content-type': 'text/event-stream' } });
    }
    if (path === url + '/actions/stop') {
      assert.equal(match, resumed ? '"6"' : '"3"');
      instance.spec_version++;
      instance.observed_state = instance.desired_state = 'STOPPED';
      return accepted(instance, resumed ? ops.STOP_AFTER_START : ops.STOP);
    }
    assert.equal(path, url);
    assert.equal(request.method, 'DELETE');
    assert.equal(match, resumed ? '"7"' : '"4"');
    instance.spec_version++;
    instance.observed_state = instance.desired_state = 'DELETED';
    return accepted(instance, ops.DELETE);
  };
  f.until = async phase => {
    for (let i = 0; i < 24; i++) {
      const snapshot = await f.run();
      if (snapshot.phase === phase) return snapshot;
      if (['DONE', 'RECONCILE'].includes(snapshot.phase)) assert.fail(JSON.stringify(snapshot));
    }
    assert.fail('did not reach ' + phase);
  };
  return f;
}

test('fresh deliveries resume verified SSE, stop and delete compute exactly once, retaining the workspace', async t => {
  const f = lifecycle(t);
  const saved = await f.until('DONE');
  assert.deepEqual(Object.keys(saved.operations), ['CREATE', 'FILE_TRANSFER', 'COMMIT', 'EXECUTE', 'STOP', 'DELETE']);
  assert.equal(saved.workspaceId, f.instance.workspace_id);
  assert.equal(saved.result, 'VERIFIED');
  const streams = f.seen.filter(r => r.url.endsWith('/output/stream'));
  assert.deepEqual(streams.map(r => r.headers.get('last-event-id')), [null, 's0']);
  const calls = f.seen.length;
  assert.deepEqual(await f.run(), saved);
  assert.equal(f.seen.length, calls);
  assert.equal(f.seen.filter(r => r.method === 'DELETE').length, 1);
});

test('an interrupted PUT is queried and quarantined even if storage has no pending writers', async t => {
  const f = lifecycle(t, { lostPut: true });
  await f.until('UPLOAD');
  await assert.rejects(f.run, { outcomeUnknown: true });
  const held = await f.run();
  assert.equal(held.reason, 'MISSING_PART_RECEIPT');
  assert.equal(held.phase, 'RECONCILE');
  assert.ok(f.seen.at(-1).url.endsWith('/file-transfers/' + held.transferId));
  assert.deepEqual(await f.run(), held);
  assert.equal(f.seen.filter(r => r.method === 'PUT').length, 1);
  assert.equal(held.operations.COMMIT, undefined);
});

test('another worker cannot upload or quarantine a part while the first sender awaits the response', async t => {
  const f = lifecycle(t);
  await f.until('UPLOAD');
  const started = Promise.withResolvers(), resume = Promise.withResolvers();
  const respond = f.respond;
  f.respond = async (request, path) => {
    if (request.method === 'PUT') {
      started.resolve();
      await resume.promise;
    }
    return respond(request, path);
  };
  const first = f.run();
  await started.promise;
  const concurrent = await f.run();
  resume.resolve();
  const saved = await first;
  assert.equal(concurrent.phase, 'CHECK_PUT');
  assert.equal(saved.phase, 'SEND');
  assert.equal((await f.run()).phase, 'WAIT_FILE');
  assert.equal(f.seen.filter(r => r.method === 'PUT').length, 1);
});

test('unknown execution never gets a second command or a cleanup request', async t => {
  const f = lifecycle(t, { status: 'OUTCOME_UNKNOWN' });
  const held = await f.until('RECONCILE');
  assert.equal(held.reason, 'EXECUTION');
  assert.deepEqual(await f.run(), held);
  assert.equal(f.seen.filter(r => r.url.endsWith('/executions')).length, 1);
  assert.equal(held.operations.STOP, undefined);
});

test('known failed execution releases compute and reports failure separately', async t => {
  const f = lifecycle(t, { status: 'FAILED' });
  const saved = await f.until('DONE');
  assert.equal(saved.result, 'EXECUTION_FAILED');
  assert.ok(saved.operations.STOP && saved.operations.DELETE);
  assert.ok(!f.seen.some(r => r.url.endsWith('/output/stream')));
});

test('a wrong stdout digest never advances the checkpoint or requests cleanup', async t => {
  const f = lifecycle(t, { badHash: true });
  const held = await f.until('RECONCILE');
  assert.equal(held.reason, 'UNEXPECTED_RECEIPT');
  assert.equal(held.operations.STOP, undefined);
  assert.deepEqual(await f.run(), held);
});

test('a stale instance ETag is not replaced to force a write', async t => {
  const f = lifecycle(t);
  const respond = f.respond;
  f.respond = (r, path) => path.endsWith('/executions')
    ? json({ code: 'PRECONDITION_FAILED', retryable: false }, 412)
    : respond(r, path);
  const held = await f.until('RECONCILE');
  assert.equal(held.reason, 'HTTP_412');
  assert.deepEqual(await f.run(), held);
  assert.equal(f.seen.filter(r => r.url.endsWith('/executions')).length, 1);
});

test('execution retry after a disconnect keeps the payload, key and original ETag even if the instance changed', async t => {
  const f = lifecycle(t);
  await f.until('WAIT_FILE');
  const respond = f.respond, attempts = [];
  f.respond = async (r, path) => {
    if (path.endsWith('/executions')) {
      attempts.push([r.headers.get('idempotency-key'), r.headers.get('if-match'), await r.clone().text()]);
      if (attempts.length === 1) throw new Error('lost');
    }
    return respond(r, path);
  };
  await assert.rejects(f.run);
  f.instance.spec_version = 30;
  const saved = await f.run();
  assert.ok(saved.operations.EXECUTE);
  assert.deepEqual(attempts[0], attempts[1]);
  assert.equal(attempts[1][1], '"2"');
});

test('old uncertain create is held without minting another request or key', async t => {
  const f = fixture(t);
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  f.respond = () => { throw new TypeError('interrupted'); };
  await assert.rejects(f.run);
  t.mock.timers.tick(3600000);
  const held = await f.run();
  assert.equal(held.reason, 'REPLAY_WINDOW');
  assert.equal(f.seen.filter(r => r.method === 'POST').length, 1);
});

test('the CLI fails closed without echoing untrusted input or credentials', async () => {
  const { spawnSync } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const main = fileURLToPath(new URL('../examples/checksum-worker.mjs', import.meta.url));
  const result = spawnSync(process.execPath, [main, '/tmp', 'https://sandbox.test'], {
    input: '{"token":"sensitive-test-input","inputBase64":"broken!"}', encoding: 'utf8',
  });
  assert.equal(result.status, 1);
  assert.doesNotMatch(result.stderr + result.stdout, /sensitive-test-input/);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /INVALID_INPUT/);
});

test('opt-in verification checks the retained workspace again after start without uploading twice', async t => {
  const f = lifecycle(t, { verifyAfterStart: true });
  const saved = await f.until('DONE');
  assert.equal(saved.result, 'VERIFIED');
  assert.deepEqual(Object.keys(saved.operations), [
    'CREATE', 'FILE_TRANSFER', 'COMMIT', 'EXECUTE', 'STOP', 'START', 'EXECUTE_AFTER_START', 'STOP_AFTER_START', 'DELETE',
  ]);
  assert.equal(new Set(Object.values(saved.operations)).size, 8);
  assert.ok(saved.executionId && saved.resumedExecutionId && saved.executionId !== saved.resumedExecutionId);
  assert.equal(saved.workspaceId, f.instance.workspace_id);
  const streams = f.seen.filter(r => r.url.endsWith('/output/stream'));
  assert.deepEqual(streams.map(r => r.headers.get('last-event-id')), [null, 's0', null, 's0']);
  assert.equal(f.seen.filter(r => r.method === 'PUT').length, 1);
  assert.equal(f.seen.filter(r => r.method === 'DELETE').length, 1);
  const calls = f.seen.length;
  assert.deepEqual(await f.run(), saved);
  assert.equal(f.seen.length, calls);
});

test('an unchanged lease, a swapped workspace or a stale generation cannot trigger another command', async t => {
  for (const change of ['lease', 'workspace', 'generation', 'readback', 'slot', 'operation', 'execution']) {
    const f = lifecycle(t, { verifyAfterStart: true });
    const lease = f.instance.compute_lease_id;
    const first = await f.until('WAIT_STOP');
    const respond = f.respond;
    f.respond = async (request, path) => {
      const response = await respond(request, path);
      if (path.endsWith('/actions/start')) {
        const data = await response.json();
        if (change === 'lease') data.resource.compute_lease_id = lease;
        if (change === 'workspace') data.resource.workspace_id = randomUUID();
        if (change === 'generation') data.resource.runtime_generation = 1;
        if (change === 'operation') data.operation.id = first.operations.STOP;
        if (change === 'readback') f.instance.compute_lease_id = randomUUID();
        if (change === 'slot') f.instance.slot_held = true;
        return json(data, 202);
      }
      if (change === 'execution' && path.endsWith('/executions')) {
        const data = await response.json();
        data.resource.id = first.executionId;
        return json(data, 202);
      }
      return response;
    };
    const held = await f.until('RECONCILE');
    assert.equal(held.reason, 'UNEXPECTED_RECEIPT', change);
    assert.equal(f.seen.filter(r => r.url.endsWith('/executions')).length, change === 'execution' ? 2 : 1);
    assert.equal(f.seen.filter(r => r.url.endsWith('/output/stream')).length, 2);
    assert.ok(!f.seen.some(r => r.method === 'DELETE'));
  }
});

test('the persisted launch option cannot change on redelivery or accept non-booleans', async t => {
  for (const enabled of [false, true]) {
    const f = lifecycle(t, { verifyAfterStart: enabled });
    const receipt = await f.until('WAIT_CREATE');
    const calls = f.seen.length;
    await assert.rejects(advanceChecksumJob(f.transport, { ...f.job, verifyAfterStart: !enabled }), /JOB_CONFLICT/);
    await assert.rejects(advanceChecksumJob(f.transport, { ...f.job, verifyAfterStart: 'false' }), /INVALID_JOB/);
    assert.equal(f.seen.length, calls);
    assert.equal(receipt.phase, 'WAIT_CREATE');
  }
});

test('failed first work never starts a second lease and failed second work cannot report verification', async t => {
  for (const phase of [1, 2]) {
    const f = lifecycle(t, { verifyAfterStart: true });
    const respond = f.respond;
    f.respond = async (r, path) => {
      const response = await respond(r, path);
      if (f.instance.runtime_generation === phase && /\/executions\/[^/]+$/.test(path)) {
        return json({ ...await response.json(), status: 'FAILED' });
      }
      return response;
    };
    const receipt = await f.until('DONE');
    assert.equal(receipt.result, 'EXECUTION_FAILED');
    assert.equal(f.seen.filter(r => r.url.endsWith('/actions/start')).length, phase - 1);
    assert.equal(f.seen.filter(r => r.url.endsWith('/actions/stop')).length, phase);
  }
});

test('an opt-in job checks the deleted instance before reporting DONE', async t => {
  const f = lifecycle(t, { verifyAfterStart: true });
  await f.until('WAIT_DELETE');
  f.instance.observed_state = 'RUNNING';
  const held = await f.run();
  assert.equal(held.phase, 'RECONCILE');
  assert.equal(held.reason, 'INSTANCE_CHANGED');
  assert.equal(f.seen.filter(r => r.method === 'DELETE').length, 1);
});

test('retained volume identity and availability are checked before a new lease and after deletion', async t => {
  for (const phase of ['WAIT_STOP', 'WAIT_DELETE']) {
    for (const patch of [
      { id: randomUUID() }, { tenant_id: randomUUID() }, { project_id: randomUUID() },
      { status: 'IN_USE' }, { active_operation_id: randomUUID() }, { size_gib: 1 },
      { delete_requested_at: new Date() }, { deleted_at: new Date() },
      { automatic_delete_expires_at: new Date(Date.now() + 3600000) },
    ]) {
      const f = lifecycle(t, { verifyAfterStart: true });
      await f.until(phase);
      Object.assign(f.workspace, patch);
      const held = await f.run();
      assert.equal(held.phase, 'RECONCILE');
      assert.equal(held.reason, 'WORKSPACE_CHANGED');
      assert.equal(f.seen.filter(r => r.url.endsWith('/actions/start')).length, phase === 'WAIT_STOP' ? 0 : 1);
      assert.deepEqual(await f.run(), held);
    }
  }
});

test('a test run refuses ambiguous destruction consent and cannot change its budget or identity', async t => {
  const { advanceLifecycleRun } = await import('../examples/lifecycle-acceptance.mjs');
  const f = fixture(t);
  const { directory, template, profile, projectId } = f.job;
  const runId = randomUUID();
  const ticket = cycles => ({
    directory, projectId, runId, cycles, template, profile,
    confirmDeleteTestVolumes: [projectId, runId, cycles].join(':'),
  });
  for (const bad of [ticket(0), ticket(10001), ticket(1.2), ticket('1'),
    { ...ticket(1), confirmDeleteTestVolumes: true }, { ...ticket(1), projectId: randomUUID() }]) {
    await assert.rejects(advanceLifecycleRun(f.transport, bad), /DISPOSABLE_PROJECT_REQUIRED/);
  }
  assert.equal(f.seen.length, 0);
  const keys = [];
  f.respond = async request => {
    keys.push(request.headers.get('idempotency-key'));
    throw new Error('connection lost');
  };
  await assert.rejects(advanceLifecycleRun(f.transport, ticket(10000)), /TRANSPORT_INTERRUPTED/);
  await assert.rejects(advanceLifecycleRun(f.transport, ticket(2)), /JOB_CONFLICT/);
  const other = { ...f.transport, tokenProvider: { async getToken() { return jwt('other'); } } };
  await assert.rejects(advanceLifecycleRun(other, ticket(10000)), /JOB_CONFLICT/);
  await assert.rejects(advanceLifecycleRun(f.transport, ticket(10000)), /TRANSPORT_INTERRUPTED/);
  assert.equal(keys.length, 2);
  assert.ok(keys[0] && keys[0] === keys[1]);
});

test('continuous acceptance stops between deliveries and resumes the same accepted create', async t => {
  const { runLifecycle } = await import('../examples/lifecycle-acceptance.mjs');
  const f = fixture(t);
  const { directory, template, profile, projectId } = f.job;
  const runId = randomUUID();
  const run = { directory, projectId, runId, cycles: 2, template, profile,
    confirmDeleteTestVolumes: [projectId, runId, 2].join(':') };
  const operation = { ...f.scope, id: randomUUID(), instance_id: f.instance.id, kind: 'CREATE', status: 'QUEUED' };
  f.respond = async r => {
    if (r.method === 'POST') {
      f.instance.name = (await r.json()).name;
      return json({ operation, resource: f.instance, idempotency_expires_at: new Date(Date.now() + 86400000) }, 202);
    }
    return json({ ...operation, status: 'WAITING', stage: 'WAITING_OPERATOR_REVIEW', error: { retryable: false } });
  };
  const stop = new AbortController();
  const deliveries = [];
  const observe = receipt => { deliveries.push(receipt); stop.abort(); };
  await assert.rejects(runLifecycle(f.transport, run, { signal: stop.signal, onProgress: observe }), { name: 'AbortError' });
  assert.equal(deliveries.length, 1);
  assert.equal(deliveries[0].phase, 'WAIT_CREATE');
  const held = await runLifecycle(f.transport, run, { signal: AbortSignal.timeout(2000) });
  assert.equal(held.phase, 'RECONCILE');
  assert.equal(held.reason, 'WAITING_OPERATOR_REVIEW');
  assert.equal(held.operations.CREATE, operation.id);
  assert.equal(held.completed, 0);
  assert.equal(f.seen.filter(r => r.method !== 'GET').length, 1);
});
