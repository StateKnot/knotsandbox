import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { pollAlert } from '../examples/metric-alert.mjs';

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'alert-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const tenantId = randomUUID(),
    projectId = randomUUID(),
    instanceId = randomUUID(),
    launch = randomUUID(),
    epoch = randomUUID();
  const token =
    'x.' +
    Buffer.from(JSON.stringify({ iss: 'issuer', sub: 'worker', client_id: 'alerts' })).toString('base64url') +
    '.x';
  const rule = {
    directory,
    projectId,
    instanceId,
    ruleId: randomUUID(),
    metric: 'VM_CPU_CORES',
    threshold: 1,
  };
  let at = Date.parse('2026-01-10T10:00:00Z');
  const run = async (values, action = {}, options = {}) => {
    at += 15000;
    const source = {
      tenantId,
      baseUrl: 'https://control.example.test',
      tokenProvider: {
        async getToken() {
          return token;
        },
      },
      async fetch(request) {
        const url = new URL(request.url);
        assert.equal(request.method, 'GET');
        if (url.pathname.endsWith(instanceId))
          return Response.json({
            id: instanceId,
            tenant_id: tenantId,
            project_id: projectId,
            runtime_generation: 1,
            desired_state: 'RUNNING',
          });
        assert.equal(url.pathname, '/v1/instances/' + instanceId + '/metrics');
        if (options.denied) return new Response('{}', { status: 404 });
        const end = Date.parse(url.searchParams.get('end'));
        const points = values.map((value, i) => {
          const evaluated_at = new Date(end + (i - 2) * 15000).toISOString();
          return {
            value,
            evaluated_at,
            observed_at: value === null ? null : evaluated_at,
            status: value === null ? 'MISSING' : 'FRESH',
            collector_replica: value === null ? null : 'a',
          };
        });
        if (options.duplicate) points[2].observed_at = points[1].observed_at;
        return Response.json({
          instance_id: instanceId,
          generation: options.switched ? 2 : 1,
          cluster_epoch: epoch,
          launch_id: launch,
          queried_at: new Date(at).toISOString(),
          series: {
            metric: rule.metric,
            unit: 'cores',
            source: 'HOST_VM_RUNTIME',
            stale_after_seconds: 60,
            points,
          },
        });
      },
    };
    return pollAlert(source, { ...rule, ...action }, at);
  };
  return run;
}
test('alerts survive restart, distinguish signal loss, and only close on confirmed recovery', async (t) => {
  const run = fixture(t);
  assert.equal((await run([0, 1, 2])).signal, 'INDETERMINATE');
  const first = await run([2, 2, 2]);
  assert.equal(first.signal, 'FIRING');
  assert.equal(first.delivery.kind, 'OPENED');
  const pending = await run([2, 2, 2]);
  assert.deepEqual(first.delivery, pending.delivery);
  assert.equal(pending.backlog, 1);
  const ack = await run([2, 2, 2], { acknowledge: first.incident.id, delivered: first.delivery.id });
  assert.equal(ack.backlog, 0);
  assert.ok(ack.incident.acknowledgedAt);
  const unknown = await run([null, null, null]);
  assert.equal(unknown.signal, 'NO_DATA');
  assert.equal(unknown.incident.id, first.incident.id);
  assert.equal(unknown.delivery.kind, 'SIGNAL_CHANGED');
  const sparse = await run([0, 0, 0], { delivered: unknown.delivery.id }, { duplicate: true });
  assert.equal(sparse.incident.id, first.incident.id);
  assert.equal(sparse.signal, 'INDETERMINATE');
  const recovered = await run([0, 0, 0]);
  assert.equal(recovered.incident, null);
  assert.equal(recovered.delivery.kind, 'RECOVERED');
  await assert.rejects(run([2, 2, 2], { acknowledge: first.incident.id }), /INCIDENT_CHANGED/);
});
test('time-bounded silence cannot hide the next incident and revoked reads return no cached history', async (t) => {
  const run = fixture(t);
  const first = await run([null, null, null]);
  const action = { silence: first.incident.id, silenceSeconds: 30, delivered: first.delivery.id };
  assert.equal((await run([null, null, null], action)).delivery, null);
  assert.equal((await run([null, null, null])).delivery, null);
  assert.equal((await run([null, null, null])).delivery.kind, 'SILENCE_ENDED');
  await assert.rejects(run([0, 0, 0], {}, { switched: true }), /ALERT_SCOPE/);
  await assert.rejects(run([0, 0, 0], {}, { denied: true }), /HTTP_404/);
  await assert.rejects(run([0, 0, 0], { threshold: 0.1 }), /JOB_CONFLICT/);
});
