import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { deliverEvent, verifyDelivery } from '../examples/event-delivery.mjs';

function setup(t) {
  const directory = mkdtempSync(join(tmpdir(), 'delivery-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const tenantId = randomUUID(),
    projectId = randomUUID(),
    id = randomUUID(),
    subscriptionId = randomUUID();
  const token =
    'x.' +
    Buffer.from(JSON.stringify({ iss: 'operator', sub: 'worker', azp: 'app' })).toString('base64url') +
    '.y';
  const event = {
    id,
    tenant_id: tenantId,
    project_id: projectId,
    aggregate_id: projectId,
    aggregate_version: 1,
    event_type: 'instance.started',
    schema_version: 1,
    operation_id: null,
    request_id: id,
    occurred_at: '2026-01-01T00:00:00Z',
    extra: 'not-for-delivery',
  };
  const source = {
    baseUrl: 'https://control.example.test',
    tenantId,
    tokenProvider: {
      async getToken() {
        return token;
      },
    },
    async fetch(req) {
      assert.ok([null, 'c0'].includes(req.headers.get('last-event-id')));
      return new Response(
        'event: stream.checkpoint\nid: c0\ndata: {"sequence":"0"}\n\n' +
          'event: domain.event\nid: c1\ndata: ' +
          JSON.stringify({ sequence: '1', event }) +
          '\n\n',
        { headers: { 'content-type': 'text/event-stream' } },
      );
    },
  };
  const profile = {
    directory,
    projectId,
    subscriptionId,
    url: 'https://sink.example.test/hooks',
    address: '93.184.216.34',
    keyId: 'first',
    key: randomBytes(32).toString('hex'),
  };
  return { source, profile, id, event, token };
}

test('no acknowledgement on redirect, durable failure history, explicit replay and rotation', async (t) => {
  const { source, profile, id, token } = setup(t);
  let message;
  const failed = await deliverEvent(source, profile, async (packet) => {
    message = packet;
    return 302;
  });
  assert.equal(failed.phase, 'BLOCKED');
  assert.equal(failed.pending, id);
  assert.equal(failed.failures[0].status, 302);
  assert.equal((await deliverEvent(source, profile, assert.fail)).phase, 'BLOCKED');
  assert.equal(verifyDelivery(message, [profile]), true);
  assert.equal(verifyDelivery({ ...message, body: message.body + ' ' }, [profile]), false);
  assert.equal(verifyDelivery(message, [profile], Date.now() + 301000), false);
  assert.ok(!JSON.stringify(message).includes(token));
  assert.ok(!message.body.includes('not-for-delivery'));
  const rotated = { ...profile, keyId: 'next', key: randomBytes(32).toString('hex'), redrive: id };
  const sent = await deliverEvent(source, rotated, async (packet) => {
    assert.equal(packet.body, message.body);
    assert.equal(verifyDelivery(packet, [profile]), false);
    assert.equal(verifyDelivery(packet, [profile, rotated]), true);
    return 204;
  });
  assert.equal(sent.phase, 'DELIVERED');
  assert.equal(sent.pending, null);
  assert.equal(sent.failures.length, 1);
  const db = readFileSync(join(profile.directory, 'jobs.sqlite'));
  for (const secret of [token, profile.key, rotated.key, message.body]) assert.ok(!db.includes(secret));
  await assert.rejects(
    deliverEvent(source, { ...profile, url: profile.url + '/new' }, assert.fail),
    /JOB_CONFLICT/,
  );
});

test('backoff survives restart, lost grant and wrong event cannot dispatch a cached payload', async (t) => {
  const { source, profile, event } = setup(t);
  const initial = await deliverEvent(source, profile, async () => 503);
  assert.equal(initial.phase, 'BACKOFF');
  assert.equal((await deliverEvent(source, profile, assert.fail)).phase, 'BACKOFF');
  const later = () => initial.retryAt + 1;
  await assert.rejects(
    deliverEvent(
      { ...source, fetch: async () => new Response('', { status: 404 }) },
      profile,
      assert.fail,
      later,
    ),
  );
  event.id = randomUUID();
  await assert.rejects(deliverEvent(source, profile, assert.fail, later), /REPLAY_MISMATCH/);
});

test('denies private or special endpoints before reading events', async (t) => {
  const { source, profile } = setup(t);
  source.fetch = assert.fail;
  for (const changes of [
    { address: '10.0.0.1' },
    { address: '127.0.0.1' },
    { address: '169.254.169.254' },
    { address: '::1' },
    { address: '100.64.0.1' },
    { url: 'http://sink.example.test/' },
    { url: 'https://user@sink.example.test/' },
    { url: 'https://sink.example.test:8443/x' },
    { url: 'https://127.0.0.1/' },
    { key: 'tiny' },
  ])
    await assert.rejects(
      deliverEvent(source, { ...profile, ...changes }, assert.fail),
      /INVALID_SUBSCRIPTION/,
    );
});
