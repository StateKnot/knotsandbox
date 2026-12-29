import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { WebSocketServer } from 'ws';
import * as sdk from '../dist/index.js';

const tenantId = 'f7bd9ebc-e2d9-4755-bcf9-58be09e82737';
const instanceId = '36a73dff-c33e-43c5-a854-15d93a54aeb3';
const sessionId = 'ed12907d-19f6-4144-8406-48afa6879cf1';
const ticket = 'kst1.' + 'a'.repeat(43);
const route = '/edge/v1/instances/' + instanceId + '/terminal-sessions';
const request = { instanceId, ifMatch: '"9"', idempotencyKey: 'durable-intent', durationSeconds: 45 };
const receipt = () => ({
  session_id: sessionId, ticket, ticket_expires_at: new Date(Date.now() + 25000).toISOString(),
  expires_at: new Date(Date.now() + 44000).toISOString(),
});

async function gateway(t, overrides = {}) {
  const calls = [];
  const server = createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    calls.push({ url: req.url, headers: req.headers, method: req.method, body });
    if (overrides.issue) return overrides.issue(req, res);
    res.writeHead(201, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(receipt()));
  });
  const wss = new WebSocketServer({ noServer: true });
  const upgraded = new Set();
  server.on('upgrade', (req, socket, head) => {
    upgraded.add(socket);
    socket.once('close', () => upgraded.delete(socket));
    calls.push({ url: req.url, headers: req.headers, method: req.method });
    if (overrides.upgrade) return overrides.upgrade(req, socket);
    wss.handleUpgrade(req, socket, head, ws => {
      ws.on('error', () => {});
      overrides.connected?.(ws);
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    for (const ws of wss.clients) ws.terminate();
    for (const socket of upgraded) socket.destroy();
    wss.close();
    server.closeAllConnections();
    server.close();
  });
  let tokens = 0;
  const transport = {
    baseUrl: 'http://127.0.0.1:' + server.address().port + '/edge/',
    allowLoopbackHttp: true, tenantId,
    tokenProvider: { getToken: async () => 'private-token-' + ++tokens },
  };
  return { transport, calls };
}

test('terminal opens once, sends resize and opaque bytes, and reports only transport closure', { timeout: 4000 }, async t => {
  const received = [], output = [];
  const { transport, calls } = await gateway(t, { connected(ws) {
    ws.on('message', (data, binary) => {
      received.push(binary ? [...data] : JSON.parse(data));
      if (binary) { ws.send(data); ws.close(1000, 'untrusted'); }
    });
  } });
  const session = await sdk.openTerminal(transport, { ...request, onOutput: bytes => { output.push([...bytes]); } });
  assert.equal(session.sessionId, sessionId);
  await session.resize(113, 42);
  await session.write(Uint8Array.of(3, 0, 255));
  assert.equal(await session.closed, 'peer_closed');
  assert.deepEqual(received, [{ type: 'resize', cols: 113, rows: 42 }, [3, 0, 255]]);
  assert.deepEqual(output, [[3, 0, 255]]);
  assert.deepEqual(calls.map(c => [c.method, c.url]), [
    ['POST', route], ['GET', route + '/' + sessionId + '/connect'],
  ]);
  const [post, get] = calls;
  assert.deepEqual(JSON.parse(post.body), { duration_seconds: 45 });
  assert.equal(post.headers['if-match'], '"9"');
  assert.equal(post.headers['idempotency-key'], request.idempotencyKey);
  assert.equal(post.headers.authorization, 'Bearer private-token-1');
  assert.equal(get.headers.authorization, 'Bearer private-token-2');
  assert.equal(get.headers['x-terminal-ticket'], ticket);
  assert.equal(get.headers['sec-websocket-protocol'], 'knotsandbox.terminal.v1');
  assert.equal(get.headers['sec-websocket-extensions'], undefined);
  for (const { headers } of calls) {
    assert.equal(headers['x-tenant-id'], tenantId);
    assert.equal(headers.cookie, undefined);
    assert.equal(headers.origin, undefined);
  }
  assert.doesNotMatch(JSON.stringify(session), /kst1|private-token|untrusted/);
});

test('invalid intents never issue, untrusted receipts never initiate an upgrade', { timeout: 4000 }, async t => {
  let reply;
  const { transport, calls } = await gateway(t, { issue(_, res) {
    res.writeHead(201, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(reply));
  } });
  const valid = { ...request, onOutput() {} };
  for (const invalid of [{ durationSeconds: 0 }, { durationSeconds: 3601 }, { durationSeconds: 1.2 },
    { instanceId: '../elsewhere' }, { onOutput: undefined }, { ifMatch: 'W/"1"' }, { idempotencyKey: '' }]) {
    await assert.rejects(sdk.openTerminal(transport, { ...valid, ...invalid }),
      { code: 'INVALID_TERMINAL_REQUEST', outcomeUnknown: false });
  }
  assert.equal(calls.length, 0);
  for (const invalid of [{ session_id: '../other' }, { ticket: 'bad\r\nheader' },
    { ticket_expires_at: new Date(0).toISOString() }, { expires_at: 'invalid' },
    { expires_at: new Date(Date.now() + 90000).toISOString() }]) {
    reply = { ...receipt(), ...invalid };
    await assert.rejects(sdk.openTerminal(transport, valid), { code: 'INVALID_TERMINAL_TICKET', outcomeUnknown: true });
  }
  assert.deepEqual(calls.map(c => c.method), Array(5).fill('POST'));
});

test('a rejected upgrade is never redirected or retried, and errors cannot disclose the raw response', { timeout: 4000 }, async t => {
  const { transport, calls } = await gateway(t, { upgrade(_, socket) {
    socket.end('HTTP/1.1 307 private-token-2\r\nLocation: /other\r\nContent-Length: 6\r\n\r\nsecret');
  } });
  await assert.rejects(sdk.openTerminal(transport, { ...request, onOutput() {} }), err => {
    assert.ok(err instanceof sdk.TerminalError);
    assert.equal(err.status, 307);
    assert.equal(err.outcomeUnknown, true);
    assert.doesNotMatch(err.stack + JSON.stringify(err), /secret|private-token|kst1|durable-intent/);
    return true;
  });
  assert.deepEqual(calls.map(c => c.method), ['POST', 'GET']);
});

test('upgrade deadline and cancellation bound even an unresponsive token provider or peer', { timeout: 4000 }, async t => {
  const controller = new AbortController();
  const { transport, calls } = await gateway(t, { upgrade(_, socket) {
    socket.on('error', () => {});
    socket.on('end', () => socket.destroy());
    controller.abort(new Error('sensitive'));
  } });
  const valid = { ...request, onOutput() {} };
  await assert.rejects(sdk.openTerminal(transport, { ...valid, signal: controller.signal }),
    { code: 'TERMINAL_CANCELLED', outcomeUnknown: true });
  let tokens = 0;
  await assert.rejects(sdk.openTerminal({ ...transport, requestTimeoutMs: 150,
    tokenProvider: { getToken: async () => ++tokens === 1 ? 'first' : new Promise(() => {}) },
  }, valid), { code: 'TERMINAL_CONNECT_TIMEOUT', outcomeUnknown: false });
  await assert.rejects(sdk.openTerminal(transport, { ...valid, signal: controller.signal }),
    { code: 'TERMINAL_CANCELLED', outcomeUnknown: false });
  assert.deepEqual(calls.map(c => c.method), ['POST', 'GET', 'POST']);
});

test('writes and resizes enforce the gateway protocol and outstanding writes are bounded', { timeout: 4000 }, async t => {
  const frames = [];
  const controller = new AbortController();
  const { transport } = await gateway(t, { connected(ws) {
    ws.on('message', (data, binary) => {
      frames.push(binary ? [data.byteLength, data[0]] : JSON.parse(data));
      if (frames.length === 2) ws.send(Buffer.of(1));
    });
  } });
  const ac = await sdk.openTerminal(transport, {
    ...request, signal: controller.signal, onOutput() { controller.abort(); },
  });
  for (const bad of ['not bytes', new Uint8Array(0), new Uint8Array(32769)]) {
    await assert.rejects(ac.write(bad), { code: 'INVALID_TERMINAL_INPUT', outcomeUnknown: false });
  }
  for (const n of [0, -1, 1.2, 4097, NaN]) {
    await assert.rejects(ac.resize(20, n), { code: 'INVALID_TERMINAL_INPUT' });
  }
  const input = new Uint8Array(32768).fill(255);
  const writing = ac.write(input);
  input.fill(0);
  await assert.rejects(ac.resize(5, 10), { code: 'TERMINAL_WRITE_BUSY', outcomeUnknown: false });
  await writing;
  await ac.resize(4096, 1);
  assert.equal(await ac.closed, 'aborted');
  assert.deepEqual(frames, [[32768, 255], { type: 'resize', cols: 4096, rows: 1 }]);
  ac.close();
  await assert.rejects(ac.write(Uint8Array.of(1)), { code: 'TERMINAL_CLOSED', outcomeUnknown: false });
});

test('async output is ordered, copied and drained before normal closure', { timeout: 4000 }, async t => {
  const { transport } = await gateway(t, { connected(ws) {
    ws.send(Buffer.of(1));
    ws.send(Buffer.of(2));
    ws.close(1000);
  } });
  const trace = [];
  const ac = await sdk.openTerminal(transport, { ...request, async onOutput(bytes) {
    trace.push('start-' + bytes[0]);
    await new Promise(done => setTimeout(done, 15));
    trace.push('end-' + bytes[0]);
  } });
  assert.equal(await ac.closed, 'peer_closed');
  assert.deepEqual(trace, ['start-1', 'end-1', 'start-2', 'end-2']);
});

test('unexpected text, oversized frames and failed or stalled sinks end without reconnecting', { timeout: 7500 }, async t => {
  for (const [data, expected, sink] of [
    ['{"exit_code":0}', 'invalid_output', () => assert.fail()],
    [Buffer.alloc(65537), 'interrupted', () => assert.fail()],
    [Buffer.of(1), 'consumer_failed', async () => { throw new Error('private message'); }],
    [Buffer.of(1), 'slow_consumer', () => new Promise(() => {})],
  ]) {
    const { transport, calls } = await gateway(t, { connected(ws) { ws.send(data); } });
    const ac = await sdk.openTerminal(transport, { ...request, onOutput: sink });
    assert.equal(await ac.closed, expected);
    assert.equal(calls.length, 2);
  }
});

test('ticket or identity failure never connects or discloses secrets', { timeout: 4000 }, async t => {
  const { transport, calls } = await gateway(t, { issue(_, res) {
    res.writeHead(503, { 'content-type': 'application/problem+json' });
    res.end(JSON.stringify({ detail: ticket, retryable: true }));
  } });
  await assert.rejects(sdk.openTerminal(transport, { ...request, onOutput() {} }), {
    code: 'TERMINAL_TICKET_REJECTED', status: 503, outcomeUnknown: true,
  });
  assert.equal(calls.length, 1);
  const ok = await gateway(t);
  let tokens = 0;
  await assert.rejects(sdk.openTerminal({ ...ok.transport, tokenProvider: {
    getToken: async () => { if (++tokens === 1) return 'first'; throw new Error('private-token'); },
  } }, { ...request, onOutput() {} }), err => {
    assert.equal(err.code, 'TERMINAL_IDENTITY_FAILED');
    assert.doesNotMatch(err.stack + JSON.stringify(err), /private-token|kst1/);
    return true;
  });
  assert.deepEqual(ok.calls.map(c => c.method), ['POST']);
});

test('a silent upgrade has an absolute deadline and a silent session expires without input', { timeout: 4000 }, async t => {
  const stalled = await gateway(t, { upgrade(_, socket) { socket.on('error', () => {}); } });
  await assert.rejects(sdk.openTerminal({ ...stalled.transport, requestTimeoutMs: 150 },
    { ...request, onOutput() {} }), { code: 'TERMINAL_CONNECT_TIMEOUT', outcomeUnknown: true });
  assert.deepEqual(stalled.calls.map(c => c.method), ['POST', 'GET']);
  const live = await gateway(t, { issue(_, res) {
    const expiry = new Date(Date.now() + 900).toISOString();
    res.writeHead(201, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify({ ...receipt(), ticket_expires_at: expiry, expires_at: expiry }));
  } });
  const ac = await sdk.openTerminal(live.transport, { ...request, durationSeconds: 1, onOutput() {} });
  assert.equal(await ac.closed, 'expired');
  assert.equal(live.calls.length, 2);
});

test('a sink can transfer ownership of output buffers without retaining used capacity', { timeout: 4000 }, async t => {
  const { transport } = await gateway(t, { connected(ws) {
    ws.on('message', () => ws.send(Buffer.alloc(50000, 42)));
  } });
  let received = 0;
  const ac = await sdk.openTerminal(transport, { ...request, async onOutput(bytes) {
    const owned = structuredClone(bytes, { transfer: [bytes.buffer] });
    assert.equal(owned.length, 50000);
    if (++received === 4) ac.close();
    else await ac.write(Uint8Array.of(1));
  } });
  await ac.write(Uint8Array.of(1));
  assert.equal(await ac.closed, 'client_closed');
  assert.equal(received, 4);
});

const portOptions = { ...request, approvalId: 'e239dd16-6af7-4b80-96e2-3cbde7992f37', port: 8080, onOutput() {} };
const portTicket = 'ksp1.' + 'b'.repeat(43);

test('approved port writes binary, ends input once and reads the remaining output', { timeout: 4000 }, async t => {
  const received = [], output = [];
  const { transport, calls } = await gateway(t, {
    issue(_req, res) {
      res.writeHead(201, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify({ ...receipt(), ticket: portTicket }));
    },
    connected(ws) {
      ws.on('message', (data, binary) => {
        received.push(binary ? [...data] : JSON.parse(data));
        if (!binary) {
          ws.send(Buffer.from([0, 255]));
          ws.close(1000);
        }
      });
    },
  });
  const session = await sdk.openPortSession(transport, { ...portOptions, onOutput: b => { output.push([...b]); } });
  assert.equal(session.resize, undefined);
  assert.equal(session.sessionId, sessionId);
  await session.write(Uint8Array.of(1, 0, 2));
  const ending = session.end();
  await assert.rejects(session.write(Uint8Array.of(3)), { code: 'TERMINAL_CLOSED' });
  await assert.rejects(session.end(), { code: 'TERMINAL_CLOSED' });
  await ending;
  assert.equal(await session.closed, 'peer_closed');
  assert.deepEqual(received, [[1, 0, 2], { type: 'end' }]);
  assert.deepEqual(output, [[0, 255]]);
  const endpoint = route.replace('terminal-sessions', 'port-sessions');
  assert.deepEqual(calls.map(c => c.url), [endpoint, endpoint + '/' + sessionId + '/connect']);
  assert.deepEqual(JSON.parse(calls[0].body), { approval_id: portOptions.approvalId, port: 8080, duration_seconds: 45 });
  assert.equal(calls[1].headers['sec-websocket-protocol'], 'knotsandbox.port.v1');
  assert.equal(calls[1].headers['x-port-ticket'], portTicket);
  assert.equal(calls[1].headers['x-terminal-ticket'], undefined);
});

test('port SDK refuses invalid approval or port before I/O and stops on a ticket for another session type', async t => {
  const { transport, calls } = await gateway(t);
  for (const patch of [{ approvalId: undefined }, { approvalId: 'unknown' }, { port: '8080' },
    { port: 1023 }, { port: 65536 }, { port: 1.5 }, { port: NaN }, { port: undefined }]) {
    await assert.rejects(sdk.openPortSession(transport, { ...portOptions, ...patch }), { code: 'INVALID_TERMINAL_REQUEST' });
  }
  assert.equal(calls.length, 0);
  await assert.rejects(sdk.openPortSession(transport, portOptions), { code: 'INVALID_TERMINAL_TICKET' });
  assert.equal(calls.length, 1);
});
