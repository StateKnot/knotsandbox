// One operator-owned subscription, outside the control plane. No destination,
// path, headers, signing key or retry policy can be supplied by an event.
import { createHmac, timingSafeEqual } from 'node:crypto';
import { request } from 'node:https';
import { BlockList, isIPv4, isIP } from 'node:net';
import { abortable, subscribeEvents, validatedBaseUrl } from '../dist/index.js';
import { caller, JobError, ledger, load, requireThat, sha, stdinJob, uuid } from './job-ledger.mjs';

const blocked = new BlockList();
for (const range of [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.88.99.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/3',
]) {
  const [ip, prefix] = range.split('/');
  blocked.addSubnet(ip, Number(prefix));
}

const validKey = ({ keyId, key }) =>
  typeof keyId === 'string' &&
  /^[a-zA-Z0-9_-]{1,48}$/.test(keyId) &&
  typeof key === 'string' &&
  /^[0-9a-f]{64}$/.test(key);
function sign({ body, timestamp, keyId }, key) {
  return createHmac('sha256', Buffer.from(key, 'hex'))
    .update('v1.' + timestamp + '.' + keyId + '.')
    .update(body)
    .digest('hex');
}

// Use the original UTF-8 request bytes. Persist (subscription_id, event.id)
// alongside the consumer's effects before returning 2xx.
export function verifyDelivery(packet, keys, now = Date.now()) {
  const { body, timestamp, keyId, signature } = packet;
  const key = keys.find((k) => k.keyId === keyId);
  if (
    !key ||
    !validKey(key) ||
    typeof body !== 'string' ||
    Buffer.byteLength(body) > 16384 ||
    !Number.isSafeInteger(timestamp) ||
    !Number.isSafeInteger(now) ||
    Math.abs(now - timestamp) > 300000 ||
    typeof signature !== 'string' ||
    !/^[a-f0-9]{64}$/.test(signature)
  )
    return false;
  return timingSafeEqual(Buffer.from(signature, 'hex'), Buffer.from(sign(packet, key.key), 'hex'));
}

function post(packet, url, address) {
  const { body, timestamp, keyId, signature } = packet;
  return new Promise((resolve, reject) => {
    // Connect to the operator-pinned address with the registered name for TLS
    // and Host. No DNS lookup, connection pooling, proxy or redirect handling.
    const req = request(
      {
        hostname: address,
        port: 443,
        servername: url.hostname,
        agent: false,
        rejectUnauthorized: true,
        method: 'POST',
        path: url.pathname,
        signal: AbortSignal.timeout(5000),
        maxHeaderSize: 8192,
        headers: {
          host: url.hostname,
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          'x-knot-key': keyId,
          'x-knot-sent-ms': String(timestamp),
          'x-knot-signature-v1': signature,
        },
      },
      (response) => {
        resolve(response.statusCode);
        response.destroy();
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

function envelope(subscription_id, { sequence, event }) {
  const {
    id,
    tenant_id,
    project_id,
    aggregate_id,
    aggregate_version,
    event_type,
    schema_version,
    operation_id,
    request_id,
    occurred_at,
  } = event;
  return JSON.stringify({
    subscription_id,
    sequence,
    event: {
      id,
      tenant_id,
      project_id,
      aggregate_id,
      aggregate_version,
      event_type,
      schema_version,
      operation_id,
      request_id,
      occurred_at,
    },
  });
}

export async function deliverEvent(source, profile, send = post, clock = Date.now) {
  const { directory, subscriptionId, projectId, instanceId, address, keyId, key, redrive } = profile;
  let url;
  try {
    url = new URL(profile.url);
  } catch {
    throw new JobError('INVALID_SUBSCRIPTION');
  }
  requireThat(
    uuid(subscriptionId) &&
      uuid(projectId) &&
      (instanceId === undefined || uuid(instanceId)) &&
      validKey(profile) &&
      isIPv4(address) &&
      !blocked.check(address) &&
      url.protocol === 'https:' &&
      !url.port &&
      !url.username &&
      !url.password &&
      !url.hash &&
      !url.search &&
      url.hostname.includes('.') &&
      !isIP(url.hostname) &&
      !url.hostname.startsWith('[') &&
      !url.pathname.startsWith('//') &&
      url.href.length <= 2048,
    'INVALID_SUBSCRIPTION',
  );
  const origin = validatedBaseUrl(source).href;
  const signal = AbortSignal.timeout(5000);
  const token = await abortable(source.tokenProvider.getToken({ forceRefresh: false, signal }), signal);
  const binding = sha(
    JSON.stringify([origin, source.tenantId, caller(token), projectId, instanceId, url.href, address]),
  );
  const db = ledger(directory);
  try {
    const { state, save } = load(db, 'subscription:' + subscriptionId, binding);
    const report = () => ({
      subscriptionId,
      phase: state.phase,
      pending: state.pending ?? null,
      retryAt: state.retryAt ?? null,
      failures: state.failures ?? [],
      lastDelivered: state.lastDelivered ?? null,
    });
    if (redrive !== undefined) {
      requireThat(state.phase === 'BLOCKED' && uuid(redrive) && redrive === state.pending, 'INVALID_REDRIVE');
      save('RETRYING', { attempts: 0, retryAt: null });
    } else if (state.phase === 'BLOCKED' || state.retryAt > clock()) return report();
    // No cached event body. Every attempt reopens the caller's scoped stream.
    const wait = AbortSignal.timeout(20000);
    let connected = false;
    const stream = subscribeEvents(
      {
        ...source,
        tokenProvider: {
          async getToken() {
            return token;
          },
        },
      },
      {
        signal: wait,
        projectId,
        instanceId,
        replay: 'all',
        lastEventId: state.cursor,
        maxReconnects: 0,
        totalTimeoutMs: 30000,
      },
    );
    try {
      for await (const message of stream) {
        if (message.type === 'stream.checkpoint') {
          requireThat(
            !state.sequence || BigInt(message.sequence) >= BigInt(state.sequence),
            'REPLAY_MISMATCH',
          );
          connected = true;
          if (!state.pending) save('LISTENING', { cursor: message.cursor, sequence: message.sequence });
          continue;
        }
        const id = message.event.id;
        const body = envelope(subscriptionId, message);
        requireThat(
          BigInt(message.sequence) > BigInt(state.sequence) &&
            (!state.pending || (state.pending === id && state.digest === sha(body))),
          'REPLAY_MISMATCH',
        );
        if (state.attempts >= 8) {
          save('BLOCKED', { retryAt: null });
          return report();
        }
        const attempts = (state.attempts ?? 0) + 1;
        const packet = { body, keyId, timestamp: clock() };
        packet.signature = sign(packet, key);
        // Compare-and-swap before dispatch. If killed after delivery the same
        // event can be offered again after the lease; a consumer must dedupe.
        save('SENDING', { pending: id, digest: sha(body), attempts, retryAt: packet.timestamp + 15000 });
        let status;
        try {
          status = await send(packet, url, address);
        } catch {
          status = 0;
        }
        if (!Number.isInteger(status) || status < 0 || status > 599) status = 0;
        if (status >= 200 && status < 300) {
          save('DELIVERED', {
            cursor: message.cursor,
            sequence: message.sequence,
            lastDelivered: id,
            pending: null,
            digest: null,
            attempts: 0,
            retryAt: null,
          });
        } else {
          const retry = attempts < 8 && (status === 0 || [408, 429].includes(status) || status >= 500);
          const failure = { id, at: clock(), status, attempts, keyId };
          save(retry ? 'BACKOFF' : 'BLOCKED', {
            failures: [...(state.failures ?? []), failure].slice(-64),
            retryAt: retry ? failure.at + 5000 * 2 ** (attempts - 1) : null,
          });
        }
        return report();
      }
    } catch (error) {
      if (wait.aborted && error === wait.reason && connected && !state.pending)
        return { ...report(), phase: 'IDLE' };
      throw error;
    }
    throw new JobError('STREAM_ENDED');
  } finally {
    db.close();
  }
}

if (import.meta.main) {
  try {
    const [directory, baseUrl] = process.argv.slice(2);
    requireThat(directory && baseUrl && process.argv.length === 4, 'INVALID_INPUT');
    const { tenantId, token, ...profile } = await stdinJob();
    const receipt = await deliverEvent(
      {
        tenantId,
        baseUrl,
        tokenProvider: {
          async getToken() {
            return token;
          },
        },
      },
      { ...profile, directory },
    );
    console.log(JSON.stringify(receipt));
    if (!['DELIVERED', 'IDLE'].includes(receipt.phase)) process.exitCode = 2;
  } catch (e) {
    console.error(e instanceof JobError ? e.message : 'DELIVERY_UNAVAILABLE');
    process.exitCode = 1;
  }
}
