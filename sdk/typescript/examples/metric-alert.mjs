// A single-owner scheduled poller. The next invocation confirms the first
// durable notification only after its downstream receiver has committed it.
import { randomUUID } from 'node:crypto';
import { abortable, createSandboxClient, metricSignal, validatedBaseUrl } from '../dist/index.js';
import { caller, JobError, ledger, load, read, requireThat, sha, stdinJob, uuid } from './job-ledger.mjs';

const units = new Map([
  ['VM_CPU_CORES', 'cores'],
  ['VM_MEMORY_BYTES', 'bytes'],
  ['VM_CPU_THROTTLED_PERIODS_PER_SECOND', 'periods_per_second'],
  ['VM_CPU_THROTTLED_SECONDS_PER_SECOND', 'seconds_per_second'],
  ['VM_MEMORY_OOM_EVENTS_PER_SECOND', 'events_per_second'],
  ['VM_MEMORY_OOM_KILLS_PER_SECOND', 'events_per_second'],
]);

export async function pollAlert(transport, rule, now = Date.now()) {
  const { tenantId } = transport;
  const {
    ruleId,
    projectId,
    instanceId,
    directory,
    metric,
    threshold,
    acknowledge,
    silence,
    silenceSeconds,
    delivered,
  } = rule;
  requireThat(
    [ruleId, projectId, instanceId].every(uuid) &&
      units.has(metric) &&
      Number.isFinite(threshold) &&
      threshold > 0 &&
      Number.isSafeInteger(now) &&
      (silence === undefined
        ? silenceSeconds === undefined
        : uuid(silence) &&
          Number.isSafeInteger(silenceSeconds) &&
          silenceSeconds > 0 &&
          silenceSeconds <= 86400),
    'INVALID_RULE',
  );
  const base = validatedBaseUrl(transport).href;
  const signal = AbortSignal.timeout(12000);
  const token = await abortable(transport.tokenProvider.getToken({ forceRefresh: false, signal }), signal);
  const binding = sha(
    JSON.stringify([base, tenantId, caller(token), projectId, instanceId, metric, threshold]),
  );
  const client = createSandboxClient({
    ...transport,
    maxAttempts: 1,
    tokenProvider: {
      async getToken() {
        return token;
      },
    },
  });
  const params = { header: { 'X-Tenant-ID': tenantId }, path: { id: instanceId } };
  const { data: instance } = await read(client.GET('/v1/instances/{id}', { params, signal }));
  requireThat(
    instance.id === instanceId &&
      instance.project_id === projectId &&
      instance.tenant_id === tenantId &&
      instance.desired_state === 'RUNNING' &&
      Number.isSafeInteger(instance.runtime_generation),
    'ALERT_SCOPE',
  );
  const end = Math.floor((now - 5000) / 15000) * 15000;
  const query = {
    metric,
    start: new Date(end - 30000).toISOString(),
    end: new Date(end).toISOString(),
    step_seconds: 15,
  };
  const { data: sample } = await read(
    client.GET('/v1/instances/{id}/metrics', { params: { ...params, query }, signal }),
  );
  requireThat(
    sample.instance_id === instanceId &&
      sample.generation === instance.runtime_generation &&
      uuid(sample.launch_id) &&
      uuid(sample.cluster_epoch) &&
      sample.series.source === 'HOST_VM_RUNTIME' &&
      sample.series.stale_after_seconds === 60 &&
      sample.series.metric === metric &&
      sample.series.unit === units.get(metric) &&
      Math.abs(Date.parse(sample.queried_at) - now) <= 60000 &&
      sample.series.points.length === 3 &&
      sample.series.points.every((p, i) => Date.parse(p.evaluated_at) === end + (i - 2) * 15000),
    'ALERT_SCOPE',
  );
  const observation = metricSignal(sample, threshold);
  // Never return cached evidence before both live checks. Isolate a new
  // launch from all previously silenced or acknowledged incidents.
  const runtime = [sample.cluster_epoch, sample.launch_id, sample.generation].join('/');
  const db = ledger(directory);
  try {
    const { state, save } = load(db, 'metric-alert:' + ruleId, binding);
    requireThat(!state.asOf || state.asOf <= now, 'CLOCK_REGRESSION');
    const queue = state.queue ?? [],
      history = state.history ?? [];
    let incident = state.incident ?? null;
    if (delivered !== undefined) {
      requireThat(uuid(delivered) && delivered === queue[0]?.id, 'DELIVERY_CHANGED');
      queue.shift();
    }
    function record(kind, notify = true) {
      const entry = { id: randomUUID(), ruleId, kind, at: now, incident: { ...incident } };
      history.push(entry);
      if (notify) queue.push(entry);
    }
    if (incident && incident.runtime !== runtime) {
      record('LAUNCH_CHANGED');
      incident = null;
    }
    if (observation === 'NORMAL' && incident) {
      record('RECOVERED');
      incident = null;
    } else if (['FIRING', 'NO_DATA'].includes(observation)) {
      if (!incident) {
        incident = {
          id: randomUUID(),
          runtime,
          signal: observation,
          openedAt: now,
          acknowledgedAt: null,
          silentUntil: null,
        };
        record('OPENED');
      } else if (incident.signal !== observation) {
        incident.signal = observation;
        incident.acknowledgedAt = null;
        record('SIGNAL_CHANGED', !(incident.silentUntil > now));
      }
    }
    if (incident?.silentUntil && incident.silentUntil <= now) {
      incident.silentUntil = null;
      record('SILENCE_ENDED');
    }
    if (acknowledge !== undefined) {
      requireThat(uuid(acknowledge) && incident?.id === acknowledge, 'INCIDENT_CHANGED');
      if (!incident.acknowledgedAt) {
        incident.acknowledgedAt = now;
        record('ACKNOWLEDGED', false);
      }
    }
    if (silence !== undefined) {
      requireThat(incident?.id === silence, 'INCIDENT_CHANGED');
      incident.silentUntil = now + silenceSeconds * 1000;
      record('SILENCED', false);
    }
    requireThat(queue.length <= 128, 'NOTIFICATION_BACKLOG_FULL');
    save(observation, { incident, asOf: now, queue, history: history.slice(-64) });
    return {
      ruleId,
      signal: observation,
      incident,
      backlog: queue.length,
      delivery: queue[0] ?? null,
      history: state.history,
    };
  } finally {
    db.close();
  }
}

if (import.meta.main) {
  try {
    const [directory, baseUrl] = process.argv.slice(2);
    requireThat(directory && baseUrl && process.argv.length === 4, 'INVALID_INPUT');
    const { tenantId, token, ...rule } = await stdinJob();
    const result = await pollAlert(
      {
        tenantId,
        baseUrl,
        tokenProvider: {
          async getToken() {
            return token;
          },
        },
      },
      { ...rule, directory },
    );
    console.log(JSON.stringify(result));
    if (result.backlog) process.exitCode = 2;
  } catch (e) {
    console.error(e instanceof JobError ? e.message : 'POLL_UNAVAILABLE');
    process.exitCode = 1;
  }
}
