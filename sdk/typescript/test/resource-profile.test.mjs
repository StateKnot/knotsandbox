import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';
import { allocatedIntervals, estimateInterval, metricProfile } from '../dist/index.js';

const project = randomUUID();
const row = {
  reservation_id: randomUUID(),
  quota_account_id: randomUUID(),
  operation_id: randomUUID(),
  resource_id: randomUUID(),
  purpose: 'ORDINARY_COMPUTE',
  dimension: 'CPU_MILLIS',
  unit: 'MILLICORES',
  account_scope: 'PROJECT',
  account_project_id: project,
  amount: '1500',
  history_start: 'CAPTURED',
  generation: '1',
  contract_id: randomUUID(),
  launch_id: randomUUID(),
  cluster_epoch: randomUUID(),
};
const receipts = [
  {
    ...row,
    id: randomUUID(),
    account_version: '9007199254740994',
    previous_status: 'ALLOCATED',
    status: 'RELEASED',
    captured_at: '2026-01-01T01:30:00.123456Z',
  },
  {
    ...row,
    id: randomUUID(),
    account_version: '9007199254740993',
    previous_status: 'PENDING',
    status: 'ALLOCATED',
    captured_at: '2026-01-01T00:00:00.123456Z',
  },
];

test('closed project reservations alone supply exact core, memory and volume hours', () => {
  const mirrored = receipts.map((r) => ({ ...r, account_scope: 'TENANT', account_project_id: null }));
  const profile = allocatedIntervals(project, [...receipts, ...mirrored]);
  assert.equal(profile.length, 1);
  assert.equal(profile[0].hours, '2.250000');
  assert.equal(estimateInterval(profile[0], '0.25'), '0.562500');
  for (const bad of ['', '1e-3', '-1', '0.0000001', ' 5', '99999999999999999999999999'])
    assert.equal(estimateInterval(profile[0], bad), null);
  for (const [dimension, unit, amount, purpose, hours] of [
    ['MEMORY_MIB', 'MIB', '1024', 'ORDINARY_COMPUTE', '1.500000'],
    ['WORKSPACE_GIB', 'GIB', '9007199254740993', 'WORKSPACE_STORAGE', '13510798882111489.500000'],
    ['BACKUP_GIB', 'GIB', '2', 'BACKUP_RETAINED_STORAGE', '3.000000'],
  ]) {
    const [entry] = allocatedIntervals(
      project,
      receipts.map((r) => ({ ...r, dimension, unit, amount, purpose })),
    );
    assert.equal(entry.hours, hours);
    assert.equal(estimateInterval(entry, '1'), hours);
  }
});
test('partial, cross-scope, inverted, conflicting and duplicate reservations stay unknown', () => {
  assert.deepEqual(allocatedIntervals(project, [receipts[0]]), []);
  assert.deepEqual(allocatedIntervals(project, [...receipts, receipts[1]]), []);
  for (const changes of [
    { account_project_id: randomUUID() },
    { operation_id: randomUUID() },
    { amount: '900' },
    { cluster_epoch: randomUUID() },
    { previous_status: 'PENDING' },
    { captured_at: '2026-01-01T00:00:00.123455Z' },
    { account_version: '9007199254740992' },
    { history_start: 'LEGACY_UNBOUND' },
    { unit: 'GIB' },
    { launch_id: null },
  ]) {
    assert.deepEqual(allocatedIntervals(project, [{ ...receipts[0], ...changes }, receipts[1]]), []);
  }
});

const points = [0, 1, 2, 3].map((value, i) => ({
  evaluated_at: new Date(i * 15000).toISOString(),
  observed_at: new Date(i * 15000).toISOString(),
  status: 'FRESH',
  collector_replica: 'a',
  value,
}));
const sample = {
  instance_id: randomUUID(),
  generation: 2,
  cluster_epoch: randomUUID(),
  launch_id: randomUUID(),
  series: {
    source: 'HOST_VM_RUNTIME',
    unit: 'cores',
    metric: 'VM_CPU_CORES',
    points,
    stale_after_seconds: 60,
  },
};
test('sample coverage, gaps, aligned pressure and throughput exclude stale or reused observations', () => {
  const limited = structuredClone(sample);
  limited.series.metric = 'VM_CPU_CAPACITY_CORES';
  limited.series.points.forEach((p) => (p.value = 2));
  const data = structuredClone(sample);
  data.series.points[1].observed_at = points[0].observed_at;
  data.series.points[1].value = 0;
  data.series.points[2].status = 'STALE';
  data.series.points[2].value = null;
  assert.deepEqual(metricProfile(data, limited), {
    total: 4,
    fresh: 3,
    observations: 2,
    peak: 3,
    p95: 3,
    paired: 2,
    peakRatio: 1.5,
  });
  limited.series.points[3].collector_replica = 'b';
  assert.equal(metricProfile(data, limited).peakRatio, 0);
  limited.series.points[0].value = 0;
  assert.equal(metricProfile(data, limited).peakRatio, null);
  assert.equal(metricProfile({ ...sample, generation: 3 }, limited).paired, 0);
  assert.equal(metricProfile({ ...sample, series: { ...sample.series, points: [] } }).peak, null);
  assert.equal(
    metricProfile({ ...sample, series: { ...sample.series, points: [points[0], points[0]] } }).peak,
    null,
  );
});
