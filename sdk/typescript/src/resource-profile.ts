import type { components } from './schema.js';
type Receipt = components['schemas']['QuotaResourceReceipt'];
type Sample = components['schemas']['InstanceMetricResult'];

// Only comparable, closed allocations. Account snapshots and pending holds
// are not usage. Keep monetary arithmetic exact until rounding for display.
const dimensions = {
  CPU_MILLIS: ['ORDINARY_COMPUTE', 'MILLICORES', 1000n],
  MEMORY_MIB: ['ORDINARY_COMPUTE', 'MIB', 1024n],
  WORKSPACE_GIB: ['WORKSPACE_STORAGE', 'GIB', 1n],
  BACKUP_GIB: ['BACKUP_RETAINED_STORAGE', 'GIB', 1n],
} as const;
type Dimension = keyof typeof dimensions;
export interface AllocationInterval {
  reservationId: string;
  dimension: Dimension;
  start: string;
  end: string;
  hours: string;
  amountMicros: bigint;
}

function microseconds(iso: string) {
  const match = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(\d{1,6}))?(?:Z|[+-]\d\d:\d\d)$/.exec(iso);
  const ms = Date.parse(iso);
  if (!match || !Number.isSafeInteger(ms)) return null;
  return BigInt(ms) * 1000n + BigInt((match[1] ?? '').padEnd(6, '0').slice(3));
}

const natural = (s: string) =>
  typeof s === 'string' && /^[1-9]\d{0,18}$/.test(s) && BigInt(s) <= 9223372036854775807n;
export function allocatedIntervals(projectId: string, receipts: Receipt[]): AllocationInterval[] {
  const groups = new Map<string, Receipt[]>();
  for (const r of receipts) {
    if (r.account_scope !== 'PROJECT' || r.account_project_id !== projectId) continue;
    const group = groups.get(r.reservation_id) ?? [];
    group.push(r);
    groups.set(r.reservation_id, group);
  }
  const result: AllocationInterval[] = [];
  const binding: (keyof Receipt)[] = [
    'quota_account_id',
    'operation_id',
    'resource_id',
    'purpose',
    'dimension',
    'unit',
    'amount',
    'history_start',
    'contract_id',
    'generation',
    'launch_id',
    'cluster_epoch',
  ];
  for (const [reservationId, group] of groups) {
    const a = group.find((r) => r.status === 'ALLOCATED');
    const b = group.find((r) => r.status === 'RELEASED');
    if (
      !a ||
      !b ||
      a.id === b.id ||
      a.previous_status !== 'PENDING' ||
      b.previous_status !== 'ALLOCATED' ||
      a.history_start !== 'CAPTURED' ||
      new Set(group.map((r) => r.status)).size !== group.length ||
      !Object.hasOwn(dimensions, a.dimension) ||
      !natural(a.amount) ||
      !natural(a.account_version) ||
      !natural(b.account_version) ||
      BigInt(a.account_version) >= BigInt(b.account_version) ||
      group.some((r) => binding.some((k) => a[k] !== r[k]))
    )
      continue;
    const dimension = a.dimension as Dimension;
    const [purpose, unit] = dimensions[dimension];
    if (
      a.purpose !== purpose ||
      a.unit !== unit ||
      (purpose === 'ORDINARY_COMPUTE' &&
        (!a.launch_id || !a.cluster_epoch || !a.contract_id || !a.generation))
    )
      continue;
    const start = microseconds(a.captured_at),
      end = microseconds(b.captured_at);
    if (start === null || end === null || end < start) continue;
    const entry = {
      reservationId,
      dimension,
      start: a.captured_at,
      end: b.captured_at,
      amountMicros: (end - start) * BigInt(a.amount),
      hours: '',
    };
    entry.hours = estimateInterval(entry, '1')!;
    result.push(entry);
  }
  return result;
}

/** Positive or zero unit price in one caller-chosen currency. No exchange rate or provider bill. */
export function estimateInterval(entry: AllocationInterval, rate: string): string | null {
  if (typeof rate !== 'string' || !/^(0|[1-9]\d{0,8})(\.\d{1,6})?$/.test(rate)) return null;
  const [whole, fraction = ''] = rate.split('.');
  const price = BigInt(whole + fraction.padEnd(6, '0'));
  const denominator = 3600000000n * dimensions[entry.dimension][2];
  const cost = (entry.amountMicros * price + denominator / 2n) / denominator;
  return String(cost / 1000000n) + '.' + String(cost % 1000000n).padStart(6, '0');
}

// A grid position can reuse a sample after a scrape gap. Show coverage on
// the evaluation grid, but never weight one observation multiple times.
function observations(sample: Sample) {
  const values = new Map<number, { replica: string; value: number }>();
  const invalid = { fresh: 0, values: new Map<number, { replica: string; value: number }>() };
  if (sample.series.source !== 'HOST_VM_RUNTIME' || sample.series.stale_after_seconds !== 60) return invalid;
  let fresh = 0,
    previous = -Infinity;
  for (const p of sample.series.points) {
    const at = Date.parse(p.evaluated_at);
    if (!Number.isFinite(at) || at <= previous) return invalid;
    previous = at;
    if (
      p.status !== 'FRESH' ||
      !p.observed_at ||
      !p.collector_replica ||
      p.value === null ||
      !Number.isFinite(p.value) ||
      p.value < 0
    )
      continue;
    const observed = Date.parse(p.observed_at);
    if (!Number.isFinite(observed) || observed > at || at - observed > 60000) continue;
    fresh++;
    const old = values.get(observed);
    if (old && old.value !== p.value) return invalid;
    if (!old) values.set(observed, { replica: p.collector_replica, value: p.value });
  }
  return { fresh, values };
}

export function metricProfile(sample: Sample, capacity?: Sample) {
  const { fresh, values } = observations(sample);
  const sorted = Array.from(values.values(), (p) => p.value).sort((a, b) => a - b);
  const metric = sample.series.metric;
  let paired = 0,
    peakRatio: number | null = null;
  if (
    capacity &&
    capacity.instance_id === sample.instance_id &&
    capacity.generation === sample.generation &&
    capacity.cluster_epoch === sample.cluster_epoch &&
    capacity.launch_id === sample.launch_id &&
    capacity.series.unit === sample.series.unit &&
    ((metric === 'VM_CPU_CORES' &&
      capacity.series.metric === 'VM_CPU_CAPACITY_CORES' &&
      sample.series.unit === 'cores') ||
      (metric === 'VM_MEMORY_BYTES' &&
        capacity.series.metric === 'VM_MEMORY_CAPACITY_BYTES' &&
        sample.series.unit === 'bytes'))
  ) {
    for (const [time, bound] of observations(capacity).values) {
      const usage = values.get(time);
      if (!usage || usage.replica !== bound.replica || bound.value <= 0) continue;
      const ratio = usage.value / bound.value;
      if (!Number.isFinite(ratio)) continue;
      paired++;
      peakRatio = Math.max(peakRatio ?? 0, ratio);
    }
  }
  return {
    total: sample.series.points.length,
    fresh,
    observations: values.size,
    peak: sorted.at(-1) ?? null,
    p95: sorted[Math.ceil(sorted.length * 0.95) - 1] ?? null,
    paired,
    peakRatio,
  };
}

/** Evaluate the last three 15-second grid positions. Gaps are never recovery. */
export function metricSignal(sample: Sample, threshold: number) {
  if (!Number.isFinite(threshold) || threshold <= 0) throw new Error('INVALID_THRESHOLD');
  const points = sample.series.points.slice(-3);
  const first = Date.parse(points[0]?.evaluated_at ?? '');
  if (points.length !== 3 || !points.every((p, i) => Date.parse(p.evaluated_at) === first + i * 15000))
    return 'INDETERMINATE';
  if (points.every((p) => (p.status === 'STALE' || p.status === 'MISSING') && p.value === null))
    return 'NO_DATA';
  const { values } = observations({ ...sample, series: { ...sample.series, points } });
  if (values.size !== 3) return 'INDETERMINATE';
  const numbers = Array.from(values.values(), (v) => v.value);
  if (numbers.every((value) => value >= threshold)) return 'FIRING';
  if (numbers.every((value) => value < threshold)) return 'NORMAL';
  return 'INDETERMINATE';
}
