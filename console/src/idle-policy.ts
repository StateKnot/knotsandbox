import { ApiFailure, UUID } from "./api.ts";
import type { Schema } from "./api.ts";

const decimal = (v: unknown): v is string =>
  typeof v === "string" &&
  /^[1-9]\d{0,18}$/.test(v) &&
  BigInt(v) <= 9223372036854775807n;
const seconds = (value: unknown, max = 86400) =>
  typeof value === "number" &&
  Number.isInteger(value) &&
  value > 0 &&
  value <= max;
function projectChange(value: Record<string, unknown>) {
  return value.mode === "DISABLED"
    ? !("timeout_seconds" in value)
    : value.mode === "STOP_AFTER_PLATFORM_IDLE" &&
        seconds(value.timeout_seconds, 86399);
}
export function projectPolicy(
  data: Schema["ProjectIdleDefault"],
  id: string,
  etag: string | null,
) {
  if (
    !data ||
    data.project_id !== id ||
    !decimal(data.version) ||
    etag !== `"${data.version}"` ||
    !projectChange(data)
  )
    throw new ApiFailure("INVALID_PROJECT_IDLE_POLICY");
  return data;
}

export function validIdlePut(
  path: string,
  etag: unknown,
  body: unknown,
  settled = false,
) {
  const match = /^\/v1\/(projects|instances)\/([a-f0-9-]+)\/idle-policy$/.exec(
    path,
  );
  if (
    !match ||
    !UUID.test(match[2]!) ||
    typeof etag !== "string" ||
    !/^"[1-9]\d{0,18}"$/.test(etag) ||
    !decimal(etag.slice(1, -1))
  )
    return false;
  if (settled) return body === null;
  if (typeof body !== "object" || !body || Array.isArray(body)) return false;
  const change = body as Record<string, unknown>;
  const size = Object.keys(change).length;
  if (match[1] === "projects")
    return (
      projectChange(change) && size === (change.mode === "DISABLED" ? 1 : 2)
    );
  switch (change.action) {
    case "ENABLE":
    case "ENABLE_DEFAULT":
      return (
        change.confirm_task_vm_stop === true &&
        timestamp(change.delegation_expires_at) &&
        (change.action === "ENABLE"
          ? size === 4 && seconds(change.timeout_seconds)
          : size === 3)
      );
    case "PROTECT":
      return size === 2 && timestamp(change.until);
    case "REVOKE":
    case "PAUSE":
    case "EXEMPT":
      return size === 1;
    default:
      return false;
  }
}

// This validator also runs when an interrupted request is replayed after reload.
export function verifyIdleReceipt(
  path: string,
  original: string,
  body: unknown,
  result: {
    data: unknown;
    status: number;
    etag: string | null;
    instanceEtag: string | null;
  },
) {
  const id = path.split("/")[3]!;
  const version = String(BigInt(original.slice(1, -1)) + 1n);
  const invalid = new ApiFailure("INVALID_IDLE_RECEIPT");
  if (result.status !== 200) throw invalid;
  if (path.split("/")[2] === "instances") {
    const receipt = result.data as Schema["IdlePolicyReceipt"];
    const config = receipt?.configuration;
    if (
      receipt?.instance_id !== id ||
      !timestamp(receipt.idempotency_expires_at) ||
      !configuration(config) ||
      config.version !== version ||
      result.instanceEtag !== `"${version}"`
    )
      throw invalid;
    const change = body as Schema["IdlePolicyChange"];
    switch (change.action) {
      case "ENABLE":
      case "ENABLE_DEFAULT":
        if (
          !config.authorized ||
          !sameTime(
            config.delegation_expires_at,
            change.delegation_expires_at,
          ) ||
          (change.action === "ENABLE"
            ? config.timeout_seconds !== change.timeout_seconds ||
              config.project_default_version !== undefined
            : !config.project_default_version)
        )
          throw invalid;
        return;
      case "PROTECT":
        if (
          !config.authorized ||
          !sameTime(config.protected_until, change.until)
        )
          throw invalid;
        return;
      default:
        if (
          config.mode !==
          ({ PAUSE: "PAUSED", EXEMPT: "EXEMPT", REVOKE: "REVOKED" } as const)[
            change.action
          ]
        )
          throw invalid;
        return;
    }
  }
  const policy = projectPolicy(
    result.data as Schema["ProjectIdleDefault"],
    id,
    result.etag,
  );
  const requested = body as Schema["ProjectIdleChange"];
  if (
    policy.version !== version ||
    policy.mode !== requested.mode ||
    (requested.mode === "STOP_AFTER_PLATFORM_IDLE" &&
      policy.mode === "STOP_AFTER_PLATFORM_IDLE" &&
      policy.timeout_seconds !== requested.timeout_seconds)
  )
    throw invalid;
}

function timestamp(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(
      value,
    ) &&
    Number.isFinite(Date.parse(value))
  );
}
const sameTime = (a: string | null, b: string) =>
  timestamp(a) && timestamp(b) && Date.parse(a) === Date.parse(b);
function configuration(c: Schema["IdleConfiguration"]) {
  if (
    !c ||
    !decimal(c.version) ||
    !decimal(c.generation) ||
    typeof c.authorized !== "boolean" ||
    (c.protected_until !== null && !timestamp(c.protected_until)) ||
    (c.project_default_version !== undefined &&
      !decimal(c.project_default_version))
  )
    return false;
  if (c.mode === "ENABLED")
    return (
      seconds(c.timeout_seconds) &&
      timestamp(c.enabled_at) &&
      timestamp(c.delegation_expires_at) &&
      Date.parse(c.enabled_at) < Date.parse(c.delegation_expires_at) &&
      (c.protected_until === null ||
        Date.parse(c.protected_until) <= Date.parse(c.delegation_expires_at))
    );
  if (c.authorized || c.enabled_at !== null || c.delegation_expires_at !== null)
    return false;
  return c.mode === "PAUSED"
    ? seconds(c.timeout_seconds)
    : (c.mode === "EXEMPT" || c.mode === "REVOKED") &&
        c.timeout_seconds === null &&
        c.project_default_version === undefined;
}
export const idleStates = {
  DISABLED: "未启用计时",
  INACTIVE: "实例未处于运行目标",
  NOT_READY: "等待运行确认",
  ACTIVITY_HELD: "活动中或结果未知",
  NO_IDLE_CLOCK: "缺少可信闲置起点",
  COUNTING: "闲置计时中",
  ELAPSED: "已达到闲置期限",
} satisfies Record<Schema["IdlePolicySnapshot"]["idle_status"], string>;

export function instancePolicy(
  data: Schema["IdlePolicySnapshot"],
  instance: Schema["Instance"],
  etag: string | null,
) {
  const invalid = new ApiFailure("INVALID_INSTANCE_IDLE_POLICY");
  if (
    !data ||
    data.instance_id !== instance.id ||
    !Number.isSafeInteger(instance.spec_version) ||
    !Number.isSafeInteger(instance.runtime_generation) ||
    instance.spec_version < 1 ||
    instance.runtime_generation < 1 ||
    etag !== `"${instance.spec_version}"` ||
    !sameTime(data.compute_lease_expires_at, instance.compute_lease_expires_at)
  )
    throw new ApiFailure("IDLE_SNAPSHOT_MISMATCH");
  const {
    configuration: c,
    creation_default: d,
    idle_timeout_seconds: timeout,
    idle_deadline: deadline,
    idle_status: status,
  } = data;
  if (
    !timestamp(data.evaluated_at) ||
    !Object.hasOwn(idleStates, status) ||
    ![null, "LEASE_EXPIRED", "IDLE"].includes(data.due_stop_reason) ||
    [data.last_activity_at, data.idle_since, deadline].some(
      (v) => v !== null && !timestamp(v),
    ) ||
    (timeout !== null && !decimal(timeout)) ||
    (timeout === null) !== (status === "DISABLED") ||
    (deadline !== null) !== ["ELAPSED", "COUNTING"].includes(status)
  )
    throw invalid;
  if (
    d !== undefined &&
    (!d ||
      !decimal(d.project_version) ||
      (d.workload_profile === "TASK"
        ? d.timeout_seconds !== null && !seconds(d.timeout_seconds, 86399)
        : d.workload_profile !== "PERSISTENT_SERVICE" ||
          d.timeout_seconds !== null))
  )
    throw invalid;
  if (d?.workload_profile === "PERSISTENT_SERVICE" && timeout !== null)
    throw invalid;
  if (c !== undefined) {
    if (
      !configuration(c) ||
      BigInt(c.version) > BigInt(instance.spec_version) ||
      BigInt(c.generation) > BigInt(instance.runtime_generation) ||
      (c.project_default_version !== undefined &&
        (c.project_default_version !== d?.project_version ||
          c.timeout_seconds !== d.timeout_seconds)) ||
      (c.authorized
        ? c.generation !== String(instance.runtime_generation) ||
          timeout !== String(c.timeout_seconds) ||
          Date.parse(c.delegation_expires_at!) <=
            Date.parse(data.evaluated_at) ||
          Date.parse(c.delegation_expires_at!) >
            Date.parse(data.compute_lease_expires_at)
        : timeout !== null)
    )
      throw invalid;
  }
  return data;
}
