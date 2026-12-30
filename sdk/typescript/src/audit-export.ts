import type { SandboxClient, components } from "./index.js";

type Segment = components["schemas"]["ProjectAuditExport"] | components["schemas"]["TenantAuditExport"];
export type AuditExportRequest = {
  tenantId: string;
  from: string;
  until: string;
  fromId?: string;
  signal?: AbortSignal;
} & ({ scope: "tenant"; projectId?: never } | { scope: "project"; projectId: string });

export class AuditExportError extends Error {
  constructor(public readonly status: number, public readonly code: string) {
    super(code);
    this.name = "AuditExportError";
  }
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isId = (value: unknown): value is string => typeof value === "string" && uuid.test(value);
const zero = "00000000-0000-0000-0000-000000000000";

// PostgreSQL orders by microseconds. Date alone would merge distinct row keys.
function key(time: string, id: string): string {
  if (typeof time !== "string") throw new Error();
  const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?Z$/.exec(time);
  if (!match || !isId(id)) throw new Error();
  const second = match[1]!;
  if (new Date(second + "Z").toISOString().slice(0, 19) !== second) throw new Error();
  return second + "." + (match[2] ?? "").padEnd(6, "0") + id.toLowerCase();
}

const recordFields = new Set([
  "id", "tenant_id", "project_id", "actor_principal_id", "request_id", "operation_id",
  "resource_id", "action", "outcome", "occurred_at", "runtime_approval",
]);
const approvalFields = new Set([
  "template_version_id", "security_policy_version_id", "template_version",
  "security_policy_version", "image_digest", "runner_version",
]);

function validate(segment: Segment, request: AuditExportRequest, start: string, end: string) {
  const tenant = request.tenantId.toLowerCase();
  const project = request.scope === "project" ? request.projectId.toLowerCase() : null;
  if (Object.keys(segment).length !== 9 || segment.format !== "knotsandbox.audit.v1" || segment.tenant_id !== tenant ||
      segment.project_id !== project || segment.from_id !== (request.fromId?.toLowerCase() ?? null) ||
      key(segment.from, segment.from_id ?? zero) !== start || key(segment.until, zero) !== end ||
      !Array.isArray(segment.items) || segment.items.length !== segment.record_count ||
      segment.items.length > 100) throw new Error();
  let last = "";
  for (const row of segment.items) {
    const current = key(row.occurred_at, row.id);
    if (row.tenant_id !== tenant || row.project_id !== project || current < start ||
        current >= end || current <= last || Object.keys(row).some(k => !recordFields.has(k)) ||
        !isId(row.request_id) || ![row.actor_principal_id, row.resource_id, row.operation_id].every(v => v === null || isId(v)) ||
        !row.action || typeof row.action !== "string" ||
        !["ACCEPTED", "DENIED", "SUCCEEDED", "FAILED", "UNKNOWN"].includes(row.outcome)) throw new Error();
    if ("runtime_approval" in row) {
      const approval = row.runtime_approval;
      if (!project || !approval || Object.keys(approval).some(k => !approvalFields.has(k)) ||
          !isId(approval.template_version_id) || !isId(approval.security_policy_version_id) ||
          ![approval.template_version, approval.security_policy_version].every(v => Number.isSafeInteger(v) && v > 0) ||
          !/^sha256:[a-f0-9]{64}$/.test(approval.image_digest) ||
          typeof approval.runner_version !== "string" || !approval.runner_version) throw new Error();
    }
    last = current;
  }
  if (segment.next !== null) {
    const boundary = key(segment.next.from, segment.next.from_id);
    if (segment.record_count !== 100 || boundary <= last || boundary >= end ||
        Object.keys(segment.next).length !== 2) throw new Error();
  }
}

function bounds(request: AuditExportRequest) {
  const { tenantId, from, until, fromId } = request;
  let start: string, end: string;
  try {
    start = key(from, fromId === undefined ? zero : fromId);
    end = key(until, zero);
    if (!isId(tenantId) || start >= end ||
        (request.scope === "project" ? !isId(request.projectId) :
          request.scope !== "tenant" || request.projectId !== undefined)) throw new Error();
  } catch {
    throw new Error("INVALID_AUDIT_QUERY");
  }
  return { start, end };
}

/** Retrieve one verified segment. Persist its original bytes before advancing to next. */
export async function downloadAuditSegment(client: SandboxClient, request: AuditExportRequest) {
  request = { ...request };
  bounds(request);
  const { tenantId, from, until, fromId, signal } = request;
  const header = { "X-Tenant-ID": tenantId };
  const query = { from, until, ...(fromId !== undefined ? { from_id: fromId } : {}) };
  const options = { parseAs: "arrayBuffer" as const, ...(signal ? { signal } : {}) };
  const result = request.scope === "project"
    ? await client.GET("/v1/audit-records/export", {
      ...options, params: { header, query: { ...query, project_id: request.projectId } },
    })
    : await client.GET("/v1/tenant-audit-records/export", { ...options, params: { header, query } });
  if (result.response.status !== 200 || !result.data) {
    throw new AuditExportError(result.response.status, result.error?.code ?? "AUDIT_DOWNLOAD_FAILED");
  }
  return verifyAuditSegment(request, new Uint8Array(result.data), result.response.headers.get("content-digest"));
}

/** Offline recovery must check the same scope, cursor, shape and digest as a network read. */
export async function verifyAuditSegment(request: AuditExportRequest, input: Uint8Array, expectedDigest: string | null) {
  request = { ...request };
  const { start, end } = bounds(request);
  const bytes = new Uint8Array(input);
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  const contentDigest = "sha-256=:" + btoa(String.fromCharCode(...new Uint8Array(hash))) + ":";
  if (expectedDigest !== contentDigest) {
    throw new Error("AUDIT_DIGEST_MISMATCH");
  }
  let segment: Segment;
  try {
    segment = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    validate(segment, request, start, end);
  } catch {
    throw new Error("INVALID_AUDIT_SEGMENT");
  }
  return { bytes, contentDigest, segment };
}
