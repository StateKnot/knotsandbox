import { ApiFailure, UUID } from "./api.ts";
import type { Schema } from "./api.ts";

type Workspace = Schema["Workspace"];

export function workspaceSnapshot(
  value: Workspace,
  id: string,
  tenant: string,
  project: string,
  etag: string | null,
) {
  const validTime = (time: string | null) =>
    time === null ||
    (typeof time === "string" && Number.isFinite(Date.parse(time)));
  if (
    !value ||
    !UUID.test(id) ||
    value.id !== id ||
    value.tenant_id !== tenant ||
    value.project_id !== project ||
    !UUID.test(project) ||
    !Number.isSafeInteger(value.spec_version) ||
    value.spec_version < 1 ||
    etag !== `"${value.spec_version}"` ||
    ![
      "PENDING",
      "AVAILABLE",
      "IN_USE",
      "DELETING",
      "DELETED",
      "ERROR",
      "UNKNOWN",
    ].includes(value.status) ||
    !(
      value.active_operation_id === null || UUID.test(value.active_operation_id)
    ) ||
    !validTime(value.delete_requested_at) ||
    !validTime(value.deleted_at) ||
    !validTime(value.retention_until) ||
    !validTime(value.automatic_delete_expires_at ?? null)
  )
    throw new ApiFailure("WORKSPACE_SNAPSHOT_MISMATCH");
  return value;
}

// A recovered PATCH must meet the same receipt contract as the first attempt.
export function verifyRetentionReceipt(
  id: string,
  tenant: string,
  project: string | undefined,
  original: string | null,
  body: unknown,
  result: { data: unknown; status: number; etag: string | null },
) {
  const data = result.data as Workspace;
  const w = workspaceSnapshot(data, id, tenant, project ?? "", result.etag);
  const change = body as Schema["WorkspaceRetentionChange"];
  const invalid = new ApiFailure("INVALID_RETENTION_RECEIPT");
  if (
    result.status !== 200 ||
    original !== `"${w.spec_version - 1}"` ||
    w.delete_requested_at ||
    w.deleted_at ||
    w.status === "DELETING" ||
    w.status === "DELETED"
  )
    throw invalid;
  const expiry = w.automatic_delete_expires_at;
  switch (change?.action) {
    case "EXTEND":
      if (
        expiry ||
        !w.retention_until ||
        Date.parse(w.retention_until) !== Date.parse(change.retention_until)
      )
        throw invalid;
      break;
    case "AUTHORIZE_DELETE":
      if (
        change.confirm_workspace_id !== id ||
        !expiry ||
        !w.retention_until ||
        Date.parse(expiry) !== Date.parse(change.authorization_expires_at) ||
        Date.parse(expiry) <= Date.parse(w.retention_until) ||
        Date.parse(expiry) - Date.parse(w.retention_until) > 86400000
      )
        throw invalid;
      break;
    case "REVOKE_DELETE":
      if (expiry !== null) throw invalid;
      break;
    default:
      throw invalid;
  }
}
