import { ApiFailure, UUID } from "./api.ts";
import type { Schema } from "./api.ts";
export const tagPath = /^\/v1\/instances\/([a-f0-9-]{36})\/tags$/;
export function validTags(tags: unknown): tags is string[] {
  return (
    Array.isArray(tags) &&
    tags.length <= 16 &&
    new Set(tags).size === tags.length &&
    tags.every(
      (t) => typeof t === "string" && /^[a-z0-9][a-z0-9_-]{0,31}$/.test(t),
    )
  );
}
export function validTagPut(
  path: string,
  etag: unknown,
  body: unknown,
  project: unknown,
  settled = false,
) {
  const id = tagPath.exec(path)?.[1];
  if (
    !id ||
    !UUID.test(id) ||
    typeof project !== "string" ||
    !UUID.test(project) ||
    typeof etag !== "string" ||
    !/^"[1-9]\d{0,18}"$/.test(etag) ||
    BigInt(etag.slice(1, -1)) >= 9223372036854775807n
  )
    return false;
  return settled
    ? body === null
    : typeof body === "object" &&
        body !== null &&
        Object.keys(body).length === 1 &&
        "tags" in body &&
        validTags(body.tags);
}
export function verifyTagReceipt(
  id: string,
  tenant: string,
  project: string | undefined,
  etag: string,
  body: unknown,
  result: { status: number; data: unknown; etag: string | null },
) {
  const receipt = result.data as Schema["InstanceTagReceipt"];
  const next = String(BigInt(etag.slice(1, -1)) + 1n);
  if (
    result.status !== 200 ||
    result.etag !== `"${next}"` ||
    !project ||
    receipt?.tenant_id !== tenant ||
    receipt.project_id !== project ||
    receipt.instance_id !== id ||
    receipt.tag_set?.version !== next ||
    !validTags(receipt.tag_set.tags) ||
    JSON.stringify(receipt.tag_set.tags) !==
      JSON.stringify(
        [...(body as Schema["ReplaceInstanceTags"]).tags].sort(),
      ) ||
    !Number.isFinite(Date.parse(receipt.idempotency_expires_at))
  )
    throw new ApiFailure("INVALID_TAG_RECEIPT");
}
