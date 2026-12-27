import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import * as sdk from "../dist/index.js";

const row = JSON.parse(readFileSync(new URL("fixtures/tenant-audit-page.json", import.meta.url))).items[0];
const options = { tenantId: row.tenant_id, scope: "tenant", from: row.occurred_at, until: "2026-10-12T00:00:00Z" };
const body = { format: "knotsandbox.audit.v1", tenant_id: row.tenant_id, project_id: null,
  from: options.from, from_id: null, until: options.until, record_count: 1, items: [row], next: null };
const digest = bytes => "sha-256=:" + createHash("sha256").update(bytes).digest("base64") + ":";

function client(bytes, checksum = digest(bytes)) {
  return sdk.createSandboxClient({
    tenantId: row.tenant_id, baseUrl: "https://control.example.test",
    tokenProvider: { async getToken() { return "test"; } },
    fetch: async () => new Response(bytes, { headers: {
      "content-type": "application/json", "content-digest": checksum,
    } }),
  });
}

test("audit downloads verify the original bytes before exposing an archive segment", async () => {
  const text = JSON.stringify(body, null, 2);
  assert.equal(typeof sdk.downloadAuditSegment, "function");
  const result = await sdk.downloadAuditSegment(client(text), options);
  assert.deepEqual(result.segment, body);
  assert.equal(Buffer.from(result.bytes).toString(), text);
  assert.equal(result.contentDigest, digest(text));
  for (const checksum of ["", digest(text + " ")]) {
    await assert.rejects(sdk.downloadAuditSegment(client(text, checksum), options), /AUDIT_DIGEST_MISMATCH/);
  }
});

test("a valid checksum cannot substitute for scope, order or a progressing boundary", async () => {
  const download = (values, args = options) => sdk.downloadAuditSegment(client(JSON.stringify({ ...body, ...values })), args);
  const project = { ...options, scope: "project", projectId: row.id };
  const projectRow = { ...row, project_id: row.id, occurred_at: "2026-10-11T00:00:00.000002Z" };
  const filter = { ...project, from: "2026-10-11T00:00:00.000001Z", fromId: row.request_id };
  const values = { project_id: row.id, items: [projectRow], from: filter.from, from_id: filter.fromId };
  assert.equal((await download(values, filter)).segment.project_id, row.id);
  await assert.rejects(download({}, project), /INVALID_AUDIT_SEGMENT/);
  await assert.rejects(download({ ...values, items: [row] }, filter), /INVALID_AUDIT_SEGMENT/);
  const full = Array.from({ length: 100 }, (_, i) => ({ ...row, id: row.id.slice(0, -4) + i.toString(16).padStart(4, "0") }));
  const next = { from: options.from, from_id: row.id.slice(0, -4) + "0064" };
  assert.deepEqual((await download({ items: full, record_count: 100, next })).segment.next, next);
  for (const changed of [
    { tenant_id: row.request_id }, { until: "2026-10-12T00:00:00.000001Z" },
    { items: [{ ...row, tenant_id: row.request_id }] }, { items: [projectRow] },
    { items: [{ ...row, occurred_at: options.until }] }, { items: [{ ...row, details: { raw: 1 } }] },
    { items: [row, row], record_count: 2 }, { items: full, record_count: 100, next: { ...next, from_id: row.id } },
    { next }, { details: { raw: 1 } }, { record_count: 0 }, { next: undefined },
  ]) {
    await assert.rejects(download(changed), /INVALID_AUDIT_SEGMENT/);
  }
  await assert.rejects(download({}, { ...options, scope: "unknown" }), /INVALID_AUDIT_QUERY/);
});
