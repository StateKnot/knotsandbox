// Actual generated transport -> signed Rust TCP interface -> PostgreSQL.
// Credentials arrive only through stdin; failures expose no request or token.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { advanceSchedule, verifyWindow } from "../../../sdk/typescript/examples/audit-schedule.mjs";
import { advanceAuditArchive } from "../../../sdk/typescript/examples/audit-archive.mjs";
import { createSandboxClient, downloadAuditSegment, AuditExportError } from "../../../sdk/typescript/dist/index.js";
try {
  let input = "";
  for await (const chunk of process.stdin) {
    input += chunk;
    if (Buffer.byteLength(input) > 8192) throw new Error("INPUT_LIMIT");
  }
  const { baseUrl, tenantId, token, phase } = JSON.parse(input);
  assert.ok(["AVAILABLE", "REVOKED"].includes(phase));
  let calls = 0;
  const client = createSandboxClient({
    baseUrl,
    tenantId,
    allowLoopbackHttp: true,
    tokenProvider: { async getToken() { calls++; return token; } },
    requestTimeoutMs: 2000,
    totalTimeoutMs: 4000,
    maxAttempts: 1,
    maxResponseBytes: 65536,
  });
  const get = (cursor) => client.GET("/v1/tenant-audit-records", {
    params: { header: { "X-Tenant-ID": tenantId }, query: { limit: 1, ...(cursor ? { cursor } : {}) } },
  });
  const first = await get();
  if (phase === "REVOKED") {
    assert.equal(first.response.status, 404);
    assert.equal(first.error.code, "RESOURCE_NOT_FOUND");
    assert.equal(calls, 1);
  } else {
    assert.equal(first.response.status, 200);
    assert.equal(first.response.headers.get("cache-control"), "no-store");
    assert.equal(first.data.items.length, 1);
    assert.equal(first.data.items[0].tenant_id, tenantId);
    assert.equal(first.data.items[0].project_id, null);
    assert.ok(!JSON.stringify(first.data).includes("PRIVATE_TENANT_AUDIT_MARKER"));
    assert.ok(first.data.next_cursor);
    const next = await get(first.data.next_cursor);
    assert.equal(next.response.status, 200);
    assert.equal(next.data.cutoff, first.data.cutoff);
    assert.notEqual(next.data.items[0].id, first.data.items[0].id);
    assert.equal(calls, 2);
  }
  const now = Date.now();
  const download = () => downloadAuditSegment(client, {
    scope: "tenant", tenantId, from: new Date(now - 7200000).toISOString(),
    until: new Date(now - 30000).toISOString(),
  });
  let history = [];
  if (phase === "REVOKED") {
    await assert.rejects(download(), error => error instanceof AuditExportError &&
      error.status === 404 && error.code === "RESOURCE_NOT_FOUND");
  } else {
    const { bytes, segment } = await download();
    history = segment.items;
    assert.equal(segment.record_count, 3);
    assert.equal(segment.next, null);
    assert.ok(segment.items.every(row => row.project_id === null && row.action === "test.tenant_history"));
    assert.ok(!Buffer.from(bytes).toString().includes("PRIVATE_TENANT_AUDIT_MARKER"));
  }
  const directory = mkdtempSync(join(tmpdir(), "tenant-audit-"));
  const vault = mkdtempSync(join(tmpdir(), "tenant-audit-vault-"));
  try {
    const job = { directory, jobId: randomUUID(), scope: "tenant",
      from: new Date(now - 7200000).toISOString(), until: new Date(now - 30000).toISOString() };
    const archive = () => advanceAuditArchive({
      baseUrl, tenantId, allowLoopbackHttp: true, tokenProvider: { async getToken() { return token; } },
    }, job);
    if (phase === "REVOKED") {
      await assert.rejects(archive(), error => error instanceof AuditExportError && error.status === 404);
    } else {
      const receipt = await archive();
      assert.equal(receipt.phase, "COMPLETE");
      assert.equal(receipt.added, 3);
      assert.equal(receipt.pages, 1);
      assert.deepEqual(await archive(), receipt);
    }
    const end = Math.floor((now - 300000) / 3600000) * 3600000;
    const schedule = { directory, vault, scheduleId: randomUUID(), scope: "tenant",
      start: new Date(end - 3600000).toISOString(), retentionDays: 90, maxLagSeconds: 900 };
    const tick = () => advanceSchedule({ baseUrl, tenantId, allowLoopbackHttp: true,
      tokenProvider: { async getToken() { return token; } } }, schedule, now);
    if (phase === "REVOKED") {
      await assert.rejects(tick(), error => error instanceof AuditExportError && error.status === 404);
    } else {
      const saved = await tick();
      assert.equal(saved.phase, "CURRENT");
      assert.equal(saved.alarm, false);
      const restored = await verifyWindow(vault, saved.manifest);
      // The earlier ad-hoc scan shared this spool. A full restored window
      // must contain the originals even when no new identities were added.
      assert.equal(saved.added, 0);
      assert.equal(restored.records, history.filter(row => Date.parse(row.occurred_at) >= end - 3600000 &&
        Date.parse(row.occurred_at) < end).length);
      assert.equal(restored.until, new Date(end).toISOString());
      assert.equal((await tick()).manifest, saved.manifest);
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
    rmSync(vault, { recursive: true, force: true });
  }
  process.stdout.write(JSON.stringify({ phase, status: first.response.status, token_provider_calls: calls }));
} catch {
  process.stderr.write("SDK_TENANT_AUDIT_HTTP_FAILED");
  process.exitCode = 1;
}
