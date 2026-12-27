// Real SDK, signed loopback HTTP and a disposable PostgreSQL database.
// Never put tokens, request objects or response bodies in test diagnostics.
import assert from "node:assert/strict";
import { createSandboxClient } from "../../sdk/typescript/dist/index.js";

let step = "input";
try {
  let input = "";
  for await (const chunk of process.stdin) {
    input += chunk;
    assert.ok(Buffer.byteLength(input) <= 16384);
  }
  const { baseUrl, tenantId, project, sibling, target, token, restricted, expires } = JSON.parse(input);
  assert.match(baseUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
  const client = (value) => createSandboxClient({
    baseUrl, tenantId, allowLoopbackHttp: true,
    tokenProvider: { async getToken() { return value; } },
    requestTimeoutMs: 2000, totalTimeoutMs: 4000, maxAttempts: 1, maxResponseBytes: 65536,
  });
  const manager = client(token);
  const readWrite = client(restricted);
  const route = "/v1/projects/{id}/grants";
  const item = "/v1/projects/{id}/grants/{grant_id}";
  const header = { "X-Tenant-ID": tenantId };
  const create = (api, id, key) => api.POST(route, {
    params: { path: { id }, header: { ...header, "Idempotency-Key": key } },
    body: { principal_id: target, action: "sessions:create", expires_at: expires },
  });
  step = "missing_action_scope";
  const denied = await create(readWrite, project, "missing-action");
  assert.equal(denied.response.status, 403);
  assert.equal(denied.error.code, "INSUFFICIENT_SCOPE");
  step = "sibling_project";
  const wrong = await create(manager, sibling, "sibling-action");
  assert.equal(wrong.response.status, 403);
  assert.equal(wrong.error.code, "DELEGATION_DENIED");
  step = "create";
  const created = await create(manager, project, "bounded-terminal");
  assert.equal(created.response.status, 201);
  const grant = created.data.resource;
  assert.equal(grant.action, "sessions:create");
  assert.equal(grant.principal_id, target);
  assert.equal(grant.project_id, project);
  assert.equal(Date.parse(grant.expires_at), Date.parse(expires));
  assert.equal(created.response.headers.get("etag"), '"1"');
  step = "idempotency";
  assert.equal((await create(manager, project, "bounded-terminal")).data.resource.id, grant.id);
  assert.equal((await create(readWrite, project, "bounded-terminal")).response.status, 403);
  const path = { id: project, grant_id: grant.id };
  const params = (key, version) => ({
    path, header: { ...header, "Idempotency-Key": key, "If-Match": '"' + version + '"' },
  });
  step = "no_implicit_stop";
  const list = await manager.GET(route, { params: { path: { id: project }, header, query: { limit: 100 } } });
  assert.equal(list.response.status, 200);
  assert.equal(list.data.next_cursor, null);
  assert.deepEqual(list.data.items.filter(g => g.principal_id === target).map(g => g.action), ["sessions:create"]);
  const foreign = await manager.GET(item, { params: { header, path: { ...path, id: sibling } } });
  assert.equal(foreign.response.status, 404);
  step = "disable";
  const patch = (api, key, version, enabled) => api.PATCH(item, {
    params: params(key, version), body: { enabled, expires_at: expires },
  });
  const disabled = await patch(manager, "disable-terminal", 1, false);
  assert.equal(disabled.data.resource.enabled, false);
  assert.equal(disabled.response.headers.get("etag"), '"2"');
  step = "restore";
  assert.equal((await patch(readWrite, "restricted-enable", 2, true)).response.status, 403);
  const enabled = await patch(manager, "enable-terminal", 2, true);
  assert.equal(enabled.data.resource.enabled, true);
  assert.equal(enabled.response.headers.get("etag"), '"3"');
  step = "revoke";
  assert.equal((await manager.DELETE(item, { params: params("stale-terminal", 2) })).response.status, 412);
  const revoked = await manager.DELETE(item, { params: params("revoke-terminal", 3) });
  assert.equal(revoked.data.resource.enabled, false);
  assert.ok(revoked.data.resource.revoked_at);
  assert.equal(revoked.response.headers.get("etag"), '"4"');
  step = "replay_cannot_restore";
  assert.equal((await create(manager, project, "bounded-terminal")).data.resource.id, grant.id);
  const latest = await manager.GET(item, { params: { path, header } });
  assert.equal(latest.data.enabled, false);
  assert.equal(latest.data.version, 4);
  process.stdout.write("TERMINAL_GRANT_REVOKED_V4");
} catch {
  process.stderr.write("GRANT_SDK_FAILED_" + step);
  process.exitCode = 1;
}
