import assert from "node:assert/strict";
import { createSandboxClient } from "../../../sdk/typescript/dist/index.js";

try {
  let input = "";
  for await (const chunk of process.stdin) {
    input += chunk;
    if (Buffer.byteLength(input) > 8192) throw new Error("INPUT_LIMIT");
  }
  const { token, baseUrl, tenantId, project } = JSON.parse(input);
  const client = createSandboxClient({
    baseUrl, tenantId, allowLoopbackHttp: true,
    tokenProvider: { async getToken() { return token; } },
    maxAttempts: 1, requestTimeoutMs: 2000, totalTimeoutMs: 4000,
  });
  const header = { "X-Tenant-ID": tenantId };
  const exact = (name) => ({ params: { header, query: { project_id: project, name, version: "1" } } });
  const templates = await client.GET("/v1/templates", exact("integration-template"));
  const profiles = await client.GET("/v1/security-profiles", exact("integration-policy"));
  for (const page of [templates, profiles]) {
    assert.equal(page.response.status, 200);
    assert.equal(page.data.tenant_id, tenantId);
    assert.equal(page.data.project_id, project);
    assert.equal(page.data.next_cursor, null);
    assert.equal(page.data.items.length, 1);
  }
  const template = templates.data.items[0].template_version_id;
  const profile = profiles.data.items[0].security_profile_id;
  const create = () => client.POST("/v1/instances", {
    params: { header: { ...header, "Idempotency-Key": "catalog-integration-create" } },
    body: {
      project_id: project, name: "selected-from-catalog",
      template_version_id: template, security_profile_id: profile,
      flavor: "cpu1-mem2", workspace: { size_gib: 20 }, ttl_seconds: 600,
    },
  });
  const first = await create();
  assert.equal(first.response.status, 202);
  assert.equal(first.data.resource.template_version_id, template);
  assert.equal(first.data.resource.security_policy_version_id, profile);
  const replay = await create();
  assert.equal(replay.response.status, 202);
  assert.equal(replay.data.resource.id, first.data.resource.id);
  assert.equal(replay.data.operation.id, first.data.operation.id);
  process.stdout.write(JSON.stringify({ template, profile }));
} catch {
  process.exitCode = 1;
}
