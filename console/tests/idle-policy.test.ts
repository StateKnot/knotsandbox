import assert from "node:assert/strict";
import test from "node:test";
import { BrowserApi } from "../src/api.ts";
import { IntentJournal } from "../src/journal.ts";
import { instance, project, session } from "./browser-fixtures.ts";

const path = `/v1/instances/${instance}/idle-policy`;
const change = {
  action: "ENABLE_DEFAULT",
  delegation_expires_at: "2030-01-01T01:00:00.000Z",
  confirm_task_vm_stop: true,
};
const receipt = {
  instance_id: instance,
  idempotency_expires_at: "2030-01-08T00:00:00Z",
  configuration: {
    version: "8",
    generation: "2",
    mode: "ENABLED",
    timeout_seconds: 90,
    authorized: true,
    enabled_at: "2030-01-01T00:00:00Z",
    delegation_expires_at: "2030-01-01T01:00:00Z",
    protected_until: null,
    project_default_version: "3",
  },
};
function fixture() {
  let value: string | null = null;
  const storage = {
    getItem: () => value,
    setItem: (_key: string, v: string) => {
      value = v;
    },
  };
  const journal = () => new IntentJournal(storage, (work) => work());
  const calls: Request[] = [];
  let response: Response | undefined;
  const api = new BrowserApi(
    "https://console.example",
    () => {},
    async (request) => {
      calls.push(request as Request);
      if (!response) throw Error("disconnected");
      return response;
    },
  );
  api.setSession(session);
  return {
    journal,
    api,
    calls,
    respond: (body: unknown, etag: string | null = '"8"', status = 200) => {
      response = Response.json(body, {
        status,
        headers: { etag: '"8"', ...(etag ? { "x-instance-etag": etag } : {}) },
      });
    },
  };
}
test("idle PUT journal rejects arbitrary routes, incomplete stop consent and mixed actions before persistence", async () => {
  const { journal } = fixture();
  for (const [url, body, etag] of [
    [path, change, null],
    [path, change, '"01"'],
    [path, { ...change, confirm_task_vm_stop: false }, '"7"'],
    [path, { ...change, timeout_seconds: 10 }, '"7"'],
    [path, { action: "ENABLE", timeout_seconds: 1 }, '"7"'],
    [path, { action: "PROTECT", until: "tomorrow" }, '"7"'],
    [path, { action: "PAUSE", until: change.delegation_expires_at }, '"7"'],
    [path.replace("idle-policy", "actions/stop"), change, '"7"'],
    [path.replace(instance, "bad"), change, '"7"'],
    [`/v1/projects/${project}/idle-policy`, change, '"7"'],
    [
      `/v1/projects/${project}/idle-policy`,
      { mode: "DISABLED", timeout_seconds: 5 },
      '"7"',
    ],
  ] as const)
    await assert.rejects(journal().create(session, url, body, etag, "PUT"), {
      code: "INVALID_INTENT",
    });
  assert.deepEqual(journal().list(session), []);
});
test("lost reply, malformed receipts and explicit reload retries keep one actor, body, original version and key", async () => {
  const { journal, api, calls, respond } = fixture();
  const { key } = await journal().create(session, path, change, '"7"', "PUT");
  const attempt = () => journal().execute(api, session, key);
  await assert.rejects(attempt());
  await assert.rejects(
    journal().create(session, path, { action: "REVOKE" }, '"8"', "PUT"),
    { code: "RECONCILE_ORIGINAL_REQUEST_FIRST" },
  );
  await assert.rejects(
    journal().execute(api, { ...session, principal_id: project }, key),
    { code: "INTENT_SCOPE_REJECTED" },
  );
  assert.equal(calls.length, 1);
  for (const [body, etag, status] of [
    [receipt, null, 200],
    [receipt, '"9"', 200],
    [receipt, '"8"', 202],
    [{ ...receipt, instance_id: project }, '"8"', 200],
    [
      { ...receipt, configuration: { ...receipt.configuration, version: "9" } },
      '"8"',
      200,
    ],
    [
      {
        ...receipt,
        configuration: { ...receipt.configuration, authorized: false },
      },
      '"8"',
      200,
    ],
    [
      {
        ...receipt,
        configuration: {
          ...receipt.configuration,
          project_default_version: undefined,
        },
      },
      '"8"',
      200,
    ],
    [
      {
        ...receipt,
        configuration: {
          ...receipt.configuration,
          delegation_expires_at: "2030-01-01T02:00:00Z",
        },
      },
      '"8"',
      200,
    ],
  ] as const) {
    respond(body, etag, status);
    await assert.rejects(attempt(), { code: "INVALID_IDLE_RECEIPT" });
    assert.equal(journal().list(session)[0]?.state, "UNKNOWN");
  }
  respond(receipt);
  await attempt();
  assert.equal(journal().list(session)[0]?.state, "ACCEPTED");
  assert.equal(journal().list(session)[0]?.body, null);
  for (const request of calls) {
    assert.equal(request.method, "PUT");
    assert.equal(request.headers.get("if-match"), '"7"');
    assert.equal(request.headers.get("idempotency-key"), key);
    assert.deepEqual(await request.json(), change);
  }
});
