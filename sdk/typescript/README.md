# TypeScript microservice client

Node.js 22+ ESM client for the implemented OpenAPI contract. Request/response types are generated from `openapi/sandbox-api.yaml`; the transport adds bounded retries, token refresh, tenant binding and operation polling. This is a service-to-service client. Browser sign-in and BFF sessions use separate flows.

```sh
cd sdk/typescript
npm ci --ignore-scripts
npm run generate
npm test
```

`dist` contains the ESM implementation and declarations after building. The package is private until the full release gates pass. API additions require regenerating `src/schema.d.ts` and checking the diff.

## Selecting immutable versions

Use the [creation catalogs](../../docs/capabilities.md#instance-creation-catalogs)
with both `capabilities:read` and `instances:create`. Pass version numbers as
decimal strings so the client preserves every digit. This example requires a
reviewed digest as well as the configured name and version.

```ts
import type { SandboxClient } from "@sandbox-platform/client";

export async function selectVersions(
  client: SandboxClient, tenantId: string, projectId: string,
  template: { name: string; version: string; digest: string },
  policy: { name: string; version: string },
) {
  const exact = (name: string, version: string) => ({
    params: { header: { "X-Tenant-ID": tenantId }, query: { project_id: projectId, name, version } },
  });
  const images = await client.GET("/v1/templates", exact(template.name, template.version));
  if (images.error) throw new Error(images.error.code);
  const image = images.data?.items[0];
  if (!image || images.data?.items.length !== 1 || images.data.next_cursor !== null ||
      images.data.tenant_id !== tenantId || images.data.project_id !== projectId ||
      image.name !== template.name || image.version !== template.version ||
      image.image_digest !== template.digest) throw new Error("TEMPLATE_UNAVAILABLE");

  const profiles = await client.GET("/v1/security-profiles", exact(policy.name, policy.version));
  if (profiles.error) throw new Error(profiles.error.code);
  const profile = profiles.data?.items[0];
  if (!profile || profiles.data?.items.length !== 1 || profiles.data.next_cursor !== null ||
      profiles.data.tenant_id !== tenantId || profiles.data.project_id !== projectId ||
      profile.name !== policy.name || profile.version !== policy.version)
    throw new Error("SECURITY_PROFILE_UNAVAILABLE");
  return { templateId: image.template_version_id, securityPolicyId: profile.security_profile_id };
}
```

Resolve once for a new job. Persist these two IDs, the exact create body and
the idempotency key before sending the request below. On ambiguous failure,
reuse that stored request even if catalog visibility changed.

## Calling the API

File data uses `uploadFilePart` and `downloadFile` from this package; the ordinary JSON transport rejects file content routes. Upload parts are immutable, at most 1 MiB, and are sent exactly once. A failed or interrupted PUT returns `outcomeUnknown=true`: query the transfer before recovery and never automatically resend bytes. Downloads return at most 100 MiB only after matching the retained transfer version, complete byte length and SHA-256. See [the file API flow](../../docs/file-transfers.md) for admission, staging, commit, quotas and whole-instance timeout behavior.

```ts
import { createSandboxClient, waitOperation } from '@sandbox-platform/client';

const tenantId = config.tenantId;
const client = createSandboxClient({
  baseUrl: config.sandboxApiUrl, // HTTPS; secrets must never be URL parameters.
  tenantId,
  tokenProvider: {
    // Delegate OAuth to your identity library/workload identity integration.
    // Return a raw access token, never an ID token or a "Bearer " prefix.
    // Implement cached access tokens, forceRefresh and the abort signal.
    getToken: ({ forceRefresh, signal }) => identity.getSandboxAccessToken({ forceRefresh, signal }),
  },
});

// Persist this key with the caller's business job BEFORE submitting. Read it
// back when recovering a timeout or restarting the caller; never invent a new
// key to resolve an ambiguous submission or an IDEMPOTENCY_EXPIRED response.
const idempotencyKey = job.sandboxCreateKey;
const receipt = await client.POST('/v1/instances', {
  params: { header: { 'X-Tenant-ID': tenantId, 'Idempotency-Key': idempotencyKey } },
  body: {
    project_id: config.projectId,
    name: job.sandboxName,
    template_version_id: config.templateId,
    security_profile_id: config.securityPolicyId,
    flavor: 'cpu1-mem2',
    workspace: { size_gib: 20 },
    ttl_seconds: 3600,
  },
});
if (receipt.error) {
  // Branch on receipt.error.code and preserve the business job/key.
  throw new Error(receipt.error.code);
}
if (!receipt.data) throw new Error('MISSING_RECEIPT');
await jobs.saveSandboxReceipt(job.id, receipt.data);
const result = await waitOperation(client, tenantId, receipt.data.operation.id, { timeoutMs: 60000 });
// timeout: retain operationId and query again later; do not cancel or recreate.
// terminal: inspect operation.status; FAILED and CANCELLED are not success.
```

For existing-resource mutations provide the exact strong `ETag` returned by the server as `If-Match`. A retry must use the same ETag, body and key as the original attempt. A `412` requires reading current state and making a new business decision; the SDK does not silently change the precondition. `X-Tenant-ID` in a request must equal the client's bound tenant.

For command execution, persist the accepted execution ID as well as the operation ID and use `waitExecution(client, tenantId, executionId)`. It returns `result`, `outcome_unknown`, or `timeout`. An operation can be cancelled while the command's result remains unknown. The execution response's `termination_status`, `slot_held`, and `output_status` stay separate: a successful command can have truncated output and a live VM; a timed-out command can still be awaiting VM termination. The helper never submits another execution or a cancellation.

Automation APIs require normal migration **0039**, dedicated API grants and current caller authorization. `scheduled_tasks`/`event_automation` indicate checked routes; actual dispatch requires the independent `sandbox-automation` worker. After installation, persist an automation run ID and use `waitAutomationRun(client, tenantId, runId)`. `SUBMITTED` means the linked operation was accepted and may still be running. The helper polls the same run with GET only, returns `outcome_unknown` immediately for `UNKNOWN`, and treats a deadline as `timeout`. Neither result schedules another run, changes a policy, cancels work or retries a mutation. `SUCCEEDED`, `FAILED`, `SKIPPED` and `CANCELLED` remain distinct terminal statuses. A revoked `automations:read` grant produces a query error rather than a replacement task.

Read output using the generated `GET /v1/executions/{id}/output` method and a separately granted `executions:output:read` permission:

```ts
const page = await client.GET('/v1/executions/{id}/output', {
  params: {
    path: { id: job.executionId },
    header: { 'X-Tenant-ID': tenantId },
    query: { after_segment: job.lastConsumedSegment ?? -1, limit: 1 },
  },
});
if (page.error) throw new Error(page.error.code);
if (!page.data) throw new Error('MISSING_OUTPUT_PAGE');
// Store consumed segment positions with the caller's job. A segment may be
// delivered again after caller failure; deduplicate before applying side effects.
await jobs.consumeOutputPage(job.id, page.data);
```

Frames contain base64 bytes from an untrusted workload. Segment positions differ from frame sequence numbers and per-stream byte offsets. `has_more: false` on a `PENDING` page means no further segments were committed in that snapshot; it is not end-of-output. `manifest_verified` checks the manifest against the complete index; bytes of segments not on this page have not been downloaded by this request. A verified empty output has `final_segment_sequence: -1`. Do not print raw control bytes to an administrator terminal or inject decoded text as HTML. Pagination does not renew activity or prove that the workload stopped.

## Failure behavior

- HTTPS is required. Explicit `allowLoopbackHttp` supports only literal `127.0.0.1` and `::1` for local integration tests. The configured origin/path is enforced, cookies are removed and redirects are never followed.
- Default per-attempt deadline is 5 seconds, including token acquisition and response-body reading. The whole request has a 20-second budget and at most 4 attempts. Bodies are limited to 64 KiB for requests and 2 MiB for management responses. Cancellation bounds local work; it never proves a remote command stopped.
- Connection failures and `408/429/502/503/504` can retry with the original request. A structured `application/problem+json` response with `retryable: false` is returned immediately, including an output integrity failure. `Retry-After` is honored; a delay beyond the budget returns the response without retrying early. `401` can force a token refresh once. Other `4xx` and `500` are returned without retries.
- HTTP problems follow `openapi-fetch`'s `{ data, error, response }` result. Non-HTTP failures throw `SandboxTransportError` with `code`, `outcomeUnknown` and the original `idempotencyKey`. It does not include tokens, body contents, or identity-provider error details. `outcomeUnknown` means a mutation may have reached the server; reconcile its receipt with the same key.
- `waitOperation` only makes GET requests. A polling deadline returns `{kind:'timeout', operationId, lastObserved}`. Caller abort stops polling. Neither path sends a cancellation or replays an execution.

Pass an OAuth token provider that uses your chosen IdP's supported client authentication (workload identity, certificate, `private_key_jwt`, or managed secret). This SDK does not implement an identity provider or store client secrets. The API independently verifies signatures and product grants for both standalone Keycloak and configured external OIDC.

Unit tests include a real local HTTP redirect, replay after a simulated lost commit response, 401 refresh limits, retry budgets, unchanged preconditions, body/deadline bounds, tenant mismatches, operation/execution polling and unknown outcomes. The Rust `keycloak` integration suite also starts a real HTTP listener and invokes this built client in a separate Node process using real Keycloak and PostgreSQL. It checks refresh after a 401, a lost response after the server commits, duplicate-free replay, renewal, stale ETag rejection, stopping, and polling timeouts without cancellation. Run `npm run build` before that suite. This does not certify a real sandbox VM or a production deployment. Project events use the dedicated `subscribeEvents` async iterator; see [event streaming and recovery](../../docs/event-stream-sdk.md). Execution output has a [separate resumable stream](../../docs/execution-output-stream.md); management buffering must not be reused for a stream. File transfer and terminal sessions remain separate work.

### Inspect idle stopping

Use the instance's project grant `instances:read`. GET reports the current
policy. Polling leaves the activity clock and compute lease unchanged.

```ts
const result = await client.GET('/v1/instances/{id}/idle-policy', {
  params: { header: { 'X-Tenant-ID': tenantId }, path: { id: instanceId } },
});
if (!result.data) throw new Error(`Idle policy lookup failed (${result.response.status})`);
const { idle_status, idle_timeout_seconds, idle_deadline, due_stop_reason } = result.data;
```

The default is `DISABLED` with a null timeout. Configured seconds use decimal
strings. Only `COUNTING` and `ELAPSED` have an effective idle deadline.
An occupied slot, missing activity evidence or pending startup protects against
idle stopping. Compute lease expiry can still trigger `LEASE_EXPIRED` and takes
priority over `IDLE`. The worker rechecks under lock. Use the instance and its
operation for stop progress and the resource ledger for actual quota release.

### Change idle stopping on a task VM

Use migrations through 0051 and apply the current API and worker role scripts before
serving traffic. Upgrade timer workers before enabling the first policy. An old
worker only sees the compute lease on managed instances. Revoke the policies
before a worker downgrade. Do not edit earlier migrations or legacy clock fields.

An idle stop terminates **the whole VM**, including any background jobs started
inside the guest. Only use ENABLE for tasks whose owner has explicitly accepted
that outcome. Declare long-lived workloads as `PERSISTENT_SERVICE` on the
approved template or on CREATE. Either declaration blocks both forms of
idle activation for the lifetime of that instance. The caller needs
`instances:read` and `automations:write`. ENABLE also needs `instances:stop`
and `instances:hard_stop` covering the full delegation. PAUSE, EXEMPT and
PROTECT require `instances:renew` in addition to the two base grants.

```ts
// Save the key, original X-Instance-ETag from GET and body in the job before sending.
const change = await client.PUT('/v1/instances/{id}/idle-policy', {
  params: {
    header: { 'X-Tenant-ID': tenantId, 'If-Match': job.originalInstanceETag,
              'Idempotency-Key': job.idleChangeKey },
    path: { id: instanceId },
  },
  body: job.confirmedIdleChange, // IdlePolicyChange
});
if (!change.data) throw new Error(`Idle change failed (${change.response.status})`);
```

| Action | Additional fields and effects |
| --- | --- |
| ENABLE | Send integer `timeout_seconds` (1–86400), RFC 3339 `delegation_expires_at` and `confirm_task_vm_stop: true`. A full window must fit strictly before expiry, within the current compute lease and 24 hours. Counting starts no earlier than activation. |
| ENABLE_DEFAULT | Omit the timeout. Send the same confirmation and delegation expiry as ENABLE. Use the duration recorded when this task was created. A missing or disabled creation default returns 409. |
| PROTECT | Send RFC 3339 `until`. Protection can only extend, up to delegation expiry. It delays idle stopping without extending compute TTL. |
| PAUSE | Keep the timeout and drop delegated authority. Send a fresh ENABLE to resume. |
| EXEMPT / REVOKE | Remove the timeout and delegation. The returned mode records the choice. Existing protection survives all changes within the generation. |

After a timeout, repeat the same body, key and original ETag. A replay returns
the original receipt for seven days. GET shows the current decision. On 412,
read the latest version before proposing a new change. On 410 reconcile the
expired receipt. A changed launch generation, lost authority or service client
rotation invalidates the delegation. A restored grant needs a fresh ENABLE.
Safe mode suppresses delegated idle stopping. Compute TTL remains independent.

### Resource accounting

Use `getResourceAccounting` for the read-only launch request, trusted Pod configuration and quota receipt
view. It requires current `instances:read`; the helper validates UUIDs and bounded
pagination inputs and preserves decimal strings, including 19-digit account
values. It makes no mutation and never releases quota.

```ts
import { getResourceAccounting } from '@sandbox-platform/client';

const abortController = new AbortController();
// Omit launchId to read the current contract and all associated purposes/history.
const accountingOptions = { limit: 50, signal: abortController.signal };
const first = await getResourceAccounting(client, tenantId, job.instanceId, accountingOptions);
if (first.contract) {
  // Keep these as strings for storage/display; use BigInt for exact arithmetic.
  await jobs.saveRequestedCompute(job.id, {
    launchId: first.contract.launch_id,
    cpuMillis: first.contract.cpu_millis,
    memoryMiB: first.contract.memory_mib,
  });
}
const second = first.receipts.next_cursor === null ? null :
  await getResourceAccounting(client, tenantId, job.instanceId, {
    ...accountingOptions,
    cursor: first.receipts.next_cursor,
  });

// An explicit launchId narrows receipts to ordinary compute bound to that launch.
const launchPage = await getResourceAccounting(client, tenantId, job.instanceId, {
  launchId: job.recordedLaunchId,
  limit: 50,
  signal: abortController.signal,
});
```

Continue a page with the same tenant, identity, instance, launch filter (including
its omission), and limit. Cursors expire after 24 hours and bind the platform
epoch, current generation/launch, selected launch and exact first-page observation ID
or absence. A later COMMIT never changes an earlier page's `NOT_CAPTURED`, even if
its insertion timestamp precedes cutoff. A changed selected launch or filter requires a fresh first
page. `ResourceAccountingQueryError` exposes the HTTP `status` and structured
`problem`; permission rejection must clear any previously displayed evidence.

`REQUESTED_COMPUTE_QUOTA` describes admitted CPU/memory requests. `KUBERNETES_API_READBACK`
with non-null `pod_resource_observation` describes immutable configuration captured
through trusted launch registration. Workload request/limit, Pod overhead, and effective
request/limit have fixed `cpu_millis`, `memory_bytes` and `ephemeral_storage_bytes` keys
(overhead has only CPU/memory). Class configuration is a separate observation; its
opaque GET resourceVersion does not prove which Class version admission adopted.
The helper validates observation scope, fixed keys, canonical decimal integers no larger
than i64_MAX, and checked effective sums without JavaScript Number conversion.
Missing observations remain `NOT_CAPTURED` with null; missing old contracts remain
`HISTORY_START_NOT_CAPTURED` and legacy receipts remain `LEGACY_UNBOUND`.
Tenant and project quota scopes must not be added together, and neither receipt
amounts nor requested compute are utilization denominators. A `RELEASED` receipt
applies to that purpose; it does not prove every resource was released. See
[resource accounting](../../docs/resource-accounting.md) for history, closure
proofs and the maintenance upgrade gate.

### Runtime metrics and cold backups

The generated `GET /v1/instances/{id}/security` returns `InstanceSecurity` and
requires current `instances:read`. Its optional operation summary also requires
`operations:read`; otherwise the summary is `REDACTED` with a null resource.

```ts
const security = await client.GET('/v1/instances/{id}/security', {
  params: { path: { id: job.instanceId }, header: { 'X-Tenant-ID': tenantId } },
});
if (security.error) throw new Error(security.error.code);
if (!security.data) throw new Error('MISSING_SECURITY_VIEW');
// Preserve UNKNOWN as unknown. Neither an approved template nor a recorded
// policy or launch proves independent runtime enforcement.
await jobs.saveSecurityObservation(job.id, security.data);
```

The API does not return raw policy documents, host identities or launch
receipts. `rules_sha256` identifies bounded PostgreSQL JSONB UTF-8 text, with
exact stored numeric values; it is not a signature or a cross-version canonical
hash. `X-Instance-ETag` describes the instance mutation version, not this changing
security view. A `404` hides withdrawn visibility; a `409
SECURITY_TARGET_CHANGED` requires a fresh GET. Discard an older view when access
is withdrawn. See [security evidence and permissions](../../docs/instance-security.md).

Use the generated `GET /v1/instances/{id}/metrics` with `metric`, RFC3339 `start`/`end`, `step_seconds`, and optionally a recorded `launch_id`. Historical requests remain bound to the current platform epoch. Check each point's `status`: `STALE` and `MISSING` have a null value, while a measured zero can be `FRESH`. Do not sum the two collectors or infer application health from host resource accounting. See [the metric contract](../../docs/runtime-metrics.md).

Cold backups require a STOPPED instance, trusted cleanup of all earlier writers, `backups:create`, and an enabled operator-reviewed profile. Read the workspace's ETag, then persist the original key/body/ETag before submission:

```ts
const backup = await client.POST('/v1/workspaces/{id}/backups', {
  params: {
    path: { id: workspaceId },
    header: { 'X-Tenant-ID': tenantId, 'Idempotency-Key': job.backupKey, 'If-Match': workspaceEtag },
  },
  body: { profile_id: config.backupProfileId, retention_days: 31 },
});
if (backup.error) throw new Error(backup.error.code);
if (!backup.data) throw new Error('MISSING_BACKUP_RECEIPT');
await jobs.saveBackupReceipt(job.id, backup.data);
```

`X-Workspace-ETag` describes the held workspace; `GET /v1/backups/{id}` returns the backup's own ETag and requires `backups:read`. A 202 or completed CAPTURE does not mean an independent backup is available. Poll the operation with `operations:read` and read the backup record; only `AVAILABLE` denotes completed vault verification and trusted task cleanup. A caller timeout does not cancel the backup or release its hold. Backup availability is separate from a successfully restored new workspace and from production recovery certification.

Dependency references: [openapi-fetch API](https://openapi-ts.dev/openapi-fetch/api), [OpenAPI TypeScript](https://openapi-ts.dev/introduction).

### Workspace data deletion

`DELETE /v1/instances/{id}` retains the independent workspace. To destroy data,
first read `GET /v1/workspaces/{id}` with `workspaces:read`, save its `ETag`, and
use the separate `workspaces:delete` grant. The destructive request requires an
explicit matching UUID confirmation, a durable key, and the workspace's ETag:

```ts
const accepted = await client.DELETE("/v1/workspaces/{id}", {
  params: {
    path: { id: workspaceId },
    header: {
      "X-Tenant-ID": tenantId,
      "Idempotency-Key": persistedDeletionKey,
      "If-Match": workspaceEtag,
    },
  },
  body: { confirm_workspace_id: workspaceId },
});
```

Acceptance creates an irreversible deletion intent. A `202` receipt does not
prove that the disk was destroyed or storage quota released. Poll its operation;
never make another key after an ambiguous response. A retention deadline, active
hold or unresolved runtime safety can block acceptance with `409`. No SDK helper
automatically deletes a workspace when an instance is removed.

租户账户审计使用生成的 `GET /v1/tenant-audit-records`，仅传 `limit` 和 `cursor`；需要独立租户 `tenant_audit:read` 授权及当前身份，项目管理员权限不授予该范围。返回当前租户 `project_id=null` 的脱敏记录，每页重新核验撤权／到期。游标必须保持租户、主体与页大小一致，不能混用项目或账户登记游标。部署和授权说明见[租户账户审计](../../docs/tenant-audit.md)。

诊断报告能力由 `api_features.control_plane_diagnoses` 表示；旧部署缺少该字段时按不支持处理。`health_diagnostics` 表示完整运行健康诊断，不能用来判断控制面报告 API 是否可用。

使用 `POST /v1/instances/{id}/diagnoses` 创建，需要 `diagnoses:create`、`instances:read` 和持久 `Idempotency-Key`，不要求实例 `If-Match`。可提交 `{ include_operations: false, include_executions: false }` 仅请求实例范围证据；附加范围的内容仍受当前读取权限限制。受理后保留 `resource.id`，通过 `GET /v1/diagnoses/{id}` 的 `status` 读取进度和结果，只需要 `diagnoses:read` 与 `instances:read`。不必为了轮询报告增加 `operations:read`；如果确需读取 Operation，另外授权该范围。

对 `PENDING` 进行有界 GET 轮询，到原 `deadline` 或终态停止；读取失败可显式重读，不能自动重新创建报告。创建结果未知时沿原 body 和幂等键重试。`UNKNOWN` 是证据不足，`EVIDENCE_REDACTED` 是当前附加权限不足，均不能解释为健康。报告仅包含控制面快照，读取时按当前权限脱敏，30天后清除报告内容。

### Set a default for future tasks

Use `instances:read` for GET and add `automations:write` for PUT. Save
the original ETag, body and key before the first attempt. Replays return
the original project policy within seven days.

```ts
const path = { id: projectId };
const header = { "X-Tenant-ID": tenantId };
const policy = await client.GET("/v1/projects/{id}/idle-policy", {
  params: { path, header },
});
const etag = policy.response.headers.get("etag");
if (!policy.data || !etag) throw Error("Cannot read the project default");
const saved = await client.PUT("/v1/projects/{id}/idle-policy", {
  params: { path, header: { ...header, "If-Match": etag, "Idempotency-Key": key } },
  body: { mode: "STOP_AFTER_PLATFORM_IDLE", timeout_seconds: 300 },
});
if (!saved.data) throw Error("Cannot update the project default");
```

The duration must be positive and shorter than both 24 hours and the project
maximum TTL. Send `{ mode: "DISABLED" }` to stop providing a default for future
tasks. Existing creation snapshots and delegations stay unchanged. To withdraw
an existing delegation, use REVOKE on that instance.

Check `creation_default` on the instance idle endpoint after CREATE. The
snapshot is absent on legacy instances. Enabling the captured duration needs
a separate ENABLE_DEFAULT with the **instance** X-Instance-ETag and a fresh
key. The project ETag only applies to the project policy. The resulting
configuration includes `project_default_version` when it uses that duration.

### Workspace retention

Read `GET /v1/workspaces/{id}`. For each change, send the returned ETag
in `If-Match` and a distinct `Idempotency-Key` to `PATCH` on that path.
Retry an ambiguous response with the original key, ETag and body. A replay
returns the original receipt. Fetch the latest state before the next change.

- Send `{"action":"EXTEND","retention_until":"2030-01-01T00:00:00Z"}` with a future, strictly later deadline. This clears any existing delegation. Expiry alone emits an event and retains the data.
- To opt into irreversible destruction, explicitly send `AUTHORIZE_DELETE`, the exact `confirm_workspace_id` and an `authorization_expires_at` later than the deadline by at most 24 hours. This requires a closed, available workspace and live read, retention management and delete grants through expiry. A changed grant version invalidates the original delegation.
- Send `{"action":"REVOKE_DELETE"}` before acceptance to keep the deadline and remove the delegation. Both extension and revocation require `workspaces:read` and `workspaces:manage_retention`.
- A workspace in `DELETING` has an immutable intent. Follow `active_operation_id`. Loss of authority before cloud dispatch blocks further destruction and retains the storage charge. Escalate a blocked intent for operator review. Never infer successful cleanup from a deadline, a stored expiry or an accepted request.

For upgrades, apply migration 0052 and reapply the API and volume-deleter role scripts before starting the updated services. The volume deleter polls for due work. No existing deadline grants deletion rights.

## Terminal grants

Migration 0055 adds `sessions:create` to the project grant API. The application
must first resolve a registered service principal in the intended tenant.
Persist the intent, including the expiry and idempotency key, before sending it.

```ts
const result = await client.POST("/v1/projects/{id}/grants", {
  params: {
    path: { id: projectId },
    header: { "X-Tenant-ID": tenantId, "Idempotency-Key": intent.key },
  },
  body: {
    principal_id: intent.principalId,
    action: "sessions:create",
    expires_at: intent.expiresAt,
  },
});
if (!result.data) throw new Error("Check grant status before retrying");
const grantId = result.data.resource.id;
```

Read the current grant before updating or revoking it. Send its strong ETag
as `If-Match` with a fresh idempotency key for each new intent. On an uncertain
outcome, reuse the original key and parameters. Read again after a replay to
obtain the current version. The receipt describes the original mutation.

This grant does not include `instances:hard_stop` or open a connection.
The management API keeps its own `terminal_sessions` capability disabled.
See [project grants](../../docs/grants.md#interactive-terminal-access)
for scope, expiry and whole-instance stop implications.

## Terminal tickets

Create a separate client with the **trusted terminal gateway URL**. Its
bearer identity and tenant must match the management client. Never accept
a destination from a ticket, a guest, or another tenant. Ensure the instance
can tolerate a whole-VM stop on disconnect. Read the current strong instance
ETag first and persist the request key, never the returned secret.

### Interactive terminal

Use `openTerminal` for Node.js services. It issues one ticket and opens one
WebSocket on the same gateway. Do not request a separate ticket first.
The caller needs both `sessions:create` and `instances:hard_stop`. The token
provider is called once per request and must return the same service identity.
Trust the gateway CA for both HTTPS and WSS, for example via
`NODE_EXTRA_CA_CERTS` at process startup. Keep client and server clocks in sync.
A custom `fetch` applies only to HTTP and must honor manual redirects.

```ts
import { openTerminal } from "@sandbox-platform/client";

const session = await openTerminal(
  { baseUrl: terminalGatewayUrl, tenantId, tokenProvider },
  {
    instanceId, ifMatch: instanceETag, idempotencyKey: intent.key,
    durationSeconds: 45, signal: controller.signal,
    onOutput: async bytes => { await isolatedSink.write(bytes); },
  },
);
try {
  await session.resize(113, 42);
  await session.write(operatorInput);  // Uint8Array from the authorized operator
  const transportOutcome = await session.closed;
  await reconcileInstance(instanceId, session.sessionId, transportOutcome);
} finally {
  session.close();
}
```

The output handler may run as soon as the socket opens. Handle binary output
as untrusted data. Use an isolated renderer with clipboard and link handling
disabled. Await each write or resize before starting the next one. Completion
only means the local transport accepted the frame. Input is 1–32768 bytes per
message, and columns and rows are integers from 1 to 4096. The SDK processes
output in order, pauses reads during delivery and bounds remaining buffered
messages to 64 and total outstanding bytes to 128 KiB. Each write and output
handler has a five-second deadline. A slow consumer can disconnect the session.
Application handlers must bound their own work and respect cancellation.

`closed` resolves to a transport result such as `peer_closed`, `interrupted`,
`aborted` or `expired`. Even a clean close cannot prove process exit. Calling
`close()`, aborting or losing the connection can trigger a **whole-instance
stop**. Review events and instance state before taking another action.
An opening or write failure exposes a sanitized `TerminalError` with a code,
optional HTTP status and `outcomeUnknown` for the failed step. An earlier step
may already have issued a ticket. Never replay input or reconnect automatically.

### Approved port session

Use the same gateway, token provider, ETag, deadline and error handling as the terminal.
Obtain an [approval](../../docs/port-proxy.md) for the exact principal, instance, launch and
guest service. The service must already be listening on guest IPv4 loopback.

```ts
import { openPortSession } from "@sandbox-platform/client";

const stream = await openPortSession(
  { baseUrl: terminalGatewayUrl, tenantId, tokenProvider },
  { instanceId, ifMatch, idempotencyKey, approvalId, port: 8080, durationSeconds: 45,
    onOutput: consumeResponseBytes, signal },
);
try {
  await stream.write(requestBytes);
  await stream.end();
  const outcome = await stream.closed;
  if (outcome !== "peer_closed") throw new Error("Reconcile service session");
} finally {
  stream.close();
}
```

Use port 1024–65535 and a fresh intent key. Await each write of 1–32768 bytes.
`end()` closes the input once. Further writes are rejected locally. Keep consuming
the response and validate application framing across chunks. Neither the caller nor
the payload chooses a host. This single attempt uses a separate ticket and protocol,
with the same `TerminalError` and whole-instance stop implications as a terminal.

### Ticket only

Use this lower-level API when your service owns its WebSocket implementation.

```ts
const terminal = createSandboxClient({
  baseUrl: terminalGatewayUrl, tenantId, tokenProvider,
});
const { data, response } = await terminal.POST(
  "/v1/instances/{id}/terminal-sessions",
  {
    params: {
      path: { id: instanceId },
      header: {
        "X-Tenant-ID": tenantId,
        "If-Match": instanceETag,
        "Idempotency-Key": intent.key,
      },
    },
    body: { duration_seconds: 45 },
  },
);
if (!data || response.status !== 201) throw new Error("Reconcile the terminal intent");
```

The transport sends this POST only once. A lost secret cannot be retrieved
through replay. Check instance history and allow the original ticket to expire
before deciding on a fresh intent. Pass the ticket in memory to a WebSocket
client capable of setting private headers. Use the same trusted origin over
WSS, the documented connection path and `knotsandbox.terminal.v1`. Set
`Authorization`, `X-Tenant-ID` and `X-Terminal-Ticket` on the handshake.
Do not send query parameters, cookies or Origin. Disable redirects and retries.
The JSON transport rejects ordinary GETs on this streaming route. Browser
connections remain disabled. See [terminal transport](../../docs/terminal-transport.md).

## Verified audit downloads

Use `downloadAuditSegment` with the configured Node.js client. The helper accepts UTC timestamps ending in `Z` with up to six fractional digits. It checks the body digest, response scope, range, ascending keys and continuation before returning the original bytes. The API accepts past intervals up to 24 hours. Use `scope: "tenant"` without `projectId` to read account audit only. The two grants are independent.

```ts
import { downloadAuditSegment, type SandboxClient } from "@sandbox-platform/client";

async function exportProject(
  client: SandboxClient, tenantId: string, projectId: string, from: string, until: string,
  persist: (part: Awaited<ReturnType<typeof downloadAuditSegment>>) => Promise<void>,
  signal: AbortSignal,
) {
  let lower: { from: string; fromId?: string } = { from };
  for (;;) {
    const part = await downloadAuditSegment(client, {
      scope: "project", tenantId, projectId, ...lower, until, signal,
    });
    await persist(part);
    const next = part.segment.next;
    if (next === null) return;
    lower = { from: next.from, fromId: next.from_id };
  }
}
```

Have `persist` durably store `part.bytes` and `part.contentDigest` before recording the checkpoint. Preserve microseconds when resuming. The helper makes one bounded download at a time. It surfaces HTTP failures as `AuditExportError`, a missing or incorrect checksum as `AUDIT_DIGEST_MISMATCH`, and inconsistent records as `INVALID_AUDIT_SEGMENT`. Stop on these errors and keep the previous checkpoint. Use the transport's default response budget unless you have measured a tighter safe bound. For late commits and retention limits see the [audit download contract](../../docs/history.md#audit-downloads).

## Recoverable audit archive

Run [the single-host consumer](examples/audit-archive.mjs) on Node.js 24.19 or later
after building this SDK. A trusted scheduler supplies one JSON object on stdin
to `node examples/audit-archive.mjs /absolute/private/directory https://api.example.test`.
Use a separate owner-only directory (0700) on durable local storage for each
administrative boundary. Supply the access token through a private pipe.
Never place a token on a command line. The worker prints only a progress receipt.

| Input | Contract |
| --- | --- |
| `token`, `tenantId` | Current access token for the same issuer, subject and client, plus the lowercase tenant UUID |
| `jobId` | Stable lowercase UUID for one scan. Use a new value for a later overlapping scan |
| `scope`, `projectId` | `tenant` without a project, or `project` with a lowercase project UUID |
| `from`, `until` | Fixed closed-in-the-past interval of at most 24 hours, UTC with up to six fractional digits. The upper bound is exclusive |

Each delivery fetches at most one verified page. Redeliver the same job while
`phase` is `MORE`. The returned `next` key and `until` describe the backlog.
`COMPLETE` ends this scan. On exit 1, check access, storage and configuration
before retrying the same job. Disk errors roll back the page and checkpoint
together. Concurrent deliveries cannot both commit a page. On exit 2
(`CONFLICT`), stop scheduling the job and compare the two retained originals.

The private `jobs.sqlite` database stores the exact response and Content-Digest in
`audit_segments`. Each `audit_records` entry maps the service, tenant, scope,
timestamp and UUID to its first segment. Periodically re-read overlapping
intervals to collect late commits. The `added` count excludes matching records
from prior scans. A completed receipt records local progress only. Use a
separately protected archive, monitor free space and scan lag, test recovery,
and set a retention policy before production use. This consumer never deletes
source data or purges local history.

## Recoverable checksum worker

[checksum-worker.mjs](examples/checksum-worker.mjs) is a queue consumer for a single host with durable local storage.
Run it from this checkout after building the SDK on Node 24.19 (Linux or macOS).
Each invocation handles one delivery and exits. Your scheduler owns retries, token acquisition, rate limits
and alerting. Use a dedicated service identity and an isolated project. This job creates a **dedicated**
`cpu1-mem2` instance (1800 second lease, 20 GiB workspace). Both upload and execution timeouts authorize
stopping the whole instance. Removing compute **retains** the workspace and its contents. Plan retention,
quota and deletion separately before enabling the queue.

Grant the project actions `capabilities:read`, `instances:create`, `instances:read`, `operations:read`,
`files:read`, `files:write`, `executions:create`, `executions:read`, `executions:output:read`, `instances:hard_stop`,
`instances:stop` and `instances:delete`. Configure the listener for file transfers and verified output SSE.
Pin an approved image containing `/usr/bin/sha256sum` and a compatible security profile. Use only a certified
runtime. Capabilities alone cannot establish that a host is ready or isolated.

```sh
# Once, as the worker's own OS user, on a persistent private volume
mkdir -m 700 "$HOME/checksum-jobs"

# One delivery from the scheduler, with a protected stdin pipe
node examples/checksum-worker.mjs "$HOME/checksum-jobs" https://sandbox.example.com
```

Supply one UTF-8 JSON object on stdin (2 MiB maximum, end with EOF). Keep origin, directory, tenant, project,
identity, image and policy under trusted service configuration. Never put a token in argv or queue logs.
The optional final argument `--loopback` permits HTTP to literal loopback addresses for local testing only.

```json
{
  "jobId": "10000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000002",
  "projectId": "10000000-0000-4000-8000-000000000003",
  "token": "<short-lived access JWT>",
  "template": { "name": "runner", "version": "1", "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
  "profile": { "name": "isolated", "version": "1" },
  "inputBase64": "YWJj"
}
```

Replace the example IDs and pins. Input must be 1 byte to 1 MiB, in standard padded base64. Retain the
original bytes securely in the business system. Use a stable lower-case job UUID throughout, including after
process crashes. Each delivery needs a fresh valid token for the same issuer, subject and client. The API
authenticates the token. Local claim comparison only detects accidental changes. For in-process use, call
`advanceChecksumJob(transport, { directory, jobId, projectId, template, profile, input })` with the same SDK
transport and a Uint8Array. Catch SDK errors without logging raw objects or idempotency keys.

Read the JSON receipt on stdout. It includes the current phase, retained operation IDs, and resource IDs as
they become known. A zero exit code means a receipt is available. **Only** `phase=DONE` with
`result=VERIFIED` means both the checksum and compute cleanup succeeded.

- Redeliver intermediate phases with bounded backoff and jitter. Allow time for the 120 second transfer and
  60 second execution deadlines, including queueing. On `CONCURRENT_DELIVERY` reload on the next delivery.
  On a transient transport or credential error redeliver the same job. Alert on persistent errors and
  configuration or identity conflicts. Never create a replacement job automatically.
- The worker saves mutation bodies, preconditions and keys before dispatch, then the original operation IDs.
  The part PUT is sent once. An interrupted sender enters `CHECK_PUT` and queries transfer state after its
  in-flight window. A missing receipt needs reconciliation. Output segments are compared to the expected
  digest line and checkpointed with the byte offset. Verified completion requires the final manifest.
- A known failed command or file transfer with a released activity slot proceeds to cleanup. `DONE` with
  `EXECUTION_FAILED` or `TRANSFER_FAILED` remains a business failure. `WAIT_DELETE` still needs polling.
  For `RECONCILE`, park the job, use the retained IDs, operation history and audit records to inspect the
  instance and resource ledger. Do not automatically resend bytes, change keys, force a write or delete data.
  This also applies to an uncertain mutation older than the worker's one-hour replay window.
- Keep `jobs.sqlite` (0600) and its parent (0700) on one trusted local filesystem with working SQLite locks.
  The ledger contains metadata, cursors and request digests. It never needs to store tokens or raw input or output.
  Keep completed rows through the entire redelivery horizon. Loss, rollback or copying of this ledger across
  replicas breaks deduplication. Pause consumption and reconcile before recovery. For multiple hosts implement
  the same atomic revision checks and unique job identity in a shared transactional store.

### Reopen a retained workspace

Set `verifyAfterStart: true` on the first delivery and grant `instances:start` and
`workspaces:read`. This authorizes a second billed launch. The worker stops the first
generation, checks the retained workspace and starts the same instance with a new
lease. It reads the original file again without uploading it, verifies a second
execution stream, stops, deletes compute and checks the instance and workspace.
The ordinary worker always retains the volume. Default jobs use one launch.
Changing this option on redelivery conflicts with the saved job.

### Disposable lifecycle acceptance

[The test runner](examples/lifecycle-acceptance.mjs) **deletes the workspaces it creates**.
Use a dedicated empty test project, a new private directory per run and a separate
identity with the above permissions plus `workspaces:delete`. Keep all other writers out
of this project. Disable automatic volume deletion for this test. Arrange a volume
controller, credential refresh, spending limit and an operator for interrupted jobs.
The confirmation string guards against configuration mistakes. It cannot establish
that the project is disposable.

```js
import { runLifecycle } from "./examples/lifecycle-acceptance.mjs";

const receipt = await runLifecycle(transport, {
  directory, projectId, template, profile, runId, cycles, confirmDeleteTestVolumes,
}, { signal, onProgress: saveProgress });
```

Use a stable lowercase UUID for `runId` and an integer `cycles` from 1 to 10000.
Supply the approved string `<projectId>:<runId>:<cycles>` from trusted configuration.
Each cycle creates a unique job, instance and 20 GiB volume. It uploads the job UUID,
runs both generations and checks the quota transitions, launch contracts and distinct
Pod observations. Deletion requires the original available workspace, no retention
deadline and its exact ETag. Only a completed deletion with a matching tombstone and
both storage releases advances the counter. The SQLite `cycles` table records identifiers,
the evidence digest, observations and upload-byte status in the same commit.

Set an AbortSignal deadline and bound the progress callback. Cancellation stops future
deliveries after the current step. To resume after an error use the same identity, pins,
run parameters and directory. For external scheduling call `advanceLifecycleRun(transport, run)`
or pipe one JSON request into `node examples/lifecycle-acceptance.mjs DIRECTORY HTTPS_ORIGIN`
per step. Include token, tenantId, projectId, template, profile, runId, cycles and
confirmDeleteTestVolumes. The runner generates its own input. Never replace a lost ledger
or increment a count by hand. Park `RECONCILE` and inspect the retained IDs and audit trail.

Check `phase=DONE` and `completed === cycles`. Only 10000 recorded cycles can set
`thresholdMet`. This count alone cannot certify a deployment. Independently verify guest
execution, physical volumes, orphan inventory and the separate 24-hour upload cleanup.
`uploadBytes=PENDING` still consumes both byte budgets. Budget at least 36 bytes per
retained job in each scope. Historical launches whose old worker allocated upload
bytes during startup require reconciliation. The new worker leaves that reservation
to [file cleanup](../../docs/file-transfers.md) and never rewrites old receipts.

## Operator jobs

Build the SDK first. Use Node 24.19+ on a POSIX host. Each command runs once.
A local scheduler supplies operator-managed JSON through stdin, with a fresh
`token` and `tenantId` on every call. Never take the destination, credentials,
job identities or spool paths from tenant event data. Give each owner a private
absolute directory (0700) on local persistent storage. Avoid overlapping ticks.
Back up the SQLite ledger. Protect stdout like operational metadata and alert
on missing invocations, failures and sustained backlog. Exit 1 requires
investigation. Exit 2 indicates actionable work as described below.

### Scheduled audit export

Run `node examples/audit-schedule.mjs run /vault /spool https://api.example.org`.
Supply a UUID `scheduleId`, `scope` (tenant or project), `projectId` for project
scope only, a UTC hour boundary such as `"start":"2026-10-01T00:00:00.000Z"`,
`retentionDays` (1–3650) and `maxLagSeconds` (1–31536000). Schedule at least
once per minute. Reinvoke to drain MORE and BEHIND. One tick fetches at most
one page. It closes hours five minutes after the boundary and rescans the
preceding hour. Longer commit delays need a fresh backfill schedule. Duplicate
rows are checked across scans. CONFLICT preserves evidence and stops progress.
Conflict or lag at the configured limit returns exit 2.

Keep the 0700 vault separate from the spool. Each completed hour produces a
content-addressed manifest with original verified pages, previous manifest and
minimum retention date. Copy receipts to independently protected storage.
Run `node examples/audit-schedule.mjs verify /vault MANIFEST_SHA256` offline
against a trusted receipt and follow `previous` to check older windows.
The writer never deletes published objects or overwrites existing content.
Provision immutable storage, replication, monitoring and retention locks at
the storage layer. Overlapping windows can share an object. Preserve it through
the latest applicable retention date and any legal hold. Size both spool and
vault for the full retention period.

### Signed event forwarding

Run `node examples/event-delivery.mjs /spool https://api.example.org` with
`subscriptionId` and `projectId` UUIDs, optional `instanceId`, operator-approved
`url` (HTTPS port 443, DNS name, no credentials or query), a pinned public
IPv4 `address`, `keyId` and `key` (32 independently random bytes as lowercase
hex). Restrict network egress to the approved receiver and API. The caller
owns registration. Changing target or scope requires a new subscription.
A new subscription starts at retained history. Keep the receiver idempotent
across deliberate replays and managed subscription changes.

One invocation waits up to 20 seconds for the next event. On delivery it
sends a JSON envelope of public metadata without a bearer token, follows no
redirects and consumes no response body. The receiver must validate the raw
UTF-8 body before parsing, check the expected subscription and scope and
atomically deduplicate by subscription and event ID. Acknowledge with 2xx
only after committing. Use `verifyDelivery({body,timestamp,keyId,signature},keys)`
from the example. Read the last three fields from `X-Knot-Sent-Ms` (integer),
`X-Knot-Key` and `X-Knot-Signature-V1`. The HMAC-SHA256 input is
`v1.<milliseconds>.<keyId>.<original body>`. The verifier allows five minutes
of clock skew. Install a second key with a new ID on the receiver, switch
the sender, then retire the old key after in-flight requests have drained.

A crash can redeliver. Only a successful receiver response advances past
the event. Retry opens an authorized stream again. The next poll returns
the same pending ID during backoff. Transport failures, 408, 429 and 5xx
back off from 5 seconds, up to eight attempts. Exit 2 reports a pending
delivery. BLOCKED needs an explicit `redrive` equal to the pending event UUID.
The last 64 failures exclude request bodies. On expired cursors or inconsistent
replay reconcile retained history before starting a new subscription.

### Metric alert polling

Run `node examples/metric-alert.mjs /spool https://api.example.org` every 15 s.
Supply UUIDs `ruleId`, `projectId`, `instanceId`, a positive numeric `threshold`
and a supported metric from the preview in the monitoring tab. Use the
metric's native units. A changed threshold requires a new rule. Both
instance and metric reads must succeed for the current running generation.
A stopped instance or denied read requires operator handling. A failed query
does not clear an incident.

Three distinct fresh samples at or above threshold open an incident. Three
missing or stale grid points report NO_DATA. Only three independent fresh
samples below threshold confirm recovery. Partial evidence holds the prior
incident. The next launch starts with a separate incident identity. Supply
`acknowledge` or `silence` with the current incident UUID. Silence also requires
`silenceSeconds` between 1 and 86400. Acknowledgement records ownership.
Silence suppresses subsequent signal changes until expiry, preserving queued
messages and recovery. Exit 2 means the oldest notification is ready for
the caller. Persist `delivery.id` with the receiver's effects and supply
`delivered` with that ID on the following tick. The local ledger retains
64 transitions and up to 128 outstanding notifications. A full queue stops
progress until delivery is confirmed. This is a single-owner integration
using existing read APIs. Management commands are local to the operator.
