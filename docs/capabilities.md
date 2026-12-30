# Capability discovery

## Instance creation catalogs

| GET path | Use this field from the chosen row in `POST /v1/instances` |
| --- | --- |
| `/v1/templates` | `template_version_id` |
| `/v1/security-profiles` | `security_profile_id` (returned as `security_policy_version_id` on the instance) |

Supply a Bearer token, `X-Tenant-ID` and a required `project_id` query parameter.
Both `capabilities:read` and `instances:create` must cover this project at the
same time. Action-scoped tokens must contain both actions even if the database
grant is a wildcard. A missing grant or inaccessible project yields 404.
The API rechecks identity and authority after reading each page.
The project selects the authorization context. Catalog versions are tenant-wide.

Use one of the following query modes for either catalog.

- For a configured version, add both `name` and `version`, for example
  `/v1/templates?project_id=00000000-0000-4000-8000-000000000102&name=python-approved&version=1`.
  Use an exact name and a positive decimal int64 with no leading zeros.
  Omit `cursor` and `limit`. The response contains zero or one approved entry.
  Treat an empty result as unavailable. Never silently substitute another version.
- For browsing, omit `name` and `version`. Use `limit=1..100` (default 50).
  Results are newest first by creation time and UUID. Pass `next_cursor` as
  `cursor` with the same catalog, tenant, principal, project and page size
  until it is null. A signed cursor expires after 24 hours. The fixed cutoff
  limits creation time. Approvals can change between pages.

Both responses include `tenant_id`, `project_id`, `cutoff`, `items` and
`next_cursor`. Each item includes the immutable ID, name, decimal **string**
version and creation time. Template rows also report the digest, runner version
and effective template workload profile. A persistent service always disables
idle stops. Compute TTL still applies. The API omits repository URLs, raw
capabilities and policy rules.

Only `APPROVED` versions appear. This inventory cannot certify legacy images,
guarantee capacity or reserve a version. Creation rechecks approval.
Persist the selected IDs with the request and idempotency key before submitting.
Use those exact values on retry. See the [TypeScript example](../sdk/typescript/README.md#selecting-immutable-versions).

## Project capabilities

Call `GET /v1/capabilities?project_id=<uuid>` with a verified OAuth access token, `X-Tenant-ID` and the explicit `capabilities:read` project grant. A tenant/project/principal/grant that is disabled, revoked, expired or inaccessible returns the same not-found response. Bootstrap can grant this action to a calling microservice independently of mutation permissions.

The response reports API/build version, implemented API features, the three accepted CPU/memory flavors and request limits. These are protocol capabilities, not current free capacity or a grant to perform every advertised action. It does not expose project namespace/storage configuration, tenant-wide quotas or template records.

`limits.ttl_seconds.maximum` is the smaller of the deployment ceiling and current project ceiling. `configured_default` remains the API's actual default. If the default exceeds the project maximum, `explicit_value_required` is true: supply an allowed TTL rather than assuming the server silently clamps it. Project configuration is read on every request.

`execution_acceptance` means the public API can durably accept an execution request. It does not establish that a gateway has executed it or that Kubernetes/Kata/Cilium isolation passed independent acceptance. `runtime_certification` is always `NOT_ASSERTED`. `execution_output_download` and `execution_output_streaming` require the API's separate output reader; they describe bounded verified reads, not current cloud health or caller permission. `runtime_metrics` requires a configured independent metrics reader and provides fixed queries for an authorized launch; missing observations remain missing. See [metric semantics](runtime-metrics.md).

`file_transfer` requires the configured file API and its normally applied schema, separate upload/read credentials and startup checks. It describes the bounded file protocol and durable ledger; it does not assert live gateway availability or independent cloud isolation acceptance. See [file transfer semantics](file-transfers.md).

`control_plane_diagnoses` is true: durable read-only `POST /v1/instances/{id}/diagnoses` and `GET /v1/diagnoses/{id}` reports are implemented. Every call still needs live `diagnoses:create` or `diagnoses:read`, respectively, plus `instances:read`; optional operation/execution evidence has its separate read authorization. This flag does not assert worker availability, current observation freshness, guest health, repair or runtime certification. Reports can complete with unknown or redacted evidence.

This additional response boolean is additive for existing clients; it does not change existing feature values, permissions or routes. Clients targeting an older deployment must treat an absent `control_plane_diagnoses` as unsupported instead of inferring it from `health_diagnostics`.

`cold_backups` advertises the cold backup submission and lookup routes.
These require the current project grants, an approved profile and an eligible
workspace for submission. AVAILABLE refers to the exported backup. Public
restore remains gated separately by `backup_restore`. The console offers a
schedule draft only with a recognized automation contract advertising BACKUP.
Opening this draft grants no authority and sends no mutation.

`scheduled_tasks` and `event_automation` are true when the normal API enables its schema-checked automation routes. They describe finite UTC and explicit local schedules and bounded event rules under live delegated authority, not worker health, notifications or runtime certification. An embedding that omits those routes reports both false. See [automation semantics](automation-development.md).

`automation_notifications` is true only when the normal API mounts its
schema-checked project exception inbox. Migration 0042 derives durable notices
from newly committed FAILED / OUTCOME_UNKNOWN run events. Microservices can
page/read notices and acknowledge receipt with the original key and ETag;
acknowledgement does not repair or retry a run. Current `automations:read` and
`automations:write` authority still applies. An absent or false flag means the
inbox is unavailable; it does not alter the versioned `automation` object or
assert email/webhook delivery, worker health or cloud certification. See
[inbox installation and API semantics](automation-notifications.md).

The top-level `automation` key is always present. It is `null` when those routes
are not mounted; otherwise it contains the version 2 automation contract. Older
responses without this additive key do not establish a recognized creation
contract. Existing clients that tolerate additional JSON fields can ignore it;
strict third-party decoders must update their response schema. The current console
accepts version 1 (UTC only) and version 2 for new policies and explicit resume.

Roll out the backend contract to every API replica before deploying the new
console. Against an older backend without this field, the new console blocks
creation and resume while preserving otherwise authorized reads, pause/revoke
and explicit reconciliation of already journaled requests.

| Contract field | Version 2 meaning |
| --- | --- |
| `supported_actions` / `supported_triggers` | START, STOP, RESTART, DELETE, RENEW, EXECUTE, BACKUP; ONCE, CRON_UTC, CRON_LOCAL, EVENT. DELETE preserves the workspace. |
| `clock` / `time_zone` / `cron` | PostgreSQL owns deadlines; the default clock is UTC and CRON_LOCAL takes an explicit IANA zone, seven fields, second `0`, year `*`, intersecting day-of-month/day-of-week. |
| `missed_run_policy` / `skipped_runs_consume_budget` | At most one occurrence within grace, otherwise one skipped span; skipped runs consume the finite budget. |
| `known_automated_events_retrigger` | False; known automation-originated events do not feed rules back into themselves. |
| `outcome_unknown_policy` | Reconcile the original run and intent; no replacement key or automatic fresh execution. |
| `limits` | Budget 1–10,000; EVENT cooldown 60–86,400 seconds; grace 1–3,600 seconds; delegation strictly greater than 60 seconds and at most 366 days. At most 100 live policies per project and 1,000 per tenant. Name/cron/event type each have a 128-byte UTF-8 ceiling; other syntax validation still applies. |
| `assurance` | `API_CONTRACT_ONLY`; not authorization, remaining quota, worker readiness or runtime certification. |

The API validator, cron/grace logic and response use the same fixed Rust limits.
The metadata does not replace action-specific request validation, current
identity/grants, resource ETags or admission. `minimum_interval_seconds` governs
only EVENT cooldown. ONCE and CRON_UTC also require an in-range value, but it does
not limit cron expression frequency. Required current grants can impose a
shorter allowed delegation lifetime; an explicit expiry beyond any applicable
grant is rejected rather than silently shortened. The published ceiling is not
a personal entitlement.
Live-policy limits count ACTIVE/PAUSED policies with effective delegations,
not historical policies, and do not report remaining slots.

The console reads these fields for its form and rejects an incomplete or
unrecognized contract. Losing the creation contract clears only unsubmitted
drafts/proposals. Policy reads, pause/revoke and explicit reconciliation of an
already journaled request retain their existing authorization and original-key
rules. Identity/project/CSRF changes still clear sensitive in-memory payloads;
contract metadata never restores revoked authority. See the generated
`AutomationCapability` SDK type and the normal `client.GET('/v1/capabilities', …)`
Interface.

Terminal sessions, complete monitoring/alerting, complete guest health diagnosis (`health_diagnostics`) and backup/restore production capabilities remain false. Cold backup acceptance/read routes are wired but require a separately reviewed, enabled backup profile; the full delivery gate is not asserted merely because an endpoint exists.

# Public operation errors

`Operation.error` is null or exactly a public `code` and `retryable` boolean. This contract applies to GET operation details and all mutation receipts, including receipts stored before sanitization was introduced. Arbitrary stored JSON is decoded through the same restricted mapping at read time; provider/guest messages, command data, environment values, nested objects and unknown fields are never returned as an operation error.

| Code | retryable | Meaning |
| --- | --- | --- |
| `DEPENDENCY_UNAVAILABLE` | true | A known dependency classification allows querying/reconciling the existing operation with backoff. |
| `OUTCOME_UNKNOWN` | false | Outcome is uncertain; do not automatically execute the command again. |
| `OPERATION_FAILED` | false | Generic failure, including unrecognized historical/internal error formats. |

The server derives retryability from its fixed classification, never from a stored provider/guest boolean. A retryable classification does not authorize a new idempotency key or a fresh command submission. Retain the original operation/execution IDs and follow their existing retry/reconciliation contract.
