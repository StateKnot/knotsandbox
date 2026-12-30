# Project grant management

`GET/POST /v1/projects/{id}/grants` and
`GET/PATCH/DELETE /v1/projects/{id}/grants/{grant_id}` manage the current tenant's
project grants. Reads require `grants:read`. Mutations require `grants:write` **and**
a current grant for the exact action being delegated. All queries use tenant RLS,
current membership, project/tenant enabled state and current grant expiry.

The API accepts only the documented action allowlist. It cannot issue wildcard,
tenant-wide or other-project authority. Owner-bootstrap wildcard grants may be
listed, but can only be changed through a controlled owner procedure. The target
principal must already have a registration in this tenant; UUID knowledge does
not establish membership. Registering an IdP identity and granting permissions
are separate operations.

Creation takes `principal_id`, `action`, and **required** `expires_at`. A null
expiry explicitly requests unbounded duration. An enabled grant cannot outlive
the earlier ceiling of the caller's current management authority and delegated
action authority. A bounded caller cannot grant an unbounded duration. Multiple
currently effective grants for one action contribute their maximum expiry;
an unbounded grant removes that action's bound. Project scope is always fixed.

Creation requires `Idempotency-Key` and returns 201. PATCH and DELETE require both
that key and a strong quoted `If-Match` from this grant's ETag, and return 200.
PATCH takes both `enabled` and `expires_at`; identity, action and project cannot
be changed. DELETE takes no body, preserves the grant record, sets it disabled
and records revocation. Explicit PATCH `enabled:true` can restore the same grant
after fresh authority checks. It does not create a second permission record.

The response is `{ resource, idempotency_expires_at }`; `resource.version` is also
the ETag. Resource writes, domain events, audit events and receipt insertion commit
in one transaction. A lost response must be retried with the original key,
parameters and ETag. Live delegation is checked before receipt replay, so a
revoked caller cannot recover access using an old receipt. Replay returns the
original result and does not undo subsequent changes. Receipts replay for seven
days; retained expired keys return 410 and remain tombstoned for at least 90 days.
The current resource must be reconciled before a new intent/key is used.

Lists use descending `(created_at,id)` keyset pagination, 1–100 items (default 50),
and a signed cursor with a 24-hour lifetime bound to caller, tenant, project and
page size. Keep those values unchanged. This fixes the creation cutoff, not the
status of records concurrently updated. Disabled and revoked records remain
visible to an authorized reader. Unknown or inaccessible resource IDs return 404;
known delegation beyond current authority returns `DELEGATION_DENIED` (403).
A stale ETag returns 412; a missing one returns 428; a changed idempotent request
returns 409. Errors never contain database/provider text.

Database role `sandbox_app` receives only narrow authorization/mutation functions,
read access to scoped records and receipt insertion; it has no generic identity
or grant write privilege. Management changes serialize on a tenant advisory lock.
Ordinary authorization does not take that lock or wait for lifecycle locks.
Tenant membership disable is local: it blocks old JWTs, old receipts and new
execution dispatch in that tenant without disabling the global principal or the
same identity in another tenant. Already accepted SYSTEM safety cleanup remains
available.

## Interactive terminal access

Apply migration 0055 before deploying a client or server that manages
`sessions:create`. It adds the action to the existing project grant function.
It inserts no grants and changes no role memberships. Existing wildcard grants
still match project actions. During rollback, disable or revoke outstanding
terminal grants with the compatible API before reverting that API.

Use the [TypeScript grant example](../sdk/typescript/README.md#terminal-grants)
or the console's **账户与授权** page. Select the target project, verify the
registered principal ID, choose `sessions:create` and set a short expiry.
The manager needs `grants:write` and `sessions:create` for that project.
With action-scoped access tokens both scopes are required to create or re-enable
the grant. A token cannot extend the manager's database permissions.

The management API reports `terminal_sessions=false` on its own listener.
Direct bearer clients can use the separately deployed terminal gateway after
migration 0056 and deployment validation. An authorized terminal also needs
the independent `instances:hard_stop` permission and both action scopes in
action-scoped mode. A disconnect or loss of either permission can trigger a
whole-instance stop, including other processes. Grant those permissions only on
instances whose project allows that policy.

Disabling, revoking or changing the grant version invalidates the original
session authority. The supervisor rechecks it on heartbeat and settlement.
Restoring a grant does not restore an old ticket. A disconnected session holds
the activity slot pending trusted cleanup. See [terminal transport](terminal-transport.md).

## Register a user

An installation owner can register a verified person in an existing tenant with
`sandbox-admin register-user`. This works with both identity modes. In standalone
mode, [check enrollment](../deploy/identity/README.md#invite-a-standalone-user)
and confirm the subject matches the original invitation. For an external IdP,
use the organization's independently verified issuer and immutable application
subject. Brokered users must complete first login before registration. Use the
issuer and subject presented to the API, including any pairwise subject mapping.

The command does not contact the IdP or verify ownership of an email. Verify the
identity through the approved enrollment process first. Never derive a subject
from an email, name, or an unverified token. Obtain the expected epoch and tenant
UUID from the installation record. Allocate one new random registration UUID per
tenant and person. Keep the reviewed file in a private directory with mode 0600.

```json
{
  "cluster_epoch": "00000000-0000-4000-8000-000000000101",
  "tenant_id": "00000000-0000-4000-8000-000000000102",
  "registration_id": "00000000-0000-4000-8000-000000000103",
  "issuer": "https://identity.example.com/realms/sandbox",
  "subject": "replace-with-independently-confirmed-subject",
  "display_name": "Project operator"
}
```

Set `SANDBOX_OIDC_ISSUER` from the installation's trusted API configuration.
Run the first command offline. For the second command, inject the dedicated
`SANDBOX_ADMIN_DATABASE_URL` through the operator's secret manager as in
[installation bootstrap](bootstrap.md). Use the matching released CLI and
migrated database. Keep the owner connection out of the console, API, scripts
run by tenants, and application credentials.

```sh
sandbox-admin register-user --file /secure/identity/member.json --validate-only
sandbox-admin register-user --file /secure/identity/member.json --apply
```

The first command checks the file and issuer only. The second checks database
ownership, migration checksums, cluster epoch, safe mode and tenant status under
the installation lock. A registration returns `tenant_id`, `registration_id`,
`principal_id` and `changed`. A new membership and one `users:register` tenant
audit entry commit together. An existing enabled USER can join another tenant
using a separate registration and local name. The global identity remains
unchanged. Disabled identities, ambiguous aliases, service identities and
conflicting registrations are rejected.

No permission is created. Use the returned `principal_id` in **账户与授权 → 授权主体
UUID** or the project grant API above. Grant only the required actions and a
reviewed expiry. For offboarding, revoke active grants and follow the identity
provider's suspension procedure. A membership may exist without access.
Registration never re-enables a disabled membership or restores a revoked grant.

After a lost acknowledgment, retry the **same** reviewed file. An exact existing
binding returns `changed: false`. If the subject, tenant, registration, epoch or
name differs, reconcile the reviewed enrollment and audit record before creating
a new intent. Never delete audit records or rebind a subject to resolve a conflict.
