# Production identity package

See [identity-production.md](../../docs/identity-production.md) for prerequisites, exact installation order, operational controls and verification limits.

- `identity.py render`: strict two-mode configuration; no cluster changes or secret reads.
- `identity.py install --execute`: verified official Operator, guarded Secret creation, TLS and installed-proxy checks. Add `--initialize-realm` **only for the initial realm**. This does not bootstrap cloud infrastructure.
- `verify.py`: read-only Keycloak Admin REST policy verification through the private TLS origin; no email is sent.
- [`invite.py`](#invite-a-standalone-user) provisions a new human account and requests a 15-minute enrollment email through the private admin endpoint.
- `Dockerfile.proxy` / `prepare_proxy.py`: pinned upstream-source, offline proxy image build; installer creates proxy Kubernetes resources before Keycloak. `check-proxy-image.sh` verifies non-root/read-only TLS config loading.
- `check.sh`: unit and negative tests plus official Kubernetes/Keycloak/Cilium schema validation; uses the existing locked cluster Python environment/schema cache.
- `live-test.sh` with `IDENTITY_ADMIN_CHAIN=true HAPROXY_BIN=/path/to/haproxy`: actual Keycloak+HAProxy private master frontend/login chain; no shared database.
- `live-test.sh`: disposable local Keycloak **26.8.0**, native TLS and isolated test database; no shared PostgreSQL. Requires the pinned image already cached; removes its container on exit.
- `tests/live_proxy.py /absolute/path/haproxy`: actual HAProxy **3.2.25** dual-hop TLS and path/header rejection checks, using loopback only.

`settings.example.json` intentionally contains an invalid proxy image placeholder and nonexistent credential paths. A production installation must provide a reviewed digest and actual independent secrets. It will not silently use sample passwords, download a mutable image, disable TLS, or install an unverified ingress controller.

Upstream Keycloak 26.8.0 resources are verbatim under `vendor/26.8.0`, licensed under Apache-2.0 (`LICENSE.txt`). Renderer changes only the installation namespace, image references, and operator scheduling. The Cilium CRD is vendored solely for offline schema validation, not installed by this package. All vendored bytes are SHA256 pinned in `versions.lock.json`.

## Invite a standalone user

Use this operator command from the private management network after [installing and checking the realm](../../docs/identity-production.md). For external identity mode, follow the enterprise provider’s onboarding and MFA process. The command rejects external settings before reading a token. For broker-only users, complete native first broker login. Creating a local account with the same address can prevent that first login.

Prepare a reviewed standalone settings file and a short-lived Keycloak administration token for the application realm. Use a dedicated role with only the policy, flow, client and user reads and user management needed for this operation. Keep the token and recipient in separate regular files with mode `0600` or `0400` in a private directory. The recipient file contains exactly two fields, for example `{"username":"example-user","email":"person@example.invalid"}`. Use an approved lowercase ASCII username and the person's verified destination address. Do not use a shared inbox.

```sh
identity_python=.local/cluster-venv/bin/python
set -- --settings /secure/identity/settings.json \
  --person-file /secure/identity/recipient.json \
  --admin-token-file /secure/identity/invite-token
"$identity_python" -B deploy/identity/invite.py inspect "$@"
# Check for ABSENT and confirm the recipient before issuing once.
"$identity_python" -B deploy/identity/invite.py issue "$@" --execute
# After the recipient completes enrollment, check the same subject.
"$identity_python" -B deploy/identity/invite.py inspect "$@"
```

The operator verifies the configured realm and mandatory actions, creates a new account without a supplied password, checks the returned user ID against the exact identity, and requests [Keycloak's required-actions email](https://www.keycloak.org/docs-api/latest/rest-api/index.html#_users). The recipient follows the link to verify their address, complete their profile, set a password and enroll an authenticator. No caller-supplied redirect or product token is used.

- `EMAIL_REQUEST_ACCEPTED` means the provider accepted the request. Check delivery separately. Keep the returned subject in the protected onboarding record.
- `PENDING` means that enrollment is unconfirmed. `DISABLED` means that login is disabled. `ENROLLED` requires an enabled identity with verified email, TOTP configured and no outstanding required actions. Verify that the subject still matches the issuance receipt. This status alone cannot certify a fresh MFA challenge.
- Creation and email are separate provider operations. After a timeout, SMTP error or lost receipt, inspect the same user, then check the restricted admin audit and mail logs. Never automatically retry, delete the identity or reset its password. The tool refuses to issue to an existing account. If recovery is needed, an authorized administrator must verify the exact user and address, resolve any delivery failure, and initiate recovery through the private provider console. A 15-minute link expiry does not remove the account.
- This operation never assigns a platform membership, project role, or grant. Bind only the independently confirmed issuer and subject using the [owner registration command](../../docs/grants.md#register-a-user). [Bootstrap](../../docs/bootstrap.md) is reserved for initial setup. Revoking product grants and disabling the identity are separate steps.
