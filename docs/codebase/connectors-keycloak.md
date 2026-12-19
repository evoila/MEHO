# Connector: Keycloak (keycloak-admin)

## Overview

`KeycloakConnector` is the typed connector for the Keycloak Admin REST
API. MEHO can use Keycloak as its own identity provider; this connector
manages a Keycloak through its Admin REST surface.

G3.13-T1 (#1393) shipped the **substrate**: the connector class, the
admin credential loader, `fingerprint()`, and dual registry registration.
G3.13-T2 (#1394) layers the **six curated read ops** onto that surface
(realm/client/client-scope/user/role-mapping); T3 (#1395) adds the CLI
verbs + onboarding docs. G3.13-T4 (#1406) adds the **nine approval-gated
write ops** (realm/client/client-scope/protocol-mapper/user/role-mapping
creates + updates + reset-password) that retire the consumer's five
Keycloak bootstrap scripts; `idp.create` is deferred (not exercised by
those scripts). #2843 extends the read surface to **eight** by adding the
`role` group (`role.list` + `role.users`) for realm-role access review.
#3280 adds the **group-lifecycle surface**: two reads (`group.list` +
`group.member.list`, taking the read surface to **ten**) and four
approval-gated writes (`group.create` with attributes, `group.update_attributes`,
`group.member.add`, `group.member.remove`, taking the write surface to
**thirteen**) so a tenant's role groups — the backplane's tenant-claim
primitive — can be bootstrapped governed. #3944 adds three **destructive**
deletes (`user.delete`, `group.delete`, `client.delete`, taking the write
surface to **sixteen**). Removing access when an event, a contract or a job
ends is then audited, and a second person must approve it. #3851 adds
`user.logout` (taking the write surface to **seventeen**): it ends all live
sessions of one user, so their refresh tokens stop working at once. #3886 adds a
fourth destructive delete, `realm.delete` (write surface **eighteen**), so a
short-lived realm (a test run, a demo, a failed set-up) is removed through
MEHO too, not by a direct API call. #4940 adds `user.disable` and
`user.enable` (write surface **twenty**): they turn an account off and on
without deleting it.
`user.check_login` tests one login with a password from Vault and answers
only `accepted`, `refused` or `error`, so an operator can prove a password
change worked (the new password is accepted, the old one refused) without a
`curl` call outside MEHO.
`keycloak.authflow.ensure_approval_flow` and the read
`keycloak.identity_provider.list` set up the
approval sign-in flow, `keycloak.authflow.ensure_passkey_code_skip`
changes the browser sign-in flow for passkeys, and
`keycloak.authflow.ensure_approval_touch` gives the console client the
login flow with the passkey touch level. Three more safe reads show the
login setup: `keycloak.auth_flow.step.list`, `keycloak.required_action.list`
and `keycloak.events.config.get`. Two more reads, `keycloak.user.get` and
`keycloak.user.sessions`, show one user's state after a logout or a password
reset. Two more, `keycloak.user.lock_status` and
`keycloak.realm.lock_settings`, show whether a user is locked after failed
sign-ins. Two more, `keycloak.events.list` and `keycloak.admin_events.list`,
read the saved login events and admin events. In total the connector registers
51 operations: 21 `safe` reads and 30 writes that wait for
approval (26 `dangerous`, 4 `destructive`).
`keycloak.user.required_actions.update` makes a user set up a one-time code
(OTP) at the next login, and `keycloak.user.otp_status` shows who has one
(see "One-time code set-up").

Registry v2 triple: `(product="keycloak", version="26.x",
impl_id="keycloak-admin")`, plus the `(keycloak, "", "")` wildcard so a
fresh target with no asserted version still resolves.

## Key types

- `KeycloakConnector` (`connectors/keycloak/connector.py`) — the
  `HttpConnector` subclass. Holds a per-target admin-token cache with
  TTL-driven refresh and an injectable admin-credential loader. Exposes a
  thin bound-method shim per read op (`realm_get`, `client_list`,
  `client_get`, `client_scope_list`, `user_list`, `role_mapping_get`,
  `role_list`, `role_users`, `group_list`, `group_member_list`,
  `identity_provider_list`, `auth_flow_step_list`, `required_action_list`,
  `events_config_get`, `user_lock_status`, `realm_lock_settings`) and
  per write op (`realm_create`/`realm_update`, `client_create`/
  `client_update`, `client_scope_create`, `protocol_mapper_create`,
  `user_create`/`user_reset_password`, `role_mapping_assign`,
  `group_create`, `group_update_attributes`, `group_member_add`,
  `group_member_remove`, `user_delete`, `group_delete`, `client_delete`,
  `user_logout`, `user_disable`, `user_enable`,
  `client_scope_protocol_mapper_update`, `realm_delete`, `user_check_login`,
  `role_mapping_client_assign`, `role_mapping_client_remove`, `user_update`,
  `user_credential_delete`,
  `authflow_ensure_approval_flow`, `authflow_ensure_passkey_code_skip`,
  `authflow_ensure_approval_touch`),
  the `_get_admin_json` / `_get_admin_list` GET
  helpers (object vs array responses), and the `_write_admin` mutating
  helper (POST/PUT/**DELETE**) plus the `_find_client_uuid` /
  `_find_user_uuid` / `_find_realm_role` / `_find_group` / `_user_in_group`
  name→UUID + membership resolvers.
- `GROUP_WRITE_OPS` + the group write handlers
  (`connectors/keycloak/ops_write_groups.py`, metadata table in
  `ops_write_groups_schemas.py`) — the four approval-gated group-lifecycle
  ops (#3280). `group.create` treats HTTP 409 as an idempotent
  `already_exists`; the membership ops pre-read `_user_in_group` for an
  idempotent `unchanged` result. `KeycloakGroupNotFoundError` is raised
  when a group name/UUID resolves to nothing.
- `DELETE_WRITE_OPS` (`ops_write_delete_schemas.py`), the delete handlers
  and approval-card blocks (`ops_write_delete.py`), and the shared lookup +
  guards (`ops_write_delete_lookup.py`) — the three destructive deletes
  (#3944). A guard raises `KeycloakDeleteRefusedError` with a stable `code`;
  `KeycloakDeleteVerificationError` means the object could still be read
  after the DELETE. The realm delete (#3886) has its row in the same table
  and its guards, approval card and handler in `ops_write_realm_delete.py`.
- `KeycloakOp` + `READ_OPS` (`connectors/keycloak/ops_read.py`) — the
  op-metadata dataclass and the ten-op read registration table (the bind9 /
  pfSense `ops`-table precedent). `WHEN_TO_USE_BY_GROUP` maps each op
  group to its curated selection blurb.
- `WRITE_OPS` (`connectors/keycloak/ops_write_schemas.py`, re-exported by
  `ops_write.py`) + the write handlers (`connectors/keycloak/ops_write.py`) —
  the nine original approval-gated write ops plus `user.logout` (#3851),
  with `GROUP_WRITE_OPS`, `DELETE_WRITE_OPS` and `USER_ENABLED_OPS`
  (`ops_write_user_enabled_schemas.py`; handlers in
  `ops_write_user_enabled.py`) and `SCOPE_MAPPER_OPS`
  (`ops_write_scope_mapper_schemas.py`; handler in
  `ops_write_scope_mapper.py`) spliced in,
  reusing the `KeycloakOp` dataclass.
  Every op is `requires_approval=True`; a create treats HTTP 409 as an
  idempotent success; `user.create`/`user.reset_password` source the
  password through the credential-backend seam via
  `_read_password_from_vault` (never inline).
  `WHEN_TO_USE_WRITE_BY_GROUP` carries the write groups' blurbs (keyed with
  a `_write` suffix so they never collide with the read groups when
  `register_operations` merges both maps).
- `LOGIN_CHECK_OPS` + `keycloak_user_check_login`
  (`connectors/keycloak/ops_login_check.py`) — the login test op, its
  group text (`WHEN_TO_USE_LOGIN_CHECK_BY_GROUP`) and its approval card.
  It reuses `_read_password_from_vault` from `ops_write.py`.
- `USER_REQUIRED_ACTION_OPS` + `keycloak_user_required_actions_update` +
  `keycloak_user_otp_status` (`connectors/keycloak/ops_user_required_actions.py`)
  — the one-time code ops and the approval card of the write.
- `LOGIN_USER_WRITES` + `login_user_park_reason` + `refuse_login_user_of_write`
  + `refuse_login_user_in_realm` (`connectors/keycloak/ops_user_login_guard.py`)
  — the sign-in user check that the user writes which can lock MEHO out
  share with `user.delete` (see "Writes that could lock MEHO out").
- `KeycloakWriteResult` (`connectors/keycloak/connector.py`) — the
  status + `Location` + `conflict` outcome of a mutating request;
  `created_uuid()` parses the new object's UUID out of `Location`.
- `redact_secret_fields` (`connectors/keycloak/redaction.py`) — the
  recursive scrubber every read handler runs its response through. The
  connector's trace mask (`KeycloakConnector.trace_response_body`) runs
  the same scrubber on every recorded Admin REST answer.
- `KeycloakCredentialSecretEndpoint` / `KeycloakClientSecretSourceEndpoint`
  (`connectors/keycloak/secret_endpoint.py`) — the secret broker's `keycloak`
  kind: sets a user password from a broker move, and reads a confidential
  client's secret only as a move source, so the value goes straight to the
  sink store and never into an operation result. See
  [connectors-secret-broker.md](connectors-secret-broker.md).
- `KeycloakClientCredentials` / `KeycloakPasswordCredentials`
  (`connectors/keycloak/session.py`) — the two admin-credential shapes
  (tagged union `KeycloakAdminCredentials`).
- `KeycloakTargetLike` — structural Protocol the concrete `Target` model
  satisfies; adds `extras` (carrying the realm names) to the common
  REST-target shape.
- `RealmConfig` — the resolved `(admin_realm, managed_realm)` pair.
- `KeycloakManagedRealmMissingError` — raised by `resolve_realm_config`
  when the target names no managed realm. It is a `ValueError`.
- `KeycloakAdminTokenError` — raised when the token-endpoint round-trip
  fails or returns no usable `access_token`. On a non-2xx it echoes
  Keycloak's `{error, error_description}` (RFC 6749 §5.2 — both non-secret)
  so a bad secret, a client not allowed the grant, and a wrong realm are
  distinguishable from the error string alone, no backplane logs needed
  (#1474). The detail is echoed **only** for a genuine OAuth2 token error —
  an `application/json` body whose `error` is one of the six RFC 6749 §5.2
  codes — so an unrelated gateway/proxy JSON envelope (whose
  `error_description` is not schema-bound to be non-secret) never injects
  noise or leaks a value. Any other body adds no detail. An
  `error_description` that repeats the client secret or password the
  request sent (as is, or JSON, URL, form or HTML encoded) is left out
  whole; the `error` code stays. A transport error (for example
  `RemoteProtocolError`) is named by its type only and is not chained to
  the error, since its text can quote server bytes in any encoding.
- `KeycloakAmbiguousVaultPayloadError` — raised when the admin Vault
  secret carries neither credential shape.

## The admin-vs-operator credential split (load-bearing)

MEHO authenticates its own callers with operator-OIDC tokens that
Keycloak issues. The connector that *manages* Keycloak must **not**
authenticate through that path, or it could never bootstrap a freshly
deployed Keycloak whose operator-login clients are not yet configured
(a chicken-and-egg).

So the connector uses a **separate admin credential**:

1. The operator's validated JWT (`operator.raw_jwt`) authorises only an
   operator-context Vault KV-v2 read of the admin credential at the
   target's `secret_ref` (the locked
   Option A decision in `docs/architecture/connector-auth.md`).
2. The connector exchanges that admin credential at Keycloak's own token
   endpoint — `POST /realms/{admin_realm}/protocol/openid-connect/token`,
   form-encoded — for an admin access token.
3. The admin token is sent as `Authorization: Bearer <admin_token>` on
   every Admin REST call.

The operator's OIDC token is **never** sent to Keycloak. A unit test
(`test_admin_token_not_operator_token_used_on_admin_calls`) asserts the
operator JWT appears on no captured Keycloak request.

### Admin credential discriminator

The admin Vault secret carries one of two shapes; the loader picks the
grant from the payload (the same payload-shape discriminator the gh-rest
connector uses for App-vs-PAT):

| Vault fields present | Credential | Grant |
|---|---|---|
| `client_id` + `client_secret` | `KeycloakClientCredentials` | `client_credentials` |
| `username` + `password` (no client pair) | `KeycloakPasswordCredentials` | `password` on `admin-cli` |
| neither | `KeycloakAmbiguousVaultPayloadError` | — |

The password shape accepts an optional `client_id` field (default
`admin-cli`, Keycloak's public direct-access-grant client).

Every field the discriminator plucks is whitespace-stripped via
`strip_credential_value` before use — a `client_secret` stored with a
trailing newline would otherwise be sent verbatim and rejected as
`unauthorized_client` (#1474). The same strip guards the Vault-sourced
password the user-write op sets (`_read_password_from_vault`), which also
rejects a whitespace-only secret rather than setting an empty password.

## What a target needs

Extra settings: `managed_realm` (required, MEHO has no default; the check in `targets/required_extras.py` is unchanged) and `admin_realm` (optional, default `master`). Two ways to log in: `client` (`client_id`, `client_secret`) and `password` (`username`, `password`, and an optional `client_id` that defaults to `admin-cli`). Test read: `keycloak.realm.get`.
See [connector-target-form.md](connector-target-form.md).

## Control flow

- `auth_headers(target, operator)` — rejects any `auth_model` other than
  `shared_service_account` / `None`, then returns the admin Bearer via
  `_admin_token`.
- `_admin_token` — fail-closed on empty `operator.raw_jwt` *before* the
  cache lookup (a system caller must never get an authenticated caller's
  cached token); returns the cached token if fresh, but only after this
  caller's own Vault read of the admin secret passed once
  (`SecretReaders.ensure_read`); else mints via
  `_mint_admin_token` under a per-connector lock.
- `invalidate_credentials(target)` — drops the kept admin token and the list
  of callers whose Vault read passed. The dispatcher calls it after a failed
  login, and the target update route calls it when a connection field
  changes, so the next call reads the admin secret again.
- `_mint_admin_token` — loads the admin credential (operator-context
  Vault read), POSTs the form body to the token endpoint with no
  `Authorization` header, parses `access_token` + `expires_in`, and
  caches with `effective_ttl = expires_in - 30s` (floored at 1s).
- `fingerprint(target, operator)` — mints the admin token, GETs
  `/admin/realms/{managed_realm}`, and surfaces `realm` / `enabled` /
  `ssl_required` / `login_theme` + the resolved realm pair under
  `extras`. Best-effort server version from `/admin/serverinfo`
  (`systemInfo.version`); a 404 there leaves `version=None` but keeps
  `reachable=True`. A `None` operator falls back to the synthesised
  system operator, which fails closed at the live Vault read (surfaced as
  `reachable=False`). With `KEYCLOAK_ANSWER_REALM` on and a nonempty
  answered `realm` that is not the managed realm, `extras` also has
  `realm_name_differs`. A target read (`meho targets describe`, the target
  list) leaves that line out of a saved Keycloak probe while the switch is
  off (`shown_fingerprint` in `targets/keycloak_realm_warnings.py`). The
  saved probe's own `product` decides this, not the target's current
  product. A probe of another product keeps its `extras` as they are. The
  measurement of this probe field and its switch is tracked in #6639.
- `probe(target)` — delegates to `fingerprint`; one admin round-trip
  covers reachability + admin-auth validity.
- `register_operations()` — walks `READ_OPS`, `WRITE_OPS`,
  `LOGIN_CHECK_OPS`, `APPROVAL_FLOW_OPS`, `PASSKEY_CODE_SKIP_OPS`,
  `IDENTITY_PROVIDER_OPS` and `EVENT_OPS`,
  resolves each `handler_attr` to a bound method, looks the group's
  `when_to_use` up in the merged `WHEN_TO_USE_BY_GROUP` ∪
  `WHEN_TO_USE_WRITE_BY_GROUP` ∪ `WHEN_TO_USE_LOGIN_CHECK_BY_GROUP` ∪
  `WHEN_TO_USE_AUTHFLOW_BY_GROUP` ∪ `WHEN_TO_USE_IDENTITY_PROVIDER_BY_GROUP` ∪
  `WHEN_TO_USE_EVENTS_BY_GROUP`
  (a missing entry is a hard error), and
  upserts via `register_typed_operation`. Idempotent across restarts.
- `_write_admin(target, method, path, *, operator, json, idempotent_conflict=True)`
  — the mutating POST/PUT/DELETE helper. Rejects non-mutating verbs, never
  retries (a 5xx on a write must surface, not re-fire), and — when
  `idempotent_conflict` — swallows an HTTP 409 into a
  `KeycloakWriteResult(conflict=True)` rather than raising.
- `_find_client_uuid` / `_find_user_uuid` / `_find_realm_role` — the
  name→UUID (and role-name→representation) resolvers the write handlers
  call before keying a mutation on the object's UUID.
- `_find_group(target, realm, name, parent_id, *, operator)` — resolves a
  group by `(parent, name)` to its brief representation (id + path), scoped
  to the level (top-level vs a parent's children); backs `group.create`'s
  409 id-resolution and the group write ops' name resolution.
- `_user_in_group(target, realm, user_id, group_id, *, operator)` — reads
  the user's group membership so the membership writes report an idempotent
  `unchanged` result without re-issuing the mutation.

## Read ops (G3.13-T2, extended by #2843 + #3280)

Fourteen `safety_level="safe"` / `requires_approval=False` read ops in this
table. `keycloak.user.get` and `keycloak.user.sessions` are described more
with the user reads below, and the two lock reads in "Lock status reads".
Four more reads are not in this table: `keycloak.identity_provider.list`
(described with the approval sign-in flow) and three in "Login setup reads"
below. All are tagged `read-only` and dispatch via the admin-auth path. The
realm is the target's `managed_realm` (no per-op realm param). The `max` of
`keycloak.client.list`, `keycloak.user.list`, `keycloak.group.list` and
`keycloak.group.member.list` is a whole number from 1 to 1000; anything else
(also `-1`, which Keycloak reads as "no limit") is refused before a request
goes out. These four ops read page by page (`first`/`max`, 100 rows a page)
up to `max`, or 1000 rows when `max` is not given, and return
`{rows, total, complete}`. They ask for one row more than the limit, so
`complete` is `false` only when more rows are left. A page that is not a JSON
array, or that fails, fails the op; a list is never cut short without saying
so. Every Keycloak answer the connector reads itself (list reads, the
token request, the login check) goes through the shared response byte cap,
like the answers of `_get_json`:

| op_id | Admin REST API | returns |
|---|---|---|
| `keycloak.realm.get` | `GET /admin/realms/{realm}` | realm config |
| `keycloak.client.list` | `GET .../clients` (`?clientId=`/`?max=`) | `{rows, total, complete}` |
| `keycloak.client.get` | `GET .../clients/{id}` | one client (flows, redirect URIs, mappers) |
| `keycloak.client_scope.list` | `GET .../client-scopes` | `{rows, total}` |
| `keycloak.user.list` | `GET .../users` (`?username=`/`?max=`) | `{rows, total, complete}`, no credentials |
| `keycloak.user.get` | `GET .../users/{user-id}` and `.../credentials` | one user's state, credential type and date only |
| `keycloak.user.sessions` | `GET .../users/{user-id}/sessions` | `{count, sessions}`, no session id, no token |
| `keycloak.user.lock_status` | `GET .../attack-detection/brute-force/users/{user-id}` | `{locked, numFailures, numTemporaryLockouts, lastFailure}`, no IP address |
| `keycloak.realm.lock_settings` | `GET /admin/realms/{realm}` | the realm's lock rules only |
| `keycloak.role_mapping.get` | `GET .../users/{id}/role-mappings` | realm + client role mappings |
| `keycloak.role.list` | `GET .../roles` | `{rows, total}` — realm role catalogue |
| `keycloak.role.users` | `GET .../roles/{role-name}/users` | `{rows, total}`, no credentials — role members |
| `keycloak.group.list` | `GET .../groups` (or `.../groups/{group-id}/children`) | `{rows, total, complete}` — `brief=false` includes attributes |
| `keycloak.group.member.list` | `GET .../groups/{group-id}/members` | `{rows, total, complete}`, no credentials — group members |

`keycloak.group.list` lists top-level groups, or a parent's children when
`parent_id` is set. Keycloak's default group projection is **brief** and
omits `attributes` — pass `brief=false` to include the `tenant_id` /
`tenant_role` a role group carries (what an identity-bootstrap flow reads
back to verify a group is attributed correctly). `group.member.list` keys
on the group's internal UUID.

`client.get` / `role_mapping.get` take the **internal UUID** (`id`), not
the human `clientId` / `username` — discover it via the matching `.list`
op first. `role.users` is the exception: it keys on the role **name**
(from `role.list`), not a UUID. `role.list` + `role.users` are the
access-review pair — "which realm roles exist?" and "who holds role X?" —
the reverse direction of the per-user `role_mapping.get`. Keycloak returns
`role.users` sorted by username, its default first page (100 members); a
larger role is capped at that page.

### Secret redaction

Every handler runs its response through `redact_secret_fields` before
returning, so the value of `secret` (confidential-client secret),
`credentials` / `value` / `secretData` / `credentialData` (user
credential material), **and** the generic credential key spellings
(`password` / `client_secret` / `token` / `private_key` / … — the same set
the generic params-echo default scrubs) is replaced with `***REDACTED***`
— recursively and case-insensitively, including secrets nested inside
protocol mappers, identity-provider configs, or a `smtpServer` map. The
`password` coverage matters because a `RealmRepresentation.smtpServer` is a
`Map<String,String>` carrying the SMTP relay password under the `password`
key, and a representation is `additionalProperties: true`. The scrub
happens at the connector boundary (not the broadcast layer) because these
are config reads where the secret is incidental: it must never enter the
synchronous `OperationResult` the caller receives.
The write surface redacts secret *inputs* at the classification layer per
the general posture (see "Write ops" below).

The flight recorder stores the vendor answer of each recorded call, before
the handler's scrub runs. So the connector masks the trace body too:
`KeycloakConnector.trace_response_body` (`connectors/keycloak/connector.py`)
parses the Admin REST answer and returns `redact_trace_fields(payload)`:
the same scrub the result gets, plus personal fields that an op leaves out
of its result (today `lastIPFailure`, the IP address of a user's last failed
sign-in). The stored trace and the agent copy of it show `***REDACTED***`
for these fields. This covers every admin read
that goes through the recorded `_get_admin_json` path: the curated read
ops, and the client reads inside `keycloak.client.update`, the client
delete lookup and the realm delete. An empty answer is recorded as it is; an
answer that is not JSON is replaced by a fixed marker. A realm answer whose
name MEHO has not checked yet is replaced by the same marker: the realm name
check (the read of the realm before the name is compared), and the three
realm reads of `keycloak.authflow.ensure_passkey_code_skip`. A read is marked
this way with `managed_realm_check.unchecked_realm_answer()`; the hook asks
`realm_answer_unchecked()`. The shared trace
engine (`docs/codebase/redaction.md`) still runs on what the hook returns
and masks secret-named fields by name as well.
`tests/test_connectors_keycloak_trace_mask.py` dispatches
`keycloak.client.get` and `keycloak.user.lock_status` with the recorder on
and checks that a made-up client secret and the failure IP are in neither
the stored trace nor the agent copy.

## User state reads (`ops_user_state.py`)

Two `safe` reads in the `user` group. Both take `id` (the user's UUID) or
`username` (an exact match, not the "contains" search of `user.list`). A user
that does not exist raises `KeycloakUserNotFoundError` ("user not found").

- `keycloak.user.get` reads `GET .../users/{user-id}` and
  `GET .../users/{user-id}/credentials`. The result is `{id, username,
  enabled, emailVerified, requiredActions, notBefore, createdTimestamp,
  credentialDates: [{type, createdDate}]}`. Only these fields are copied out
  (an allow-list): never `secretData`, `credentialData` or `value`. The list
  is named `credentialDates` because MEHO hides every answer field named
  `credentials`. For a `password` credential, `createdDate` is when the
  password was last set.
- `keycloak.user.sessions` reads `GET .../users/{user-id}/sessions`. The
  result is `{userId, count, sessions: [{started, lastAccess, ipAddress,
  clients}]}`. No session id and no token. A user with no session gives
  `count: 0`. Offline sessions are not read.

All times are ISO 8601 in UTC. Keycloak gives `notBefore` in seconds and the
other times in milliseconds; a `notBefore` of 0 (never set) is `null`. Use
both after `keycloak.user.logout` or `keycloak.user.reset_password` to check
the result. A failed read, or a body of the wrong shape, is an error, never
an empty answer.

## Lock status reads (`ops_lock_status.py`)

Keycloak shows "Invalid username or password" for a wrong password and for an
account locked after too many failed sign-ins. Two `safe` reads tell them
apart:

- `keycloak.user.lock_status` takes `id` or an exact `username`. It reads
  `GET .../attack-detection/brute-force/users/{user-id}`. The result is
  `{userId, locked, numFailures, numTemporaryLockouts, lastFailure}`. The IP
  address of the last failure (`lastIPFailure`) is personal data and is never
  returned. The trace mask hides it in the flight recorder trace too.
  `lastFailure` is ISO 8601 UTC, or `null` when it is absent, null or 0 (no
  failure yet). A negative number, or one that is not a finite date, is an
  error: it never reads as "no failure".
- Keycloak 26 answers the lock status read with 200, `disabled: false` and
  zero counts for an id it does not know. So with an `id`, the op first reads
  `GET .../users/{user-id}`. That read gives 404 for an unknown id, and the op
  raises "user not found". With a `username`, the exact-match lookup already
  finds the user.
- Keycloak gives the same "not locked, zero counts" answer for every user
  when the realm's lock is off. The op's `output_shape` text says so: check
  `bruteForceProtected` in `keycloak.realm.lock_settings`.
- An answer without the `disabled` flag is an error, never "not locked". A
  count or `lastFailure` of the wrong type is an error too.
- `keycloak.realm.lock_settings` reads the realm and copies only the lock
  rules: `bruteForceProtected`, `permanentLockout`, `failureFactor`,
  `waitIncrementSeconds`, `maxFailureWaitSeconds`, `maxDeltaTimeSeconds` and
  the quick-login fields. Each field is checked: a flag must be a boolean and
  a number an integer. An absent field is `null`; a field of the wrong type is
  an error. `bruteForceProtected` is the exception: absent or `null` is an
  error too, so the caller always knows if the lock is on.
- The integration test `tests/integration/test_keycloak_lock_reads_e2e.py`
  runs both reads on the real Keycloak container: counts after failed
  sign-ins, the lock, an unknown id, and the lock settings on and off.

Keycloak does not say until when a temporary lock lasts. Not built here: an
unlock operation.

## Write ops (G3.13-T4, extended by #3280)

Approval-gated write ops (`requires_approval=True`), all
dispatching via the admin-auth path, all keyed on the object's **UUID**:

| op_id | safety | Admin REST API |
|---|---|---|
| `keycloak.realm.create` | dangerous | `POST /admin/realms` |
| `keycloak.realm.update` | dangerous | `PUT .../realms/{realm}` |
| `keycloak.client.create` | dangerous | `POST .../realms/{realm}/clients` |
| `keycloak.client.update` | dangerous | `PUT .../clients/{id}` |
| `keycloak.client_scope.create` | dangerous | `POST .../client-scopes` |
| `keycloak.protocol_mapper.create` | dangerous | `POST .../clients/{id}/protocol-mappers/models` |
| `keycloak.user.create` | dangerous | `POST .../realms/{realm}/users` |
| `keycloak.user.reset_password` | dangerous | `PUT .../users/{id}/reset-password` |
| `keycloak.role_mapping.assign` | dangerous | `POST .../users/{id}/role-mappings/realm` |
| `keycloak.group.create` | dangerous | `POST .../groups` (or `.../groups/{group-id}/children`) |
| `keycloak.group.update_attributes` | dangerous | `PUT .../groups/{group-id}` |
| `keycloak.group.member.add` | dangerous | `PUT .../users/{user-id}/groups/{groupId}` |
| `keycloak.group.member.remove` | dangerous | `DELETE .../users/{user-id}/groups/{groupId}` |
| `keycloak.user.delete` | destructive | `DELETE .../users/{user-id}` |
| `keycloak.group.delete` | destructive | `DELETE .../groups/{group-id}` |
| `keycloak.client.delete` | destructive | `DELETE .../clients/{client-uuid}` |
| `keycloak.user.logout` | dangerous | `POST .../users/{user-id}/logout` |
| `keycloak.user.disable` | dangerous | `GET` then `PUT .../users/{user-id}` (`enabled: false`) |
| `keycloak.user.enable` | dangerous | `GET` then `PUT .../users/{user-id}` (`enabled: true`) |
| `keycloak.client_scope.protocol_mapper.update` | dangerous | `GET` then `PUT .../client-scopes/{client-scope-id}/protocol-mappers/models/{id}` |
| `keycloak.role_mapping.client.assign` | dangerous | `POST .../users/{user-id}/role-mappings/clients/{client-id}` |
| `keycloak.role_mapping.client.remove` | dangerous | `DELETE .../users/{user-id}/role-mappings/clients/{client-id}` |
| `keycloak.user.update` | dangerous | `PUT .../users/{user-id}` |
| `keycloak.user.credential.delete` | dangerous | `DELETE .../users/{user-id}/credentials/{credentialId}` |
| `keycloak.realm.delete` | destructive | `DELETE /admin/realms/{realm}` |
| `keycloak.authflow.ensure_passkey_code_skip` | dangerous | `POST .../authentication/flows/browser/copy`, then `PUT .../realms/{realm}` |
| `keycloak.authflow.ensure_approval_flow` | dangerous | `.../authentication/flows` and the client `PUT` (see "Approval sign-in flow and identity providers") |
| `keycloak.authflow.ensure_approval_touch` | dangerous | `.../authentication/flows`, step settings, the realm `PUT`, the client's mapper and `PUT` (see "Console touch flow") |
| `keycloak.user.check_login` | dangerous | `POST /realms/{realm}/protocol/openid-connect/token` (see "Login test") |
| `keycloak.user.required_actions.update` | dangerous | `PUT .../users/{user-id}` (see "One-time code set-up") |

To make a machine login for an agent seat, with its secret stored in Vault
and optionally placed in a file on a host, use the three-step recipe in
[connectors-secret-broker.md](connectors-secret-broker.md), "Ops example — a
machine login for an agent seat". Step 1 is `keycloak.client.create`, which never returns
the secret.

Seven more writes are `dangerous` because they can change who gets which
tenant rights, or how strong a sign-in is. MEHO reads the rights from the
login token, and these writes change what goes into it, who can sign in as
whom, or what a sign-in asks for:

- `user.create`: the new user can carry a `groups` list and attributes.
- `client.create` and `client.update`: a client carries the mappers and
  scopes that fill the token.
- `protocol_mapper.create`: a mapper decides the claims, also `tenant_id`
  and `tenant_role`.
- `client_scope.protocol_mapper.update`: the same, for a mapper on a client
  scope. It is also a change of rights, so its approval rules are stricter
  (see "Change a protocol mapper of a client scope").
- `user.reset_password`: it sets the password of any user of the realm.
- `user.required_actions.update`: taking a required action away (for
  example the one-time code set-up) makes a user's sign-in weaker.

The first five are also changes of rights (next section): an admin (a
tenant admin or a platform admin) approves each call in the web console,
and an Operator cannot.
The test `backend/tests/test_keycloak_identity_write_approvers.py` checks
both rules for the first five. `user.required_actions.update` is
`dangerous` and a change of rights too. The test of the one-time code
set-up checks that it is `dangerous`.

### Writes that are changes of rights

A Keycloak write that can change what a login token says, who has which
role, who may sign in, or how strong a sign-in is, is a change of rights.
For such a write:

- every call waits for approval, also an admin's own call in the web
  console. In MEHO's own login realm only a platform admin approves it,
  and may be the one who asked there;
- every other call waits: a token call (command line, REST, MCP), also the
  admin's own token, an agent's call and an Operator's call;
- only an admin (a tenant admin or a platform admin) approves a waiting
  call, with a click in the web console; the admin may be the requester,
  or a person behind the agent that asked. An Operator cannot. In MEHO's
  own login realm only a platform admin makes such a write alone in the
  web console, or approves it; a tenant admin's call waits. One platform
  admin is enough there: the platform admin who asked may approve the
  request, whatever way they asked (#7651). A write that can change the
  approval sign-in (`approval_sign_in_writes.py`) never runs alone there;
  it waits, and a platform admin approves it, also the one who asked or a
  person behind the login that asked. In the
  login realm the guard of `ops_meho_own_login_guard.py` refuses many of
  these writes first, before any wait, and no approval lets them run; the
  rule here holds for the writes the guard lets through. A card names
  the client only as Keycloak returned it; a failed read leaves the card
  without a client, and the write counts as one on an approval client.
  The sign-in clients are the CLI and web approval clients, the console
  login client and the client of the Keycloak admin API
  (`KEYCLOAK_ADMIN_CLIENT_ID`), compared without letter case. Such a write
  is a `client.update` of a sign-in client, or one that sets the
  `clientId` of one; a `client.create` with the `clientId` of one; a
  `client.delete` of one (the delete card names the client); a protocol
  mapper on one or of a sign-in claim; a scope mapper of a sign-in claim;
  and a `realm.update` of other keys than names, mail, events and
  languages;
- a standing grant, an older grant row and a run approval never cover it:
  each call that waits needs its own approval;
- no operation setting turns its approval off. An edit that tries is
  refused (`approval_off_rights_change`), and a floor in
  `operations/op_policy.py` keeps approval on when an older override row
  turned it off. This holds for every registered change of rights, not
  only the Keycloak ones.

`connectors/keycloak/rights_changes.py` holds the decision for every
Keycloak write, with the reason:

| Write | Change of rights? | Why |
|---|---|---|
| `realm.create` | yes | the realm body can hold users, groups, roles, clients, mappers and default roles |
| `realm.update` | yes | realm settings decide default roles and groups, default client scopes, self sign-up and which user details a user may change |
| `client.create` | yes | a client carries protocol mappers, scopes, full scope and a service account login |
| `client.update` | yes | changes mappers, scopes, full scope, service account, redirect URIs, secret and login settings |
| `client_scope.create` | yes | a client scope carries protocol mappers and role scope mappings |
| `protocol_mapper.create` | yes | a mapper decides which claims a token holds |
| `client_scope.protocol_mapper.update` | yes | changes a protocol mapper of a client scope, which decides which claims a token holds |
| `user.create` | yes | the new user can carry groups, roles and attributes that mappers read |
| `user.reset_password` | yes | a new password for a login is a change of rights; an admin approves it |
| `role_mapping.assign` | yes | gives a user realm roles |
| `role_mapping.client.assign` | yes | gives a user roles of a client |
| `user.update` | yes | changes a user's user name and email, which tokens carry and which a login or a password reset uses |
| `user.credential.delete` | yes | removes a user's passkey or one-time code, so it changes how that login signs in |
| `user.enable` | yes | turns a login on, so it decides who may sign in |
| `user.required_actions.update` | yes | sets the steps a user must do at the next sign-in, such as setting up a passkey or a one-time code, so it changes how strong that sign-in is |
| `group.member.add` | yes | puts a user into a group and gives them its roles |
| `group.update_attributes` | yes | group attributes fill the tenant claims of every member |
| `authflow.ensure_approval_flow` | yes | maps the `acr` name `meho-approve` to a sign-in level; MEHO reads that `acr` claim of a token to accept an approval |
| `authflow.ensure_approval_touch` | yes | adds or changes the client's `amr` protocol mapper, which puts a claim into every token, and maps the `acr` name `meho-touch` to a sign-in level |
| `authflow.ensure_passkey_code_skip` | yes | binds MEHO's own copy of the browser sign-in flow, so it changes the steps and the strength of every sign-in in the realm |
| `user.check_login` | no | tests one sign-in and changes nothing |
| `user.logout`, `user.disable`, `user.delete` | no | they only take away |
| `group.create` | no | a new group has no members; adding one is `group.member.add` |
| `group.member.remove`, `role_mapping.client.remove`, `group.delete`, `client.delete`, `realm.delete` | no | they only take away |

The core has no ingested (spec-based) Keycloak operations, so the table
covers the typed writes only. `backend/tests/test_keycloak_rights_change_writes.py`
fails when a Keycloak write is on neither side of the table, so a new
write needs this decision in the same pull request. It counts every
operation that is not a `safe` read without approval tagged `read-only`,
so a write registered as `safe` is on the list too. The same test checks,
for each change of rights, that the requester cannot approve it, that a
standing grant and a run approval do not clear the wait, and that an
agent's call waits.

Every "yes" write is registered with `register_rights_change_op`, so the
rule holds in every realm, not only in MEHO's own login realm. Six writes
of one login or one group are also registered with `register_grant_op`
(`GRANT_OPS` in `ops_write_grant.py`): `group.member.add`,
`role_mapping.assign`, `role_mapping.client.assign`, `user.update`,
`user.credential.delete` and `group.update_attributes`. That adds the
checks of who the change is for (see "Changes of rights:
the login is never its own approver" in [approvals.md](approvals.md)).
Both functions add the per-call mark, so no connector has to set it a
second time.

**How MEHO decides that a group change gives platform admin rights.**
`group.member.add` and `group.update_attributes` count as "gives platform
admin" (the grant fact `platform_admin`) when the group or a parent group
has the attribute `platform_admin=true`, when the group is
`MEHO-Platform-Admins` or its path is under `/MEHO-Platform-Admins/`, when
the group gives the realm role named exactly as in `JWT_PLATFORM_ADMIN_ROLE_NAME`, with the same letter case (when set,
read from `role-mappings/realm/composite`), or when the new attributes of
`group.update_attributes` set `platform_admin`. The name alone never
decides. When MEHO cannot read the group, a parent group or its roles, the
fact is unknown and a platform admin must approve. The run reads the group
again with the same rule (`ops_write_grant_platform.py`).

**Every Keycloak write in the login realm needs a platform admin.**
In MEHO's own login realm, a platform admin approves every Keycloak write.
The card asks for a platform admin with its own reason unless every key
the write sets is on a short list of keys that cannot touch sign-in or
rights. The list is `HARMLESS_KEYS` in `ops_write_login_realm_rule.py`,
and it is the only place. The three writes of that list are changes of
rights, and in the login realm every change of rights needs a platform
admin (`_check_login_realm_approver` in `operations/grant_approval.py`),
so a write of harmless keys needs one too.

The same rule holds in `master` (Keycloak's admin realm) and in the
target's `admin_realm`. A Keycloak admin in `master` can change every realm,
also the one of MEHO's own login. The target's admin realm holds the login
MEHO uses for that target. In this part, "the login realm" means all of
these realms (`is_login_realm_name` in `ops_write_grant.py`; letter case
and spaces at the ends do not count).


| Write | Harmless keys | Params that only name the object |
|---|---|---|
| `keycloak.realm.update` | `displayName` in `representation` | `realm` |
| `keycloak.client.update` | `name`, `description` in `representation` | `client_id`, `id` |
| `keycloak.user.update` | `firstName`, `lastName` in `changes` | `id`, `username` |

A key that is not on the list counts as strict, and so does any other
param with a value (for example `smtp_password_secret_ref`). A write with
no keys to set is strict too. `register_login_realm_rule` adds a last step
(`register_preview_last_step`) to the approval card of every Keycloak
write in `RIGHTS_CHANGE_OPS` and `NOT_RIGHTS_CHANGE_OPS`:

- It puts `harmless_keys_only` (`HARMLESS_KEYS_ONLY`) on the `grant` block,
  in every realm.
- In the login realm, when the call sets a key that is not harmless and
  the other checks below found no reason, it sets `platform_admin` with
  the reason "In MEHO's own login realm, in master and in the target's
  admin realm, a platform admin approves every Keycloak write that sets
  more than a display name or a description."
- A write with no `grant` block of its own gets one here, and is
  registered for the approval check (`register_grant_op`). A write of
  `NOT_RIGHTS_CHANGE_OPS` is registered with `per_call=False`: in another
  realm it stays what it was, not a change of rights.
- A write without a per-call mark also gets a check by its params
  (`register_grant_cover_check` in `operations/grant_cover_check.py`).
  When the call changes the login realm and sets more than harmless keys,
  no standing grant and no run approval clears it: the policy gate looks
  neither up, and the call waits for a person, so the card asks for a
  platform admin. A call with no params, and a check that fails, wait
  too. In another realm a grant clears it.

The realm is the `realm` param for `realm.create` (also the `realm` of its
representation), `realm.delete`, `realm.update` and `user.check_login`,
else the realm the target manages, by the name Keycloak answers with
(`is_login_realm`). A realm that a param names is judged the same way:
MEHO reads `GET /admin/realms/{realm}` and compares the name in the answer
(`named_realm_is_protected` in `ops_write_grant.py`), because a Keycloak
database can match a realm name without letter case or accents. When MEHO
cannot read it, or cannot read which realms its own login uses, the realm
counts as the login realm.

For `realm.create`, a realm that Keycloak does not know yet (HTTP 404) is
judged by its name as typed. So the params check of `realm.create`
(`realm_params.py`, `is_plain_realm_name`) allows only plain ASCII
characters in the new name (`realm` and `representation.realm`): letters
`a` to `z` and `A` to `Z`, digits, the space and the other ASCII signs that
`realm_name_problem` allows (all but `/`, `\`, `?`, `#` and `%`). A name
with a letter with an accent is refused before the call waits.

A `secret.move` whose source or sink is a `keycloak:` ref in the login
realm always needs a platform admin (`secret_move_grant`). For a side in
another realm, MEHO reads the target the ref names, to know its
`admin_realm`; when it cannot read that target, the side counts as one in
the login realm. MEHO calls no Keycloak for a `secret.move` before its run
checks the target, so it judges a side's realm by the name as typed: a
name that is not plain ASCII (`is_plain_realm_name`) counts as one in the
login realm. When a protected realm name (`protected_realm_names`: MEHO's
own login realms, `master` and the target's `admin_realm`) is not plain
ASCII, every side on that target counts as one in the login realm. A ref is a
client-secret source or a user-password sink by its address shape, the
same way as `build_keycloak_secret_endpoint`: a sink in a realm named
`clients` is still a sink. A user-password sink in the login realm also
names its login on the card: `for_login` is `true` and `user_id` is the
id MEHO reads for the user name. So the person whose password the move
sets never approves it, also when someone else asked. When MEHO cannot
read the login, `user_id` is `null` and the request cannot be approved.
When the name names another login at run start, the run is refused
(`GRANT_REASON_CHANGED`).

Right before an approved write runs, MEHO builds the card again. The run
is refused when the write now needs a stricter approval (for example the
realm became a login realm while the request waited), and nothing is
written. A request whose approved card has no `harmless_keys_only` fact
was approved before this rule: it is refused at run start, in every
realm, and must be sent again (`GRANT_REASON_OLD_CARD`).

Each write, and the tests in `tests/test_keycloak_login_realm_every_write.py` (for each one: in the login realm a
tenant admin's approval is refused; a platform admin's approval goes
through and the run check passes; when MEHO cannot read its login realms a
tenant admin is refused; in another realm a tenant admin approves, and the
run is refused when the realm becomes a login realm while the request
waits). `tests/test_keycloak_admin_realm_every_write.py` runs the same four
tests for each write in `master` and in the target's `admin_realm`; there
the last one makes the target's `admin_realm` the realm of the write while
the request waits. `tests/test_keycloak_login_realm_grants_and_password_sink.py`
tests the grant check for each write without a per-call mark, and the
login of a `secret.move` password sink:

| Write | In the login realm |
|---|---|
| `keycloak.authflow.ensure_approval_flow` | strict |
| `keycloak.authflow.ensure_approval_touch` | strict |
| `keycloak.authflow.ensure_passkey_code_skip` | strict |
| `keycloak.client.create` | strict |
| `keycloak.client.delete` | strict |
| `keycloak.client.update` | harmless with only `name` and `description`, else strict |
| `keycloak.client_scope.create` | strict |
| `keycloak.client_scope.protocol_mapper.update` | strict |
| `keycloak.group.create` | strict |
| `keycloak.group.delete` | strict |
| `keycloak.group.member.add` | strict |
| `keycloak.group.member.remove` | strict |
| `keycloak.group.update_attributes` | strict |
| `keycloak.protocol_mapper.create` | strict |
| `keycloak.realm.create` | strict |
| `keycloak.realm.delete` | strict (MEHO never deletes the login realm, `master` or the admin realm) |
| `keycloak.realm.update` | harmless with only `displayName`, else strict |
| `keycloak.role_mapping.assign` | strict |
| `keycloak.role_mapping.client.assign` | strict |
| `keycloak.role_mapping.client.remove` | strict |
| `keycloak.user.check_login` | strict |
| `keycloak.user.create` | strict |
| `keycloak.user.credential.delete` | strict |
| `keycloak.user.delete` | strict |
| `keycloak.user.disable` | strict |
| `keycloak.user.enable` | strict |
| `keycloak.user.logout` | strict |
| `keycloak.user.required_actions.update` | strict |
| `keycloak.user.reset_password` | strict |
| `keycloak.user.update` | harmless with only `firstName` and `lastName`, else strict |
| `secret.move` with a Keycloak source or sink | strict |

**What else decides, inside the login realm.** `ops_write_platform_reach.py`
and `ops_write_grant.py` read what a write gives. Their answer gives the
card a more exact reason, and it also counts for a write of harmless keys
(a `user.update` of the first name of a login with platform admin rights
needs a platform admin too):

| Write | Reads |
|---|---|
| `user.create` | the new user's attributes, its `groups` (same group rule as above, the path is looked up level by level), realm or client roles |
| `user.reset_password`, `user.update`, `user.credential.delete` | whether the login has platform admin rights: the attribute on the user, a group that gives them, or the platform admin realm role among all its realm roles (`users/{id}/role-mappings/realm/composite`) |
| `protocol_mapper.create`, `client.create`, `client.update`, `client_scope.create` | whether a mapper has the claim name `platform_admin` (or `JWT_PLATFORM_ADMIN_CLAIM_NAME`), is a script mapper (a type that starts with `script-`, or `oidc-script-based-protocol-mapper`), or, with `JWT_PLATFORM_ADMIN_ROLE_NAME` set, writes `realm_access` or names that role. A claim name with escaped dots (`a\.b`) counts as the same name with plain dots (`a.b`) |
| `client_scope.protocol_mapper.update` | the same, for the mapper now and after the change |
| `realm.update` | new `defaultGroups`, `defaultRole`, `defaultRoles`, `users`, `groups`, `roles`, `clients` or `clientScopes` |

When MEHO cannot read what decides, a platform admin must approve. The
card says why in `platform_admin_reason`, and the console shows it in the
row "Platform admin must approve".

The approval request a person reads always holds these facts. A caller
(the agent's own `preview_operation`, and `meho_approvals_get` /
`meho_approvals_list`) reads them only while `KEYCLOAK_RIGHTS_CHANGE_CARDS`
is on. Off, a caller gets what it gets for a write without them: no
`grant` block for `user.create`, `user.reset_password`,
`client_scope.protocol_mapper.update`, `secret.move` and the writes that
get their `grant` block from the last step; and in the `grant` block of
the other writes of one login or one group, no `platform_admin_reason`,
no `harmless_keys_only`, and the `platform_admin` fact of the call only
(not the one read from the login, and not the one of the harmless keys
rule). The agent's own `preview_operation` with the switch off reads
nothing more from Keycloak for it. A write in `master` or in the target's
`admin_realm` (when that realm is not one of MEHO's own login) reads, for
the caller, like a write in another realm: `login_realm` is `false`,
`members` is `null` and `effective_roles` is empty. The stored request
keeps these caller facts under `grant.agent_view`. The approval checks use
the request a person reads, so the switch does not change who must approve.

**The approval card.** `connectors/keycloak/ops_write_rights_card.py`
shows the object as it is now next to the new values:

- `client.update` and `realm.update`: `current_values` (the value now of
  each field the request sends) and the new values. For a map field such
  as `attributes` or `smtpServer`, the write changes only the keys it
  sends, so `current_values` shows only those keys;
- `protocol_mapper.create`: `current_mappers` (the client's mappers now)
  and `new_mapper`.

Secret values are hidden on both sides. When MEHO cannot read the object,
the card says `current_values_available: false` (or
`current_mappers_available: false`) and shows the new values only. The
writes that make a new object show the new values; there is nothing to
read yet.

The approval request a person reads (the approval card in the console
and the approvals API) always shows these cards, on a default install.
What the caller gets back from `preview_operation` is behind the switch
`KEYCLOAK_RIGHTS_CHANGE_CARDS` (`Settings.keycloak_rights_change_cards`,
off by default), because an agent reads it. Off, that preview of
`client.update` and `protocol_mapper.create` is the generic params echo,
and the one of `realm.update` is the realm card of
`ops_write_realm_smtp.py` without `current_values`. The card builders of
`client.update` and `protocol_mapper.create` get the switch with
`register_preview_builder_switch`; it applies only when
`PreviewContext.agent_preview` is true. A call that waits for approval gives
the caller no card, only the request id. The MCP tools
`meho_approvals_get` and `meho_approvals_list` follow the same switch:
off, they show the params echo for `client.update` and
`protocol_mapper.create`, and the realm card without `current_values` and
`current_values_available` for `realm.update`
(`register_person_only_preview_keys`).

A client attribute with a secret in it is hidden like the client secret:
`client.secret.rotated` (the old secret during a rotation) is on the
Keycloak list of secret fields in `redaction.py`.

**More cards with the object as it is now.**
`connectors/keycloak/ops_write_current_state.py` adds the object as it is
now to the cards of more changes of rights:

| Write | Card key | What it holds |
|---|---|---|
| `role_mapping.assign` | `current_roles` | the realm roles given to the user directly now |
| `role_mapping.client.assign` | `current_roles` | the roles of that client given to the user directly now |
| `group.member.add` | `current_group` | the first 50 members now (`id`, `username`), `member_count`, `members_complete`, `members_not_shown`, and the realm and client roles given to the group directly |
| `user.reset_password`, `user.enable` | `current_user` | the user as stored: `username`, `enabled`, `required_actions`. Never a credential, a password or an attribute |
| `authflow.ensure_passkey_code_skip` | `current_binding` | the realm's browser flow now |
| `authflow.ensure_approval_flow`, `authflow.ensure_approval_touch` | `current_binding` | the realm's browser flow, and the client's own browser flow now (id and name; `None` when the client uses the realm's flow) |

The members are read in pages of 100, up to 1,000, and one row more to
know whether there are more. `member_count` is the number read (at most
1,000); `members_complete: false` means the group has more. The card
lists the first 50 members by id and then one line in
`members_not_shown`, for example "950 more members not shown" (or "More
than 950 more members not shown" past 1,000). When MEHO
cannot read the state (no live connection, an unknown user, group or
client, an error, an odd answer), the card says
`<key>_available: false`, has no `<key>`, and says in `<key>_note`:
"MEHO could not read the object as it is now; an approved run will be
refused." MEHO logs `approval_card_state_not_read` with the op and the
card key.

**The approved run checks the state again.** Each of these writes is
registered with `register_state_pin` (`operations/approval_state_pin.py`,
see "State on the card" in [approvals.md](approvals.md)). Right before the
approved run, MEHO builds the card again. When the state changed while
the request waited, the run is refused: "The object changed since the
approval; send the request again." When MEHO could not read the state,
when the request waited or now, the run is refused too. Nothing is sent
to Keycloak. A re-run after a first run that failed part way is refused
when the first run already changed the object: the state is no longer the
one the approver saw. Send the request again.

For `group.member.add` the run compares only the group id and the roles
the group gives, not the member list. The new member gets the group's
roles; who else is in the group does not change that. So a group with
more than 1,000 members runs, and a member who joined or left while the
request waited does not refuse the run.

The person who approves always sees the state. What the caller gets back
from `preview_operation` and from `meho_approvals_get` and
`meho_approvals_list` follows the same switch `KEYCLOAK_RIGHTS_CHANGE_CARDS`:
off, these keys (`<key>`, `<key>_available`, `<key>_note`) are left out
(`register_person_only_preview_keys`). The run check is always on: the
switch decides only which callers get these card keys. The REST read
`GET /api/v1/approvals/{id}` returns the keys whatever the switch says.

**Guard.** `rights_changes.py` lists, for each change of rights, the card
key that shows the object as it is now (`CURRENT_STATE_ON_CARD`), or why
there is none: the write makes a new object (`NEW_OBJECT_OPS`).
`backend/tests/test_keycloak_rights_change_current_state.py` fails when a
change of rights is on neither list.

**MEHO's own realm.** The checks that are stricter in MEHO's own login
realm read the realm from Keycloak (`GET /admin/realms/{realm}`) and
compare the `realm` name in the answer with the realms of MEHO's own
login, without letter case and without spaces at the ends. When the read
fails, the target counts as MEHO's own realm.

The group-lifecycle writes (#3280) are all `dangerous`: group attributes
+ membership drive the backplane's tenant claims (`tenant_id` /
`tenant_role`), so creating an attributed role group and assigning
membership is a tenant-access grant — the same blast-radius class as
`role_mapping.assign`. `group.create` accepts an `attributes` map in
Keycloak's `{key: [values]}` shape (a plain string is wrapped into a
single-element list) and is idempotent by `(parent, name)` (a 409 returns
`already_exists=True` with the existing id). `group.update_attributes`
merges (default) or replaces (`replace=true`) attributes to fix a
mis-attributed group without recreating it. The membership ops resolve a
group by `group_id`/`group_name` and a user by `user_id`/`username`, and
are idempotent (an existing member add / non-member remove returns
`unchanged=True`). Note the membership sub-resource path uses Keycloak's
camelCase `{groupId}` placeholder while the groups resource uses the
hyphenated `{group-id}` — both byte-for-byte the pinned spec's names. The
group writes classify as plain `write` on the broadcast feed (attributes
are not secret material — see the flight-recorder classifier pin in
`broadcast/events.py::_WRITE_OPS`).

The group writes stay `dangerous` also for a brand-new tenant
([decision of 2026-10-28](../decisions/2026-10-28-tenant-groups-stay-dangerous.md),
#3872). The self-approval break-glass switch does not reach the
`dangerous` tier, so one operator alone cannot add a tenant: a second
person approves, or an agent requests and the operator approves. The
operator walk-through is `docs-site/guides/tenant-bootstrap.md`. The
agent-facing `when_to_use` of the group writes says this and links the
guide, and the `user_write` blurb tells the agent not to put `tenant_*`
on the user (Keycloak's default user profile drops unmanaged
attributes) but to add the user to one role group.

`role_mapping.assign` and `group.member.add` also wait for a person on
every call (`declare_per_call_approval` in `op_classes.py`). Before release 0.50, no
standing grant of a service account and no run approval covered them. Since release 0.50 that mark no longer decides; the risk level in
force does. A Keycloak target counts as high risk until a platform admin
lowers it, and there a change of rights or a credential write is
`destructive`, so no grant covers it. `role_mapping.assign` gives a
role and every part of it. `group.member.add` gives the new member the
roles of the group. MEHO does not yet judge a group by the roles it gives,
so waiting for a person each time is the safe rule.

Four load-bearing properties (of the original nine; the group ops layer
their own idempotency above):

- **Name→UUID resolution.** `client.update` / `protocol_mapper.create`
  resolve `client_id` → UUID via `?clientId=`; `user.reset_password` /
  `role_mapping.assign` resolve `username` → UUID via
  `?username=&exact=true`; `role_mapping.assign` also resolves each realm
  role name to its `RoleRepresentation`. A create returns the new UUID
  from the `Location` header.
- **Names in paths.** Every value that goes into a path is encoded as
  one path segment by `fill_path` itself (`_paths.quote_segment`): ids,
  realm names and role names alike. Handlers pass raw values, so a value
  is never encoded twice, and a new call site cannot forget it. A `/`, a
  dot or a `%` in an id stays part of the id. A realm name must be a plain
  name anyway (see "Target configuration").
  `role_mapping.assign` refuses a role whose returned name is not the
  name asked for, and its result lists the names Keycloak returned.
  When the user cannot be read when the request is made, the approved run
  is refused, because the approval card shows no stored username.
- **Idempotency.** A create that hits HTTP 409 (already-exists) is a
  success (`conflict: true`), and the existing object's UUID is resolved.
- **Password handling.** `user.create` / `user.reset_password` source the
  password through the credential-backend seam (`_read_password_from_vault`
  → `load_vault_secret_data`, #2229/#2401) via a `password_secret_ref`
  param — **never** an inline `password`. A schemeless ref reads the
  deployment-default backend (Vault KV-v2, honouring `password_secret_mount`
  / `password_secret_key`); a `<kind>:` ref (e.g.
  `gsm:<project>/<secret>#password`) reaches that backend, the `#field`
  fragment subsuming `password_secret_key`. The password lands in the Keycloak
  credential body but never in op params; audit stores a `params_hash`
  (never raw params); and both ops are pinned in
  `broadcast.events._CREDENTIAL_WRITE_OPS` → aggregate-only broadcast.
  When Vault refuses, cannot find, or cannot be reached for the ref (a
  connection failure or timeout during the read), the op fails with
  `vault_credentials_read_error` and sends nothing to Keycloak. The error
  shows only the ref prefix and the error class, never the full path
  (#3864).
- **Permission errors.** A write that Keycloak answers with 403 (for example
  a service account without `manage-users`) fails with `connector_http_403`.
  It is never reported as a success.

**Length guard (#3628).** Keycloak keeps some text fields in 255-character
database columns. A longer value fails the database write, and Keycloak
answers with an HTTP 500 `unknown_error` that does not say why. So the
write schemas set `maxLength: 255` on these fields:

- `client.create` / `client.update`: `representation.clientId`, `.name`,
  `.description` (and the top-level `client_id` on `client.create`).
- `user.create`: `representation.username`, `.email`, `.firstName`,
  `.lastName` (and the top-level `username`). A user has no `description`.

The dispatcher checks params against the schema before the policy gate, so
a too-long value comes back at once as `invalid_params`. No approval is
asked for. The cap counts characters, not bytes, and applies to strings
only; other representation keys stay unchecked
(`additionalProperties: true`).

### Updates read, merge, then write (#3941)

`keycloak.client.update` and `keycloak.realm.update` take a partial
representation. Keycloak's `PUT` on a client or a realm is **not** a real
partial update. For some fields that are missing from the body, Keycloak
writes its own default:

- Client `PUT`: authorization services are turned off when
  `authorizationServicesEnabled` is missing
  (`ClientResource.updateAuthorizationSettings`). When `webOrigins` is
  missing, Keycloak builds it from the redirect URIs
  (`RepresentationToModel.defaultWebOrigins`). A dogfood run also saw an
  update that sent only `{"enabled": false}` change `frontchannelLogout`
  and the groups mapper's `multivalued` setting. In the Keycloak 26.3
  code a missing `frontchannelLogout` keeps its current value, so the
  exact source of that change is not known.
- Realm `PUT`: the OAuth 2.0 device-code lifespan and polling interval and
  the CIBA and PAR settings go back to their defaults when missing, and an
  `attributes` map removes every realm attribute it does not list.

So both ops do this (`connectors/keycloak/ops_write_merge.py`):

1. `GET` the current client or realm.
2. Put the caller's fields on top. A map field (`attributes`,
   `smtpServer`) is merged key by key. A list field (`redirectUris`,
   `webOrigins`, `protocolMappers`) is replaced only when the caller
   sends it. So protocol mappers stay as they are unless the caller sends
   them.
3. `PUT` the full representation back.
4. `GET` it again and compare with step 1. The result carries
   `changed_fields` (what the caller sent), `unrequested_changes` (fields
   that changed without being sent; a key inside a sent map shows as
   `attributes.<key>`) and `read_back_checked`. Only field names are
   reported, never values, so a client `secret` or SMTP password never
   reaches the result. List order is ignored in the compare, because
   Keycloak keeps many lists as sets. The key-by-key compare also runs
   when the whole map is missing or `null` before or after the write; a
   map that is not there counts as empty. So a key the caller did not
   send that is gone after the write, or that appeared after the write,
   is reported. A missing key never counts as equal to a key holding
   `null`.

**Limit: an update cannot remove a key inside a map.** Because maps merge
key by key, `realm.update` cannot remove a realm attribute or an
`smtpServer` key, and `client.update` cannot remove a client attribute.
Leaving the key out keeps it. Sending `null` for the key does not remove
it either: Keycloak 26.3 stores the null. To empty a list, send `[]`.

The read-back is best effort: if it fails, or returns something that is
not an object, the write already happened, so the op still returns `ok`
with `read_back_checked: false`. A realm
rename (a new `realm` in the representation) is read back under the new
name.

The approval preview shows the fields the caller sent: the generic params
echo for `client.update`, and its own card for `realm.update` (secret
values hidden, see "Set a realm's mail server"). With read-merge-write
those are exactly the fields that will change.

### Set a realm's mail server

Keycloak needs a mail server (SMTP) to send "forgot password" and "set up
your account" mails. Set it with `keycloak.realm.update`:

- Put the mail server settings in `representation.smtpServer`, for
  example `host`, `port`, `from`, `auth`, `user`, `starttls`. Keycloak
  keeps them as a map of text values, so send `"587"`, not `587`.
- Give the password as a reference: `smtp_password_secret_ref`, with the
  optional `smtp_password_secret_mount` and `smtp_password_secret_key`.
  These follow the same rules as `password_secret_ref` of the user ops:
  a plain path reads the default backend (Vault KV-v2), and a `<kind>:`
  reference reaches that backend.
- MEHO reads the password under your identity when the approved call
  runs, and sets it as `smtpServer.password` only in the body it sends to
  Keycloak. The result names changed fields, never values.
- A call with a `password` key (any case) inside
  `representation.smtpServer` is refused before it waits for approval
  (`refused_before_approval`, a check registered with
  `register_park_check` in `ops_write_realm_smtp.py`). MEHO stores no
  approval request for it, and the message names
  `smtp_password_secret_ref`, never the value. `preview_operation` gives
  the same answer, and the handler refuses such a call too.
- `keycloak.realm.update` is a credential write (`op_classes.py`), like
  the user password ops. So the params of a waiting request (only the
  reference) are kept in the encrypted handoff store, the flight recorder
  keeps no request or answer body of its calls, and the activity feed
  gets only an aggregate. A failed secret read shows the error class, not
  its text. The approval card shows the realm, the requested fields with
  secret values hidden, and `smtp_password_secret_ref`. The card runs the
  Keycloak list of secret fields and then the same two passes as the
  generic params echo (`_redact_echoed_params`):
  - Secret-named keys are hidden. A key matches the name rule
    `is_secret_param_name`, so `clientSecret`, `authTokenClientSecret` or
    `someApiKey` show as hidden at any depth. A bare `community` next to
    an SNMP field (`snmp_version`) or under a key with an SNMP word is
    hidden too, as a text and as a number. A number is hidden when the
    name names the secret (`token_1`). `true` and `false` stay
    readable, except under a field of the Keycloak field list
    (`_SECRET_FIELDS` in `connectors/keycloak/redaction.py`), which hides
    the whole value of every type.
  - Secret-shaped text in a value is hidden too, also under a plain key
    name. Examples: a token, a `Bearer ...` header value, or a
    `token=...` pair.
- As a credential write, the op needs the approval handoff encryption key
  (`APPROVAL_HANDOFF_ENCRYPTION_KEY`) to wait for approval, like the user
  password ops. Without a valid key, MEHO denies the call instead of
  letting it wait (see `approvals.md`).

Example params:

```json
{
  "representation": {
    "smtpServer": {"host": "<mail-host>", "port": "587", "from": "<sender-address>",
                   "auth": "true", "user": "<smtp-user>", "starttls": "true"}
  },
  "smtp_password_secret_ref": "<path-to-smtp-password>"
}
```

### User logout (#3851)

`keycloak.user.logout` ends every live session of one user. Keycloak then
rejects their refresh tokens at once. Use it when access must stop now,
for example at the end of an event or when someone leaves.

- Pass `id` (the user's UUID) or `username`. A username is looked up with
  `_find_user_uuid` (exact match), the same as `user.reset_password`.
- A user that does not exist raises `KeycloakUserNotFoundError`: no match
  for the username, or a 404 when the op reads the user before the logout
  call. A 404 from the logout call itself (the user was removed in between)
  raises it too.
- Safe to run twice. Keycloak answers 204 whether or not the user had
  sessions. The result is `{id, username, logged_out: true}`.
- It reads and returns no credential. It does not change the password (that
  is `user.reset_password`). It signs out one user only; the realm-wide
  `POST .../logout-all` is not offered.
- Risk level `dangerous`, approval required, group `user_write`. The approval
  card shows the user as Keycloak stores it (see "One user, as Keycloak
  stores it"). On the
  broadcast feed it is a plain `write` (pinned in
  `broadcast/events.py::_WRITE_OPS`, because `.logout` is not a write suffix).
- CLI: `meho keycloak user logout (--id|--username)`.

### Turn a user off and on (#4940)

`keycloak.user.disable` and `keycloak.user.enable` set `enabled` to false or
true on one user. The account and its history stay. A disabled person can no
longer sign in to any app that uses this realm.

- Pass `id` (the user's UUID) or `username` (exact match, looked up with
  `_find_user_uuid`).
- The op reads the user, puts `enabled` on top and writes the whole user back
  (`read_merge_write`), so no other field is reset. It reads the user again
  and names any field that changed without being asked
  (`unrequested_changes`, names only).
- Safe to run twice: setting `enabled` to the value it already has succeeds.
  A user that does not exist raises `KeycloakUserNotFoundError` and nothing
  is written.
- **The user this target signs in with is refused.** It is the same check as
  `keycloak.user.delete` (`check_user_guards`; see
  `ops_user_login_guard.py`): the user name of a password login, or the
  service-account user of a client login. It applies when the managed realm
  is the realm the target signs in to. A disabled sign-in user would make
  Keycloak refuse the next sign-in of MEHO. The refusal comes before
  approval (a park check, with a reason that names no user name) and again
  when the approved request runs. Nothing is written. When it runs, MEHO
  reads the user once, checks that read, and writes that same read back, so
  a rename between two reads cannot get the sign-in user past the check.
  `keycloak.user.enable` is not checked. See "Writes that could lock MEHO
  out" for the other writes with this check.
- **Disabling does not end sessions that are already open.** To cut access at
  once, run `keycloak.user.disable`, then `keycloak.user.logout`.
- Risk level `dangerous`, approval required, group `user_write`. On the
  broadcast feed both are a plain `write` (declared in `op_classes.py`,
  because `.disable` and `.enable` are not write suffixes).
- The result is `{id, username, enabled, unrequested_changes, read_back_checked}`
  and carries no credential.
### Client roles, user details and one stored credential

Four writes in the group `account_write` (rows in
`ops_write_account_schemas.py`, approval cards in
`ops_write_account_preview.py`). All need approval, and a person approves
each call. `op_classes.py` marks all four with `declare_per_call_approval`,
because they change who can sign in and with what rights. Since release
0.50 that mark no longer decides; the risk level in force does. A
Keycloak target counts as high risk until a platform admin lowers it, and
there a change of rights or a credential write is `destructive`, so no
grant covers it.

`client.assign`, `user.update` and `user.credential.delete` count as a
change of rights (`GRANT_OPS` in `ops_write_grant.py`). `user.update` can
change a person's email or user name, and `user.credential.delete` can
remove their passkey or one-time code, so both change how a person signs
in. In every realm an admin approves it in the web console; the admin may
be the person the change is for. In MEHO's own login realm, a role of the `realm-management` client (in any case) also needs a
platform admin as approver: it decides who may manage the realm. The same
holds for `role_mapping.assign` and `client.assign` when a part of the
named role, on any level, is such a role or a role that MEHO's login maps to
platform admin rights. The card lists them as `effective_roles`, and the run
is refused when the parts change before it (`ops_write_effective_roles.py`).
A request that waited from before MEHO read the parts has no
`effective_roles` on its card. Its run is refused in every realm with "This
request was made before MEHO read what a role gives. Send it again."
(`bound_ids_missing` in `operations/grant_approval.py`). They are also
on the rights-change table (`rights_changes.py`, "Writes that are changes
of rights"), so in every realm only an admin approves each call, in the web
console.

- `keycloak.role_mapping.client.assign` and `.remove` (dangerous). Pass the
  user (`id`, or the exact `username`), `client_id` (the client's name, for
  example `realm-management`) and `roles` (role names of that client, for
  example `realm-admin`). The handler finds the client's UUID, reads every
  role on that client, and only then sends the role representations. An
  unknown client or role is an error before anything is sent, so a typo never
  gives or removes part of the roles. Both are safe to run twice. The result
  has `not_applied`: the names whose state after the write is not the
  requested one, from a read of the user's roles on that client
  (`read_back_checked: false` and `not_applied: null` when that read fails;
  the write itself ran). The `.remove` card for a `realm-management` role
  has one `warning` line and `holders_after`: how many users still hold
  each role directly after the change (read from
  `GET .../clients/{client-uuid}/roles/{role-name}/users`, up to 1000;
  "unknown" when MEHO cannot read it).
- `keycloak.user.update` (dangerous). The user is found by `id` or the current
  `username`; the new values go in `changes`, with only `username`, `email`,
  `firstName` and `lastName` allowed. The handler reads the user, puts the
  fields on top, writes the user back and reads it again. Keycloak changes
  the user name only when the realm sets `editUsernameAllowed`, and
  otherwise keeps the old name and still answers 204. So the result has
  `applied_fields` and `not_applied` (each with a reason that names
  `editUsernameAllowed` for the user name), and `unrequested_changes` as in
  `ops_write_merge.py`. User name and email are compared without regard to
  case, because Keycloak stores them in lower case. Values are never returned.
  The card shows the current user name and email (`current`, `null` when
  MEHO cannot read the user) next to the new values in `changes`.
- `keycloak.user.credential.delete` (dangerous). Pass the user and either
  `credential_id` or `credential_type` (for example `otp` or
  `webauthn-passwordless`); a type removes every credential of that type that
  the user has when the call runs. The handler reads
  `GET .../users/{user-id}/credentials`, deletes each match, and reads the
  list again. No match is an error that names the types the user has. When a
  delete fails after others ran, the error names the ids already removed.
  Keycloak's list holds `secretData` and `credentialData`; both stay inside the
  handler. Every credential is cut to an allow-list of `id`, `type`,
  `userLabel` and `createdDate` (`CREDENTIAL_FIELDS` in
  `ops_write_user_credential.py`), and that list is the only way a field gets
  into a result or an approval card. The card shows what will be removed
  (`will_remove`) and what stays (`will_keep`), and one `warning` line when
  the user is left with no second factor or with no credential at all. The
  approved run removes only the credentials on the card: right before it
  runs, MEHO builds the card again, and when `will_remove` lists other ids
  (for example a new one-time code of the same type), the run is refused
  with "the credentials changed since the request; send a new request" and
  nothing is deleted (`bound_ids` in `operations/grant_approval.py`). The
  handler checks again with its own read: in the approved run it compares
  the credentials it matched with the ids on the card the approver saw
  (`approved_preview`, not the call params). When they differ, it deletes
  nothing (`KeycloakCredentialsChangedError`). So a credential added
  between the check and the delete is never removed.
  A test with recorded `secretData` and `credentialData` checks the result,
  the approval rows and the audit rows
  (`tests/test_connectors_keycloak_account_writes.py`).

### Change a protocol mapper of a client scope (#5930)

`keycloak.client_scope.protocol_mapper.update` changes one protocol mapper
that already exists on a client scope. Example: add one value to a
hardcoded-claim mapper, such as the `capabilities` claim that lists which
document collections a person may open. A second hardcoded-claim mapper with
the same claim name would not add values, it would overwrite the first, so
the existing mapper is changed.

- Pass the scope as `scope_id` (UUID) or `scope_name` (exact name), and the
  mapper as `mapper_id` (UUID) or `mapper_name` (exact name on that scope).
  Pass only the fields to change in `representation`.
- The op reads the mapper, puts `representation` on top and writes the whole
  mapper back (`read_merge_write`). Fields not sent stay. `config` merges key
  by key, so `{"config": {"claim.value": "..."}}` changes only that key.
- `representation` may hold only `name` and `config`. A change of the
  mapper's type (`protocolMapper`) or `protocol` makes another kind of
  mapper, whose config keys mean other things, so the approver could not
  compare the old and the new values. MEHO refuses such a request
  (`invalid_params`).
- A name that matches nothing raises `KeycloakUserNotFoundError` (the shared
  "not found" error) and nothing is written. A name that matches more than
  one object raises `ValueError`. A scope list that cannot be read is an
  error, never "not found".
- An id and a name sent together must name one object: the name stored in
  Keycloak for that id must be the name sent. Otherwise MEHO refuses the
  request before it waits for approval (`refused_before_approval`), and
  again when it runs. Nothing is written.
- Safe to run twice. The result shows the ids and the names stored in
  Keycloak, and lists the changed field names (`changed_fields`,
  `unrequested_changes`), never values. Check the new value with
  `keycloak.client_scope.list`.
- Risk level `dangerous`, approval required, group `protocol_mapper_write`.
- It is a change of rights: a mapper decides what goes into the login
  token, so a change can give rights. Each call waits for approval, also
  an admin's call in the web console:
  - The op is registered with `register_rights_change_op`. Only a tenant
    admin or a platform admin approves it, with a click in the web console,
    and may be the requester. The self-approval switch does not cover it.
    An Operator cannot approve it.
  - It carries the mark `declare_per_call_approval`. Since release 0.50
    the mark no longer decides; the risk level in force does. On a
    Keycloak target, which counts as high risk until a platform admin
    lowers it, this change of rights is `destructive`, so it always waits.
- The approval card shows the scope and the mapper with their ids and the
  names stored in Keycloak (also when the caller sent only one of them). It
  shows the mapper as it is now (`current`): its type (`protocolMapper`),
  `protocol`, the claim name, and the old value of each field sent. The new
  values are in `representation`. Secrets are hidden in both, with the
  rule of every other Keycloak approval card (`redact_preview_fields`).
- After approval the run acts on the ids on the card and does not look a
  name up again. It reads the mapper again before the write. The run is
  refused and nothing is written when a stored name is no longer the one
  on the card, when the mapper's type, protocol or config changed after the
  card was made (then a new request is needed), or when the card lacks the
  ids or that content (the objects could not be read when the request was
  made).
- Not offered: adding a mapper to a client scope, and changing or deleting a
  mapper on a client.

### One user, as Keycloak stores it

Every Keycloak user write shares one helper,
`connectors/keycloak/ops_write_user_identity.py`. It covers
`user.disable`, `user.enable`, `user.logout`, `user.reset_password`,
`user.delete`, `user.required_actions.update`, `role_mapping.assign`,
`role_mapping.client.assign`, `role_mapping.client.remove`, `user.update`,
`user.credential.delete`, `group.member.add` and `group.member.remove`
(these two name the user as `user_id`). That is 13 ops. A test
(`test_every_keycloak_user_write_uses_the_shared_user_check`) finds every
Keycloak write op that takes a user id and a `username`, and fails when one
of them does not use this check.

- A request with both an id and a `username` must name one user. The
  username stored in Keycloak for that id must match (case does not
  count). If not, the request is refused before it waits for approval (a
  park check), and no approval request is stored. The same check runs
  again when the approved request runs, so a user who was renamed in
  between is refused. Nothing is written. `user.delete` uses the same park
  check, and its lookup (`find_user`) refuses a mismatch.
- The approval card shows the username stored in Keycloak for the user id
  (`username`, `user_available: true`). A name the caller sent is never
  shown as the user's name: when the user cannot be read, the card has no
  `username`. It shows the sent value as `requested_username`,
  `user_available: false` and a `user_note` that says MEHO could not read
  the user and that an approval is refused at the run. The required-actions
  card does the same.
- `user.delete` keeps its own card (the delete's `blast_radius` block). Its
  `username` is only the stored name. For a user that does not exist, the
  card shows the sent name as `requested_username`. Its lookup uses the
  shared `user_matches_username` for an id and a name that differ.
- After approval, the op acts on the user id shown on the card. It does not
  look the username up again. A card without a user id is refused. A card
  without a stored username (no `username`, or `user_available` is not
  true) is refused too: MEHO cannot tell that it is the same user. The
  run then compares the card's username with the name Keycloak stores
  now. So a request sent with only an id is refused too when the user was
  renamed while it waited. Nothing is written. A request that waited
  across the upgrade to this rule is refused for the same reason: its card
  has no `user_available`.
- `user.delete` after approval: it uses the user id and the realm on the
  card. The run is refused when the card said the user does not exist,
  when the card shows no username, or when the username stored for that
  id is not the one on the card (the user was renamed). A user who was deleted and made again with the same
  name has a new id, so the run finds nothing and answers
  `already_absent: true`. The delete guards are checked again.
- The result shows the stored username (`group.member.*` results now carry
  `username` too).
- With only an id, or only a username, the call works as before. Each run
  now reads the user once before the write.
- The writes in `LOGIN_USER_WRITES` also refuse the user the target signs
  in with, in the same two places: the park check
  (`refuse_other_user_check`) and the run (`read_user_for_write`). See the
  next section. A card builder that only reads the user passes
  `check_login_user=False`. An op with one more check before approval
  passes it as `then=` (`user.required_actions.update` checks the names
  in `add`).

### Writes that could lock MEHO out

A Keycloak target signs in with a user name and a password, or with a
client secret (then the user is the client's service-account user
`service-account-<client>`). Some writes on that user make Keycloak refuse
MEHO's next sign-in, or take its admin rights away. Then MEHO cannot reach
that Keycloak until a person fixes it by hand.

The check (`ops_user_login_guard.py`) compares the user name and the email
stored in Keycloak with the target's sign-in name (case does not count). A
realm can let users sign in with their email, so the target's sign-in name
can be the email of the user. When either one matches, the user is refused.
It only
applies when the realm of the write is the realm the target signs in to
(`admin_realm`); otherwise it reads no admin credential. It refuses before
the request waits for approval (a park check, with a reason that names no
user name) and again when the approved request runs. Nothing is written.
The error is `KeycloakDeleteRefusedError` with the reason
`target_login_user`.

| Write | Can it lock MEHO out? | What MEHO does |
|---|---|---|
| `user.delete` | yes | refused |
| `user.disable` | yes: a disabled user cannot sign in | refused; the run checks and writes back one read |
| `user.required_actions.update` | yes: an action such as `UPDATE_PASSWORD` stops a password sign-in | refused (add and remove) |
| `user.reset_password` | yes: the target's stored password no longer works, and `temporary: true` adds `UPDATE_PASSWORD` | refused |
| `secret.move` to `keycloak:<target>/<realm>/<user>#password` | yes, as `user.reset_password` | refused by the sink (`refuse_before_approval`, and again before the write) |
| `user.credential.delete` | yes: it can delete the password, or a second factor the sign-in needs | refused |
| `user.update` of `username` or `email` | yes: the target signs in with that name | refused; a first or last name is not |
| `group.member.remove` | yes: the admin rights can come from a group | refused |
| `role_mapping.client.remove` | yes: it can remove a `realm-management` role | refused |
| removing a realm role | no such op | — |
| `user.logout` | no: it ends open sessions; MEHO signs in again on its next call | not refused |
| `user.enable`, `role_mapping.assign`, `role_mapping.client.assign`, `group.member.add` | no: they give, not take away | not refused |

Writes on a realm, client or group, not on the user, are outside this
check. `realm.delete` refuses the realm the target signs in to, and
`client.delete` refuses the target's own client. `group.delete`,
`client.update`, `realm.update` and the sign-in flow ops have no such check.
In MEHO's own login realm, `client.update`, `client.delete` and
`realm.update` have the check of the next sections.

### Writes that could take MEHO's own access away

In MEHO's own login realm (the realm in `KEYCLOAK_ISSUER_URL` and
`KEYCLOAK_ADMIN_URL`), a write must not take MEHO's own access away. The
check is `ops_user_meho_access_guard.py` for user writes and
`ops_group_meho_access_guard.py` for group writes. It refuses these cases:

| Case | Who | The writes MEHO refuses |
|---|---|---|
| A login MEHO itself uses | the service-account user of `KEYCLOAK_ADMIN_CLIENT_ID` or `CHECK_RUNNER_CLIENT_ID` (`service-account-<client>`) | `user.disable`, `user.delete`, `user.required_actions.update`, `user.reset_password`, `user.credential.delete`, `secret.move` into its password, `group.member.remove`, `role_mapping.client.remove`, `user.update` of `username` or `email` |
| The last active platform admin | an enabled person with platform admin rights, when after the write no other enabled person is sure to have them | the lock-out writes (`user.disable`, `user.delete`, `user.required_actions.update`, `user.reset_password`, `user.credential.delete`, `secret.move` into its password), `group.member.remove`, `group.delete` and `group.update_attributes` |
| The account that asks | the user whose id is the caller's `sub`, or the service-account user of the caller's client; in an approved run also the person who asked and the person who runs it | the lock-out writes, also adding a required action |

- **When.** Before the request waits for approval (the park check of
  `refuse_other_user_check`, the park checks of the two group writes, and
  `refuse_before_approval` of the secret move sink) and again when the
  call runs (`read_user_for_write`, `keycloak_user_delete`,
  `keycloak_group_delete`, `keycloak_group_update_attributes`,
  `write_secret`). A call that a standing grant runs at once still meets
  the run-time check, so no standing grant and no run approval lets these
  writes through. A user delete builds its preview again right before the
  approved run, and that preview runs the same check, so a user delete is
  refused there (`preview_changed_since_approval`).
- **One write at a time.** When such a write runs, MEHO holds a lock for
  the login realm from the count until the write is done
  (`ops_meho_access_lock.py`): an `asyncio.Lock` per realm in one process,
  and a PostgreSQL advisory lock (`pg_advisory_xact_lock`) across pods.
  The connector methods of the guarded writes and the secret move sink
  open the scope (`meho_access_scope`); the check takes the lock right
  before it counts. So two writes on the last two platform admins that run
  at the same moment cannot both pass. The lock's transaction turns off
  `idle_in_transaction_session_timeout` and `transaction_timeout` for
  itself, so the database does not end it during a slow Keycloak read.
  After the count and before the write is sent, MEHO checks that the
  database still holds the lock (`confirm_meho_access_lock`); when it does
  not, MEHO refuses the write. The check before approval writes nothing
  and takes no lock (`meho_access_check_only`). A check that asks for the
  lock outside both scopes raises `MehoAccessScopeError` and sends no
  write.
- **Who has platform admin rights.** The rules of MEHO's login
  (`ops_meho_admin_count.py`): the user's own `platform_admin` value;
  without one, the value of the user's groups, where a group's own value
  wins over its parent's value. The name or path of a group gives no
  rights. The user that a write changes is a platform admin when one of
  these values can be `true`. Another person counts only when the value
  is sure to be `true`: their own value is `true`, or they have no own
  value and every group of theirs with a value has `true`. For the user
  that a write changes, and for refusing an odd value, MEHO reads every
  attribute named `platform_admin` or named in
  `JWT_PLATFORM_ADMIN_CLAIM_NAME`, in any letter case. For another
  person to count, the value must be sure both that way and when MEHO
  reads only the attribute its login reads: `platform_admin`, in exactly
  this letter case, with the value `true` in any letter case and no white
  space around it. A value such as `" true"` makes the changed user a
  platform admin, but makes no other person count.
- **How MEHO counts.** MEHO first reads only the user's own groups and
  their parent chains. When the user is no platform admin, it reads
  nothing more. Else it reads the whole group tree page by page, then the
  members of the groups whose value is `true`, and each such member again.
  It counts the enabled members who are not a client's service-account
  user. A person with the rights only from their own user value is not
  found this way, so such a person is not counted as another platform
  admin. For a group write, MEHO first reads the group and the groups
  under it; when no group there loses the value `true` or gets the value
  `false`, it reads nothing more.
- **On doubt MEHO refuses.** A failed or odd Keycloak read (also a row
  that is not an object, a group or member without an id, a user without
  a user name or an `enabled` value, a value that is both `true` and not
  `true`), a list that does not end, settings MEHO cannot read, a lock
  MEHO cannot take, or a count that takes longer than 30 seconds refuse
  the write (`meho_access_not_checked`). The refusal says that a Keycloak
  read failed. Only a user or group MEHO cannot find before approval is
  let through to wait; the run checks again. When
  `JWT_PLATFORM_ADMIN_ROLE_NAME` is set, the rights can come from a realm
  role in ways MEHO cannot count, so such a write on a platform admin is
  always refused. When MEHO finds no realm in its own settings, every
  realm counts as its login realm.
- **The refusal.** `MehoAccessRefusedError` (a `KeycloakDeleteRefusedError`)
  with the reason `meho_service_login`, `last_platform_admin`,
  `own_account` or `meho_access_not_checked`. The text says what was
  refused and why, names no user, and gives no advice to change rights:
  an agent reads it. Nothing is written.
- **Who approves.** With a second platform admin the write waits for
  approval as any other write in the login realm: an operator or a tenant
  admin cannot approve it, a platform admin can, also the one who asked.
- **Other realms.** The check reads nothing and refuses nothing.

### Writes that could break MEHO's own sign-in clients or login realm

In MEHO's own login realm, MEHO also refuses a write that changes MEHO's
own sign-in clients or the realm itself so that MEHO's sign-in stops
working (`ops_meho_own_login_guard.py`):

| Write | What MEHO refuses | What stays allowed |
|---|---|---|
| `client.delete` | deleting a client MEHO itself signs in with | deleting any other client |
| `client.update` | every other change of a client MEHO itself signs in with | `name`, `description`; a new address in `redirectUris` or `webOrigins` when every address the client has stays; `enabled: true`; `authenticationFlowBindingOverrides` set to `""` (the client uses the realm's login flow again), but not on the approval clients (`KEYCLOAK_CLI_APPROVE_CLIENT_ID`, `UI_KEYCLOAK_APPROVE_CLIENT_ID`): their own login flow is the approval sign-in, so MEHO refuses every change of it |
| `protocol_mapper.create` | a new mapper on a client MEHO itself signs in with: it changes the client's `protocolMappers`, which `client.update` refuses too | a new mapper on any other client |
| `client_scope.protocol_mapper.update` | a change of a mapper of a client scope that a client MEHO itself signs in with has in `defaultClientScopes` or `optionalClientScopes` (`refuse_scope_mapper_write`) | a mapper change on any other client scope |
| `authflow.ensure_approval_flow` | binding the approval sign-in flow as the login flow of a client MEHO itself signs in with that is not an approval client: `client.update` refuses that change too | the approval clients (the op's default `meho-cli-approve`) and any other client |
| `realm.update` | every other change of the login realm, for example `enabled: false`, a new `realm` name, `sslRequired`, `attributes` such as `frontendUrl`, a login flow, `defaultSignatureAlgorithm` | `displayName`, `displayNameHtml`; `smtpServer`; the event settings (`eventsEnabled`, `eventsExpiration`, `eventsListeners`, `enabledEventTypes`, `adminEventsEnabled`, `adminEventsDetailsEnabled`); the languages (`internationalizationEnabled`, `supportedLocales`, `defaultLocale`); `enabled: true`; `browserFlow: "browser"` |

- **MEHO's own clients** come from MEHO's settings
  (`meho_own_client_ids`): `KEYCLOAK_ADMIN_CLIENT_ID`,
  `CHECK_RUNNER_CLIENT_ID`, `KEYCLOAK_AUDIENCE`, `KEYCLOAK_CLI_CLIENT_ID`,
  `KEYCLOAK_CLI_APPROVE_CLIENT_ID`, `UI_KEYCLOAK_CLIENT_ID`,
  `UI_KEYCLOAK_APPROVE_CLIENT_ID`, and the sign-in clients of the AI tools
  (`meho-mcp`, `meho-mcp-code`, `meho-mcp-desktop`). A param of the call
  never adds or removes one. MEHO reads the client from Keycloak first, by
  its internal `id` or its `client_id`, and compares the stored `clientId`
  without letter case.
- **A change** is a key whose value after the write differs from the value
  Keycloak holds now, after the merge of the update
  (`blocked_changes`). A key sent with its current value is no change. A
  map such as `attributes` counts as one key. Every key that is not on the
  allowed list counts as a change that can lock MEHO out.
- **Which realm.** For `client.update`, `client.delete` and the two mapper
  writes, the target's managed realm. For `realm.update`, the `realm` param or the target's
  managed realm. In both cases MEHO also reads the realm from Keycloak and
  takes the name Keycloak answers with: the realm is the login realm when
  the typed name or the answered name is a login realm. So a realm name in
  another spelling that Keycloak takes for the login realm counts as the
  login realm. For the client writes MEHO reads the realm only when the
  client may be one of its own. For `client_scope.protocol_mapper.update`
  MEHO first lists the clients of the realm, and reads the realm only when
  one of its own clients may use the scope.
- **When.** Before the request waits for approval (the park checks of
  `register_meho_own_login_checks`, and for `realm.update` after the check
  of the SMTP password) and again when the call runs
  (`keycloak_client_update`, `keycloak_client_delete`,
  `keycloak_realm_update`, `keycloak_protocol_mapper_create`,
  `keycloak_client_scope_protocol_mapper_update`,
  `keycloak_authflow_ensure_approval_flow`). The op
  `authflow.ensure_approval_flow` registers its own check before approval
  (`approval_flow_park_check`): it finds the client by its exact client id,
  so the check decides on the name in the call and reads Keycloak only for
  the realm, and only for one of MEHO's own clients that is not an approval
  client. The run-time check reads the client or realm
  once and writes back that same read. So no approval, no standing grant
  and no run approval lets these writes through. A client that becomes one
  of MEHO's own while the request waits is refused when it runs.
- **On doubt MEHO refuses.** At the run, settings MEHO cannot read, a
  client without a `clientId`, a realm MEHO cannot read for a client
  write, a realm in an odd shape, or a client list MEHO cannot read for a
  scope mapper write refuse the write (`meho_access_not_checked`). Before
  approval, a client, a client list or a realm MEHO cannot read is let
  through to wait; the run checks again.
- **The refusal.** `MehoAccessRefusedError` with the reason
  `meho_own_client`, `meho_login_realm` or `meho_access_not_checked`. The
  text says what was refused and why, names the keys the caller sent,
  names no client the caller did not name, and gives no advice to change
  rights. It says that a realm administrator makes such a change in the
  Keycloak admin console. Nothing is written. `realm.update` can send a secret, so the
  error of its run shows no text.
- **Other realms.** In another realm MEHO refuses only when it cannot
  check:
  - `realm.update`: Keycloak's answer for the realm has no realm name
    (`refuse_login_realm_write`).
  - The client writes: the client may be one of MEHO's own (its client id
    is the client id of one of MEHO's own clients, it has no client id, or
    MEHO cannot read its settings), and MEHO cannot read the realm
    (`refuse_own_client_write`).
  - `client_scope.protocol_mapper.update`: one of MEHO's own clients may
    use the scope, and MEHO cannot read the realm
    (`refuse_scope_mapper_write`).

  When the realm answer names another realm, MEHO refuses nothing.

### One-time code set-up

Two ops in `ops_user_required_actions.py`. The usual use is to make users
set up a one-time code (OTP) app: Keycloak then asks for a code at every
login.

- `keycloak.user.required_actions.update` (dangerous, approval required,
  group `user_write`). Params: the user (`id` or `username`) and an `add`
  and/or a `remove` list of required action names, for example
  `{"username": "alice", "add": ["CONFIGURE_TOTP"]}`.
  - Keycloak's `PUT .../users/{id}` replaces the whole `requiredActions`
    list. So the op reads the user, builds the new list (other actions
    stay), and writes that same read back with `read_merge_write`
    (`before=` the read). There is no second read before the write, so
    the written list and the rest of the user come from one read.
  - After approval, the op uses the user id shown on the approval card.
    It does not look the username up again. A card without a user id is
    refused, and nothing is written.
  - A request with both `id` and `username` must name one user: the
    username stored in Keycloak for that id must match (case does not
    count). If not, the request is refused before it waits for approval
    (a park check), and again when the approved request runs. Nothing is
    written.
  - Each name in `add` must be an enabled required action of the realm
    (`GET .../authentication/required-actions`). An unknown or disabled
    name is refused before approval (a park check, with no name in the
    reason) and again before any write, and the error lists the allowed
    names. A name in both lists is refused too.
  - The user this target signs in with is refused for every change (add
    or remove). A required action on it, such as `UPDATE_PASSWORD`, can make
    Keycloak refuse the next password sign-in of MEHO, and then nobody can
    reach that Keycloak through MEHO. It is the same check as
    `keycloak.user.delete` (`ops_user_login_guard.py`), run on the
    username stored in Keycloak. It is before approval and when the
    approved request runs, so a user renamed while the request waits is
    still refused. Nothing is written.
  - When the list would not change, nothing is written (`changed: false`).
  - Answer: `{id, username, realm, changed, added, removed,
    required_actions, unrequested_changes, read_back_checked}`.
    `required_actions` is the list read back from Keycloak after the
    write. It is `null` when MEHO does not know the list: when the
    read-back failed (`read_back_checked: false`), and when the read-back
    ran but Keycloak's answer had no usable `requiredActions` list
    (`read_back_checked: true`).
  - The approval card shows `{resource, username, id, realm, add, remove,
    current_available, user_available[, current_required_actions,
    resulting_required_actions][, warning]}`. When the user could be
    read, the card and the answer show the username stored in Keycloak.
    When the user cannot be read at park time, the card still shows the
    request, and the approved run is refused.
  - When the realm is the one MEHO's own sign-in uses, the card's
    `warning` has one line for each of these (joined with `; `):
    - `add` has a passkey set-up (`webauthn-register` or
      `webauthn-register-passwordless`): "this lets the next sign-in to
      this account add a new passkey";
    - `add` has `CONFIGURE_TOTP` or `CONFIGURE_RECOVERY_AUTHN_CODES`:
      "this gives the person a new way to sign in (...)";
    - `remove` has `CONFIGURE_TOTP`, `CONFIGURE_RECOVERY_AUTHN_CODES` or a
      passkey set-up: "this takes a sign-in set-up step away (...): the
      person will not be asked to set it up".
  - Two writers at the same time can overwrite each other: Keycloak has no
    version check on a user.
- `keycloak.user.otp_status` (safe read, group `user`). Params: `username`
  (filter) and `max` (default 100, most 500). Keycloak's user list answers
  a short form without `requiredActions` by default, so `keycloak.user.list`
  cannot answer this. The op asks for the full form, then reads each
  user's credentials (one request per user, eight at a time) and keeps
  only whether a credential of type `otp` exists. Answer: `{rows: [{id,
  username, enabled, required_actions, has_otp, otp_setup_pending}], total,
  unknown, truncated, skipped_no_id}`. `has_otp` is `null` (unknown) when
  the credentials of that user could not be read. `skipped_no_id` counts
  the user rows left out because Keycloak gave them no id. `truncated` is `true` when more users
  exist than `max`. A user list answer that is not a list is an error,
  not an empty list. No credential value, label or other credential field
  is ever returned.

### Login test

`keycloak.user.check_login` tries one login for one user and answers only
whether it worked. Use it after `keycloak.user.reset_password`: the new
password must be `accepted` and the old one `refused`.

- Params: `username`, `password_secret_ref` (required), `realm` (default:
  the target's managed realm), `client_id` (default `admin-cli`),
  `password_secret_mount`, `password_secret_key`. The password is read from
  Vault with the same helper and the same three params as
  `user.reset_password`. It is never an op param.
- One `POST /realms/{realm}/protocol/openid-connect/token` with the
  `password` grant, sent without the admin token. No retry: every failed
  try counts toward Keycloak's lockout for too many failed logins.
- On success, the new session is ended at once:
  `POST /realms/{realm}/protocol/openid-connect/logout` with `client_id` and
  the refresh token. `session_ended` says whether Keycloak confirmed it.
- The answer: `{result, http_status, error, error_description,
  session_ended, realm, username, client_id}`. `refused` is any
  `invalid_grant` answer: 401 `Invalid user credentials` (wrong password)
  or 400 `Account disabled`. Any other answer is `error`, for example
  400 `unauthorized_client` when the client has no direct access grants.
  The answer never carries the password or a token. `error` and
  `error_description` are copied only from a real OAuth2 error body: JSON
  whose `error` is one of the six RFC 6749 §5.2 codes (the same gate as
  `KeycloakAdminTokenError`). Any other body gives `null` for both, so a
  proxy page that echoes the request never reaches the result or the
  audit row. The description is cut short. A description that repeats the
  password, as is or encoded, is `null`.
- The client must be public and allow direct access grants. `admin-cli` in
  `master` has them by default.
- Risk level `dangerous`, approval required, group `user_login_check`. The op
  reads nothing secret back, but each try writes a login event in Keycloak,
  and a refused try raises the user's failed-login count. The approval card
  shows the user, realm, client and Vault path.
- Pinned in `broadcast/events.py::_CREDENTIAL_WRITE_OPS`: the token request
  body carries the password and the token answer carries tokens. So the
  flight recorder never stores those bodies, the broadcast view is
  aggregate-only, and a waiting approval keeps its params in the encrypted
  handoff store.

### Governed deletes (#3944)

`keycloak.user.delete`, `keycloak.group.delete` and `keycloak.client.delete`
remove one object each, in the target's managed realm. They are on the
`destructive` risk level
([`governed-delete-operations.md`](../decisions/governed-delete-operations.md)):

- A second person must approve every call. No standing grant, no
  self-approval, and an agent cannot run them.
- The caller first runs `preview_operation` with the same params and passes
  its `preview_hash` to `call_operation`.
- The approval card shows what is deleted (see the preview table below).

How one delete runs:

1. **Find the object.** By internal `id`, or by name: `username` (exact,
   case-insensitive), `client_id` (the exact clientId), or group `name`
   (exact, searched at every level of the group tree with
   `?search=&exact=true&populateHierarchy=false`). A name that matches more
   than one object is refused (`ambiguous_name`); pass the id instead.
2. **Check the guards.** These refuse the delete:
   - `builtin_client` — Keycloak's built-in clients: `admin-cli`, `account`,
     `account-console`, `broker`, `realm-management`,
     `security-admin-console`.
   - `target_login_client` / `target_login_user` — the client and the user
     this MEHO target logs in with: the admin credential's `client_id`, and
     its `username` (password login, matched against the stored user name
     and the stored email) or the client's
     `service-account-<clientId>` user (client-secret login). They live in
     the target's `admin_realm`, so these guards apply when `managed_realm`
     is that same realm.
   - `group_has_subgroups` — a group that has sub-groups, unless
     `delete_subgroups=true`. Keycloak deletes a group's sub-groups with it.
     An unknown sub-group count counts as "has sub-groups".
3. **Delete, then read again.** `deleted: true` is reported only after a
   read of the object answers 404. If it can still be read, the call fails
   with `KeycloakDeleteVerificationError`. Only a 404 counts as absent: a
   read that answers with something other than a JSON object (a list, a
   string, `null`) fails with `KeycloakUnexpectedResponseError`, before and
   after the delete.

Steps 1 and 2 run in the preview builder **before** the request waits for
approval, and again in the handler when the approved call runs (this catches
a change made while the request waited). A refused delete never reaches an
approver: the builder raises, the park is refused with
`blast_radius_required`, and the reason carries the refusal, for example
`keycloak.client.delete refused (builtin_client): ...`. A delete by name
of a group or a client acts on the object that has that name when the
approved call runs; pass the `id` to pin one exact object (the card shows
the id). A user delete always acts on the user id and the realm on the card
(see "One user, as Keycloak stores it").

Safe to run twice: when the object is already gone, the handler sends no
DELETE and returns `already_absent: true`. The approval card says so too
(`present: false`, irreversibility `none-object-already-absent`), so a
repeated teardown of a group or a client still waits for approval as usual
and then reports `already_absent: true`. A user delete whose card said the
user does not exist is refused when it runs: the approver saw no user to
delete.

The CLI verbs `meho keycloak user|group|client delete` run the same two
steps: without `--preview-hash` they only preview and print the hash; with
it, the request waits for approval.

### Realm delete (#3886)

`keycloak.realm.delete` removes a whole realm: every user, client, group and
session in it goes at once. It is on the same `destructive` risk level as the
other deletes, in the `realm_write` group. To stop logins but keep the realm,
use `keycloak.realm.update` with `enabled: false`.

- **`realm` is required.** The op never falls back to the target's
  `managed_realm`.
- **Only the managed realm.** A target works on one realm only, so `realm`
  must be the target's `managed_realm`. Another realm is refused before the
  request waits for approval and again when the approved call runs; nothing
  is sent to Keycloak. To delete a realm, use a target that names it.
- **Protected realms** are refused with the `protected_realm` code, before
  the request waits for approval and again when the approved call runs:
  - `master`, and the target's `admin_realm`, so a target that logs in to
    the realm it manages can never delete it;
  - the realm MEHO's own login uses: the realm in `KEYCLOAK_ISSUER_URL`, and
    the realm in `KEYCLOAK_ADMIN_URL` when that is set. This realm is
    refused on every Keycloak target, because MEHO cannot tell for sure that
    a target is a different Keycloak. A realm with the same name on another
    Keycloak cannot be deleted through MEHO.
  - Names are compared without case.
- **The answered name.** MEHO reads the realm first. The `realm` in
  Keycloak's answer must be exactly the managed realm; another name, or no
  name, is refused with the `realm_name_mismatch` code. That runs before
  the request waits for approval and again when the approved call runs.
- **The realm id.** The answer must also have Keycloak's `id` of the realm,
  as a string that is not empty. Without it MEHO cannot compare the realm
  with the one on the card, so the delete is refused with the
  `realm_id_missing` code, before approval and again when the approved call
  runs. Keycloak leaves the id out when the target's login may not view the
  realm (`view-realm` or `manage-realm`).
- **The approved realm id.** In the approved run, the handler's own read
  right before the DELETE must answer with the realm id on the approval
  card. Another id is refused with the `realm_id_changed` code, and no
  DELETE is sent. So every run compares the id. When no approval card is
  bound to the call, the handler refuses with the `no_approved_id` code and
  sends no DELETE (`_check_approved_id` in
  `connectors/keycloak/ops_write_realm_delete.py`).
- **Time between read and DELETE.** Keycloak deletes a realm by name. So
  between MEHO's last read of the realm and the DELETE there is one request
  of time in which a person with Keycloak admin rights could replace the
  realm.
- **Approval** cannot be turned off for this operation.
- **Safe to run twice.** If `GET /admin/realms/{realm}` answers 404, no
  DELETE is sent and the result is `{realm, deleted: false, already_absent:
  true}`.
- **Read again after the delete.** `deleted: true` is reported only after
  the realm read answers 404. A read that answers with something other
  than a realm object is an error (`KeycloakUnexpectedResponseError`), not
  proof that the realm is gone.
- **Approval card.** `blast_radius.object` carries `{kind, resource, realm,
  present, id, enabled, users, clients, groups}`. `id` is Keycloak's id of
  the realm. Before an approved call runs, MEHO builds the card again and
  compares the id (`approval_object_check.py`). A realm that was deleted and
  made again under the same name has a new id, so the run is refused with
  `object_changed_since_approval` and nothing is deleted. The stored card and
  the card a person reads always have the id. `meho_approvals_get`,
  `meho_approvals_list` and the REST reads of an agent login return it only
  while `KEYCLOAK_ANSWER_REALM` is on (`SWITCHED_OBJECT_FIELDS` in
  `operations/_preview.py`). `preview_operation` never contacts Keycloak, so
  it has no id. The counts come from
  `GET .../users/count`, `GET .../groups/count` (all groups, not only the
  top level) and the length of `GET .../clients`. The client read must
  answer with a JSON array. Any other body is an error
  (`KeycloakUnexpectedResponseError`), so the card is not built and
  nothing waits for approval; it never shows `clients: 0` for a realm
  whose clients could not be read. The children list repeats the three
  counts. The realm representation is never echoed, so the SMTP password
  and client secrets stay out of the card.

The CLI verb is `meho keycloak realm delete --realm R`, with the same two
steps as the other delete verbs.

### Approval sign-in flow and identity providers (#5621)

Two ops in their own modules, registered by the same walk:

- `keycloak.authflow.ensure_approval_flow` (`ops_authflow.py`, its
  registration metadata in `ops_authflow_schemas.py`) — risk
  level `dangerous`, approval required, group `authflow_write`. It gives a
  realm that already runs the login flow `meho approval sign-in level` from
  the chart's realm file, names its level `meho-approve` (level 2) in the
  realm attribute `acr.loa.map`, and binds it as the browser flow of the client
  `meho-cli-approve` (param `client_id` to name another client). On the
  target's managed realm:
  1. Find the client. None: stop with `client_not_found`; nothing is
     written.
  2. Find the flow by alias (`GET .../authentication/flows`).
     - Missing: make it (`POST .../authentication/flows`), add the steps
       (`POST .../flows/{flowAlias}/executions/execution` and
       `.../executions/flow` for the sub-flows
       `meho approval sign-in level - level 2` and
       `meho approval sign-in level - one-time code`), then set each step's
       requirement (`PUT .../flows/{flowAlias}/executions`); a new step
       starts as `DISABLED`. The steps are read again and must match.
     - The level step `conditional-level-of-authentication` gets its
       settings (`POST .../executions/{id}/config`: level 2, maximum age
       0) when it has none; settings with other values stop the op with
       `other_steps`.
     - Present with the same steps (same order, level, name and
       requirement): nothing is written.
     - Present with other steps: stop with `other_steps`, naming the first
       difference. Nothing is written.
  3. Name the level: read the realm, add `"meho-approve": 2` to its
     `acr.loa.map` (other names stay), and write the whole attribute map
     back (Keycloak drops attributes a write leaves out). These checks run
     before anything is written: a map that is not a JSON object stops
     the op with `levels_not_object`, another name on level 2 with
     `level_taken`, and an own `acr.loa.map` on the client with
     `client_level_map`.
  4. Bind: read the client, put `authenticationFlowBindingOverrides.browser`
     on top (other overrides and every other field stay), write it back,
     and read it again. A binding that does not read back is an error
     (`check_failed`). Already bound: nothing is written.

  The result is `{realm, flow_alias, flow_id, flow_created, flow_steps,
  client_id, client_uuid, browser_flow_id, previous_browser_flow_id,
  binding_changed}`. Safe to run twice. Errors raise
  `KeycloakApprovalFlowError` with a stable `code`. The op is pinned as a
  plain `write` in `connectors/keycloak/op_classes.py`.
- `keycloak.identity_provider.list` (`ops_identity_provider.py`) — risk
  level `safe`, group `identity_provider`. Reads every identity provider
  page by page (`first` / `max`, pages of 100, until a short page;
  `complete: false` past 100 pages), then the steps of each top-level flow.
  Keycloak lists a flow's steps as one flat list, depth first, with a
  `level` per row. A step `identity-provider-redirector` that is not
  `DISABLED`, and has no `DISABLED` sub-flow above it, sends people
  to the provider named by `defaultProvider` in its config
  (`GET .../authentication/config/{id}`). Each row is `{alias,
  display_name, type, enabled, hide_on_login, redirect_flows}`.
  `hide_on_login` reads `hideOnLogin`, or the older config key
  `hideOnLoginPage`. The provider `config` (with the client secret) is
  never returned.

Both ops read lists with `get_admin_list_strict`: a body that is not a JSON
array raises `KeycloakUnexpectedResponseError`, so a failed read never looks
like an empty list.

### Rights of the login flow ops

A change of a login flow needs the role `manage-realm` of the realm's
admin client. Each `keycloak.authflow.ensure_*` op checks the roles of the
target's account before the call waits for approval
(`ops_authflow_rights.py`):

| op_id | roles the run needs |
|---|---|
| `keycloak.authflow.ensure_approval_flow` | `manage-realm` (the flow and the realm's level map), `manage-clients` (the client binding) |
| `keycloak.authflow.ensure_passkey_code_skip` | `manage-realm` (the flow copy and the realm's browser flow) |
| `keycloak.authflow.ensure_approval_touch` | `manage-realm` (the flow and the realm's level map), `manage-clients` (the client's `amr` mapper and the client binding) |

`ensure_approval_flow` and `ensure_approval_touch` also find the client
first. Keycloak lets any one of `query-clients`, `view-clients` or
`manage-clients` do that. The card lists them as
`client_lookup_needs_one_of`. A 403 at this lookup names these roles in
`extras.remediation` and says that nothing was changed.

The admin client is `realm-management` when the account signs in to the
managed realm, and `<realm>-realm` when it signs in to `master`. The admin
roles of the account are in the connector's own admin token, and Keycloak
checks an Admin REST API call mainly with these roles. So the check reads
`resource_access.<admin client>.roles` of that token. It needs no extra
request and no extra right. The token is never shown or stored. When the
token has `resource_access` but no entry for the admin client, the roles
count as not checked, not as "no roles". The card and the check of one
request share one read, so a wrong password makes one failed sign-in.

- **`manage-realm` is missing:** the permission preflight sets `will_be_denied`.
  MEHO refuses the call before an approval request exists
  (`write_capability_denied`). `reason` names the account and the missing
  role; `doc_ref` points here.
- **`manage-clients` is missing:** the call still waits for approval. A
  Keycloak permission to manage only the one client (fine-grained admin
  permissions) gives the same right, and the token does not show it. So
  its lack does not prove that Keycloak refuses the run
  (`register_rights_check(..., per_object=...)`). The card says the
  account lacks the role and MEHO could not check that permission.
- **The roles cannot be read** (the token is not a JWT, it has no
  `resource_access` claim or no entry for the admin client, as with a
  lightweight access token, or the account signs in to a third realm): the
  call still waits for approval. The card says "MEHO could not check the
  rights of the target's account".
- **A 403 at the run:** the op stops with `KeycloakMissingRightsError`.
  The result has `error_code` `connector_error` (not `connector_http_403`),
  `http_status` 403 and `exception_class` `KeycloakMissingRightsError`.
  `extras.remediation` names the roles the op needs, the admin client and
  the account, and the missing roles when they could be read.
- **A 403 at a step of `ensure_approval_flow`** after the flow exists (the
  settings of the level step, the realm's level map, the client binding):
  the run stops half-way. The error names the refused step and the flow
  (id, `flow_created`). `extras.remediation` also gives the flow's name and
  says what the run changed before: the flow, the level setting and the level name. These
  changes stay; a second run after the fix keeps them and does the rest.
- **A 403 while an op finds or makes its flow** (`flow_refused_error`, used by
  `ensure_approval_flow` and `ensure_approval_touch`; the touch op also
  names a 403 at the realm read of the passkey policy). While the op only
  reads, the text says nothing was changed. Once it began to make the
  flow, the text says the flow may be half-made and must be deleted before
  the next run, because a run finds it with other steps and stops.
- **A refused read inside a step** is named as a read ("read what is needed
  to ..."), not as the change of the step (`read_or_write`).
- **A refused read back after a write in the same step** (`reading_back`,
  which raises `ReadBackRefusedError`): the text says "read back the change
  MEHO made to ...", and the list of what the run changed holds that write,
  marked "MEHO could not read it back". The approval op reads back only the
  client binding; the touch op reads back the level map, the `amr` mapper
  fix, the company login default and the binding. The short error message
  of `ensure_approval_flow` gives the flow id but not the flow's name, so
  the longest step still fits the 256-character limit.
- **A 403 at a step of `ensure_approval_touch`** after the flow exists (the
  realm's level map, the client's `amr` mapper, the company login default,
  the client binding): the run stops half-way. The error names the refused
  step. `extras.remediation` also says what the run changed before: the
  flow (alias, id, `flow_created`), the level map, the mapper and the
  company login default. These changes stay; a second run after the fix
  keeps them. When the realm has no company login default and the run
  removed the flow's old one, a refused read back says "the flow has no
  company login default". The short error message is cut to fit the
  256-character limit (`_half_way_text`), so a long client id cannot push
  its end past it.

After a refusal (before the wait, or a 403 at the run), MEHO drops the
admin token it keeps, so the next call signs in again. The next step also
says that Keycloak can keep the old roles in MEHO's sign-in token for a few
minutes.

The approval card of the three ops lists the roles (`roles_needed`) and the
result of the check (`rights_check`). A preview (`preview_operation`) does
not talk to Keycloak; its card says "MEHO checks the rights of the target's
account when the call is made."

### Login setup reads (`ops_flow_reads.py`)

Three `safe` reads, group `login_setup`, for the checks before one-time codes
or event saving are turned on. Each copies only a fixed list of fields (an
allow-list). No step setting, no `config` map and no secret is returned.
A failed read, or a body of the wrong shape, is an error, never an empty list.

| op_id | Admin REST API | returns |
|---|---|---|
| `keycloak.auth_flow.step.list` | `GET .../authentication/flows/{flowAlias}/executions` | `{realm, flow, rows: [{level, index, displayName, requirement, providerId, authenticationFlow}], total}`. Param `flow` (alias); default: the realm's `browserFlow`. An unknown alias raises `KeycloakFlowNotFoundError` ("flow not found"). |
| `keycloak.required_action.list` | `GET .../authentication/required-actions` | `{realm, rows: [{alias, name, enabled, defaultAction, priority}], total}`, sorted by `priority` (the order at login; no priority sorts last). |
| `keycloak.events.config.get` | `GET .../events/config` | `{realm, eventsEnabled, eventsExpiration, eventsListeners, enabledEventTypes, adminEventsEnabled, adminEventsDetailsEnabled}`. Keycloak fills `enabledEventTypes` with its default list when the realm sets none; `keycloak.realm.get` shows `[]` then. |

The first op is named `.step.list` and not `.executions`, because the event
feed treats a name that ends in `.list` as a read.

### Login events and admin events (`ops_events.py`)

Two `safe` reads, group `events`, for the first questions of a security
review: who logged in and who failed, and who changed what. Each copies only
a fixed list of fields (an allow-list).

| op_id | Admin REST API | rows |
|---|---|---|
| `keycloak.events.list` | `GET .../events` | `time`, `type`, `clientId`, `userId`, `ipAddress`, `error`. Filters: `type` (list), `client`, `user`, `ipAddress`, `dateFrom`, `dateTo`. |
| `keycloak.admin_events.list` | `GET .../admin-events` | `time`, `operationType`, `resourceType`, `resourcePath`, `authRealmId`, `authClientId`, `authUserId`, `authIpAddress`, `error`. Filters: `operationTypes`, `resourceTypes`, `resourcePath`, `authUser`, `authIpAddress`, `dateFrom`, `dateTo`. |

- The admin event `representation` (the JSON text of the change, which can
  hold a password), the `details` map and the session id are never returned.
  The flight recorder trace masks `representation` too
  (`_TRACE_ONLY_FIELDS` in `redaction.py`), because it stores the vendor
  answer before the op filters it.
- Each call first reads the realm (`GET /admin/realms/{realm}`). When
  `eventsEnabled` (login events) or `adminEventsEnabled` (admin events) is
  false, the answer is `enabled: false` with a `message` and no rows, and
  Keycloak's event endpoint is not called. A realm answer without the flag
  is an error. An empty `rows` with `enabled: true` means nothing was saved
  for the filter.
- Paging: `first` (default 0) and `max` (default 100, at most 1000). The op
  asks Keycloak for `max + 1` rows and returns `max`; `has_more` is true when
  the page is not the end of the list. Answer shape:
  `{realm, enabled, first, max, has_more, rows, total}`. A long `rows` list
  comes back behind a result handle like any other list.
- `dateFrom` and `dateTo` are `YYYY-MM-DD`. Times come back as ISO 8601 in
  UTC. A failed read, a body that is not a list, or a row that is not an
  object is an error, never an empty list.

### Skip the one-time code after a passkey (#5663)

Keycloak 26.4 and newer puts the step `conditional-credential`
("Condition - credential") into the browser flow of a **new** realm. Its
config `credentials = webauthn-passwordless`, `included = false` makes it
true only when no passkey was used, so a passkey login skips the one-time
code. An upgrade does not add it to an older realm (Keycloak 26.8.1:
`DefaultAuthenticationFlows.browserFlow`; `MigrateTo26_4_0` does not touch
flows). Keycloak refuses a new step in a built-in flow.

`keycloak.authflow.ensure_passkey_code_skip` (`ops_authflow_passkey.py`,
metadata in `ops_authflow_passkey_schemas.py`) — risk level `dangerous`,
approval required, group `authflow_write`, no params. On the target's
managed realm:

1. Read the realm's `browserFlow` and its steps. Keycloak lists them as one
   flat list, depth first, with a `level` per row; a sub-flow row carries
   its alias in `displayName`. The **code sub-flow** is the `CONDITIONAL`
   sub-flow whose own steps include `conditional-user-configured` and
   `auth-otp-form`. More than one: stop with `other_steps`.
2. The code sub-flow has a `conditional-credential` step, `REQUIRED`, whose
   config (`GET .../authentication/config/{id}`) is exactly
   `webauthn-passwordless` with `included` not `true`: nothing is written,
   `changed: false`. This holds for any bound flow.
3. Stop, with nothing written, when the bound flow is not the built-in
   `browser` flow (`custom_flow`), when it has no code sub-flow
   (`no_code_step`), or when its code sub-flow has a credential condition
   with other settings (`other_steps`).
4. Copy `browser` as `browser with passkeys`
   (`POST .../flows/browser/copy`). Keycloak names the copied sub-flows and
   configs `browser with passkeys <old name>`. A flow with that name from a
   run that stopped half-way is used instead, when its steps, without the
   condition, match `browser` (same order, level, name, requirement and
   settings; each step's config is read with `GET .../config/{id}`; only
   the ids and the copied aliases may differ). Otherwise stop with
   `other_steps`, naming the first difference.
5. In the copy's code sub-flow: add the step
   (`POST .../flows/{alias}/executions/execution`; it starts `DISABLED`
   at the end), set it `REQUIRED` (`PUT .../flows/{alias}/executions`),
   give it its config (`POST .../executions/{id}/config`, alias
   `browser with passkeys - skip code after passkey`), and raise it
   (`POST .../executions/{id}/raise-priority`) until it is right after
   `conditional-user-configured`. A step that is already there is kept
   when its config matches, and stops the op otherwise. The steps are read
   again; a wrong read-back is `check_failed` and the realm is not bound.
6. Bind: read the realm again right before the write (steps 4-5 take
   several requests; a setting another operator changed meanwhile must not
   go back to its old value), stop with `realm_changed` when its
   `browserFlow` is no longer the flow from step 1, put `browserFlow` on
   top, write the full realm back (`ops_write_merge.merge_representation`),
   and read it again. A `browserFlow` that does not read back is
   `check_failed`.

Each of the three realm reads (step 1, before the bind, after the bind) must
answer with exactly the managed realm (`check_answered_realm`). The trace
stores none of their answers (see the trace mask above). When another realm
answers before the bind, the error is `realm_changed`; after the bind, it is
`check_failed`. Both texts say what this call did to the flow:
"MEHO has written flow 'browser with passkeys' with the step" when the call
copied the flow or wrote one of its steps, and "Flow 'browser with passkeys'
with the step was in place; MEHO did not change it" when it wrote nothing to
the flow. The rest of the text says whether the bind was sent.

The result is `{realm, previous_browser_flow, browser_flow, changed,
flow_copied, step_added, binding_changed, unrequested_changes, flow_steps}`.
`unrequested_changes` names realm fields that changed besides
`browserFlow` (names only). Errors raise `KeycloakPasskeyFlowError` with a
stable `code`. A failed write in steps 4-5 leaves the realm on its old
flow; a new run finishes the copy. The approval card (registered in the
same module) names the realm, the flow it copies, the new flow, that every
browser login of the realm will use it, and the way back:
`keycloak.realm.update` with `{"browserFlow": "browser"}`. The op is pinned
as a plain `write` in `connectors/keycloak/op_classes.py`.

### Console touch flow (#6213)

`keycloak.authflow.ensure_approval_touch` (`ops_authflow_touch.py`, the
flow shape and metadata in `ops_authflow_touch_schemas.py`) — risk level
`dangerous`, approval required, group `authflow_write`, params `client_id`
(only `meho-web`; the schema refuses another client) and `replace_custom_login` (default `false`). It gives a running realm what the chart's realm
file gives a new one: the login flow `meho approval touch` with level 1
(the normal login) and level 3 (`acr_values=meho-touch`, a passkey every
time; level 2 is kept for the approval sign-in, `meho-approve`). On the target's managed realm:

1. Find the client. Missing: stop with `client_not_found`, nothing
   written. The realm's passkey policy must ask for user verification
   (`webAuthnPolicyPasswordlessUserVerificationRequirement` is
   `required`); otherwise a touch could pass without a PIN or fingerprint,
   so the op stops with `verification_not_required`, nothing written.
2. Find the flow. Missing: check that the Keycloak has every step
   (`GET .../authentication/authenticator-providers`; Keycloak 26.4 added
   `conditional-credential`), else stop with `missing_step` before any
   write. Then make it (`POST .../flows`), add each step and
   sub-flow in order, read the steps back, set each requirement (a new
   step starts `DISABLED`; steps are matched by place, because the level
   condition is in the flow twice), and give the four steps with
   settings their config (`POST .../executions/{id}/config`). Read it
   again: steps, requirements and every setting must match
   (`check_failed` otherwise). There with the same shape and settings:
   nothing written. There with another shape: stop with `other_steps`.
3. Map `meho-touch` to level 3 in the realm attribute `acr.loa.map`,
   next to the names already there (full realm `PUT` with
   `merge_representation`, read back). Mapped to another level: stop
   with `loa_conflict` before the bind.
4. Add the `amr` mapper (`oidc-amr-mapper`) to the client unless it has
   one. A mapper there that leaves the claim out of the ID token, the
   access token or the introspection gets those settings turned on (a
   `PUT` of that mapper, read back; `check_failed` otherwise).
5. When the realm's browser flow has a company login default on its
   `identity-provider-redirector` step, give the touch flow's redirector
   the same `defaultProvider` (new config alias
   `meho-company-login-redirect-touch`, the name `core/company_login.py`
   uses, or a `PUT` of the config that is there; read back). Without it
   the console login stops going straight to the company login until the
   next chart upgrade. When the realm's flow has no default, a default on
   the touch flow is removed (`DELETE` of its config, read back), as
   `core/company_login.py` does.
6. Bind the flow as the client's browser flow (full client `PUT`, read
   back). This is the last write. Level 1 is a copy of Keycloak's
   default login, so the op binds only when the realm's browser flow is
   `browser` with the default steps, requirements and settings, or
   `browser with passkeys` with the steps and settings of that `browser`
   plus the passkey step, and the client has no browser flow of its own.
   Both flows can be edited, so the op reads them. The default shapes
   are in `ops_authflow_default_login.py` (the Go helper has the same
   list in `cli/internal/cmd/admin/keycloak/defaultlogin.go`): Keycloak
   26.0 to 26.2, 26.3 and newer, with or without the passkey condition,
   WebAuthn, recovery codes and the organization step. The company
   login default on the redirect step is allowed; it is MEHO's own
   setting. The shapes with the organization step count only while the
   realm's `organizationsEnabled` is false or missing: level 1 has no
   organization step. Otherwise it
   makes the flow, does not bind it, and returns `bound: false` with
   `not_bound_reason`. With `replace_custom_login: true` it binds anyway;
   `previous_browser_flow_id` names the flow it replaced. A client bound
   to the touch flow already stays bound and returns `bound: true`, also
   on a later run without `replace_custom_login`.

The result is `{realm, flow_alias, flow_id, flow_created, flow_steps,
loa_map_changed, amr_mapper_added, amr_mapper_fixed, redirect_default_copied, client_id, client_uuid,
bound, not_bound_reason, browser_flow_id, previous_browser_flow_id, binding_changed}`. Errors
raise `KeycloakTouchFlowError` with a stable `code`. A test keeps the
op's flow equal to the realm file's. The approval card names the realm,
the client, the new flow, who is affected, and the way back:
`keycloak.client.update` with `{"authenticationFlowBindingOverrides":
{"browser": ""}}`. The op is pinned as a plain `write` in
`connectors/keycloak/op_classes.py`.

### Park-time approval preview (#1857)

Eighteen of the write ops register bespoke `proposed_effect` preview builders
(twelve in `connectors/keycloak/ops_write_preview.py`, one in
`ops_user_required_actions.py`, one in `ops_login_check.py`, one in
`ops_authflow.py`, one in
`ops_authflow_passkey.py`, one in `ops_authflow_touch.py`, one in
`ops_write_realm_smtp.py`), wired onto the per-op hook
(`operations/_preview.py`, #1437) by an import side-effect in the package
`__init__`. They give the approval reviewer a resource-centric view at park
time — secrets scrubbed via the same `redact_secret_fields` the read ops
use:

| op_id | preview keys |
|---|---|
| `keycloak.realm.create` | `{resource, realm, representation}` |
| `keycloak.user.create` | `{resource, username, realm, representation[, password_source, password_secret_ref]}` |
| `keycloak.user.reset_password` | `{resource, username, id, realm, password_source, password_secret_ref, temporary[, password_secret_mount, password_secret_key]}` |
| `keycloak.role_mapping.assign` | `{resource, username, id, realm, granted_roles, effective_roles}` |
| `keycloak.group.create` | `{resource, name, parent_id, realm, attribute_keys, attributes}` |
| `keycloak.group.update_attributes` | `{resource, id, name, realm, replace, attribute_keys, attributes}` |
| `keycloak.group.member.add` / `.member.remove` | `{resource, action, user_id, username, group_id, group_name, realm}` |
| `keycloak.user.delete` | `{blast_radius}` — user name, enabled or not, groups |
| `keycloak.group.delete` | `{blast_radius}` — name, path, member count (up to 1000), sub-group count; direct sub-groups as children |
| `keycloak.client.delete` | `{blast_radius}` — client id, enabled or not, public or confidential; its service-account user as a child; never the secret |
| `keycloak.realm.delete` | `{blast_radius}` — realm, enabled or not, user / client / group counts; never the realm body |
| `keycloak.user.required_actions.update` | `{resource, [username,] id, realm, add, remove, current_available, user_available[, user_note, current_required_actions, resulting_required_actions]}` (registered in `ops_user_required_actions.py`) |
| `keycloak.user.check_login` | `{resource, username, realm, client_id, password_source, password_secret_ref[, password_secret_mount, password_secret_key]}` (registered in `ops_login_check.py`) |
| `keycloak.authflow.ensure_approval_flow` | `{resource, realm, flow, client_id, client_lookup_needs_one_of, roles_needed, rights_check}` (registered in `ops_authflow.py`) |
| `keycloak.authflow.ensure_passkey_code_skip` | `{resource, realm, copies_flow, new_flow, affects, way_back, roles_needed, rights_check}` (registered in `ops_authflow_passkey.py`) |
| `keycloak.authflow.ensure_approval_touch` | `{resource, realm, client_id, new_flow, affects, way_back, client_lookup_needs_one_of, roles_needed, rights_check}` (registered in `ops_authflow_touch.py`) |
| `keycloak.realm.update` | `{resource, realm, representation[, smtp_password_source, smtp_password_secret_ref]}` (registered in `ops_write_realm_smtp.py`) |

The group builders surface `attribute_keys` (which attributes change,
e.g. `tenant_id` / `tenant_role`) and echo the attribute map scrubbed —
attributes are not secrets, but a stray `password`-keyed attribute is
redacted for defence in depth.

`keycloak.user.create` classifies as `credential_write`, so the *generic*
params-echo default (#1856) is suppressed for it — but a bespoke builder is
the deliberate exception (it owns its field discipline), so the user-create
builder runs and scrubs the inline password
(`representation.credentials[].value`) to `***REDACTED***` while the
username stays visible. Because `redact_secret_fields` also covers the
generic credential key names (notably `password`, case-insensitively), the
bespoke builders are at least as strict as the generic echo they bypass: a
`RealmRepresentation.smtpServer.password` (or any `password`-keyed field
anywhere in an `additionalProperties` representation) is scrubbed too, so no
cleartext secret reaches the durable `proposed_effect` row. A Vault-sourced
password (`password_secret_ref`) is a path, not a secret, so it is surfaced
as `password_source: "vault"` + the ref. The other write ops fall
through to the generic params-echo
default. Most builders are pure (no connector I/O) and so fail-soft by
construction. The four delete builders are not: they read the object live
(so the egress-free `preview_operation` path, which has no connector, gets
no card from them) and raise on purpose to refuse a delete. See
[`approvals.md`](approvals.md) "`proposed_effect` builder hook" for the
registry contract.

**Spec-reconcile lane (#2988).** Every request path the connector dispatches
lives as a `_*_PATH` template constant in
`backend/src/meho_backplane/connectors/keycloak/_paths.py` (hoisted out of
inline f-strings by #2988); handlers fill a template via `fill_path` (which encodes every value), whose
placeholder names are byte-for-byte the pinned spec's own parameter names
(`{realm}`, `{client-uuid}`, `{user-id}`, `{role-name}`, `{group-id}` — and
the camelCase `{groupId}` on the user-group membership sub-resource, a
Keycloak spec quirk). The lane
[`backend/tests/test_connectors_keycloak_spec_reconcile.py`](../../backend/tests/test_connectors_keycloak_spec_reconcile.py)
(the #2980 harness; parse-only, runs in the required unit sweep, uniform
skip when the shelf is unconfigured) introspects those live constants and
asserts all 55 reconciled `METHOD:/path` op_ids (19 at #2988, +10 group
paths at #3280, +4 delete paths at #3944, +1 user logout path at #3851,
+3 realm-delete paths at #3886, +8 login flow and identity provider
paths at #5621, +3 passkey step paths, +1 user PUT path at #4940,
+5 client role and credential delete paths, +1 client role users path)
are served by the pinned
`keycloak-26.3` shelf spec (`keycloak-admin-openapi.json` — the vendor's
Admin REST API OpenAPI at the lab's deployed 26.3.3, from Maven Central
`org.keycloak:keycloak-api-docs-dist:26.3.3`, Apache-2.0). Three dispatched
paths are pinned as evidenced exclusions rather than reconciled — the OIDC
token mint (`POST /realms/{realm}/protocol/openid-connect/token`; specified
by OAuth 2.0 / OIDC discovery, not the Admin REST OpenAPI), the OIDC logout
the login test uses (`POST /realms/{realm}/protocol/openid-connect/logout`)
and
`GET /admin/serverinfo` (unmodeled by the published spec; already
best-effort in `fingerprint`) — and an armed test asserts they stay
unserved, so a future spec pin that begins serving one forces its promotion
into the reconciled set. Standard:
[`docs/decisions/spec-reconcile-guards-standard.md`](../decisions/spec-reconcile-guards-standard.md).

## Target configuration

Base URL is `https://{host}[:{port}]` from `HttpConnector._base_url`. The
two realm knobs live on `target.extras` (no schema migration):

- `admin_realm` — realm the admin client authenticates against (default
  `master`).
- `managed_realm` — realm the connector manages + fingerprints. **Required.**
  MEHO has no built-in realm name: a target must name its realm.

Resolved through `resolve_realm_config`. The admin realm falls back to
`master` when it is absent or empty, also when the `extras` attribute is
missing. The managed realm never falls back: with no `managed_realm` the
function raises `KeycloakManagedRealmMissingError`.

**A realm is one plain name.** `targets/required_extras.py`
(`realm_name_problem`) refuses a managed realm, or a set admin realm, that
holds `/`, `\`, `?`, `#` or `%`, a control character, white space at the
start or the end, is made only of dots, or is longer than 255 characters
(Keycloak's own column size). MEHO trims no realm anywhere: a value with
spaces around it is refused, at REST, CLI and in the console. The same
check runs at create, at update and before every Keycloak call. A realm
that comes as an operation parameter passes it too
(`connectors/keycloak/realm_params.py`): `realm` and
`representation.realm` of `keycloak.realm.create` / `keycloak.realm.update`,
`realm` of `keycloak.realm.delete` and of `keycloak.user.check_login`.
A params check refuses a bad value before the policy gate, so before a
call waits for approval. The `<realm>` segment of a secret broker ref
(`<target>/<realm>/<username>#password`, `<target>/<realm>/clients/<id>#secret`)
must be plain too.

**A target works on one realm only.** The managed realm is a fence, not a
default. `realm_params.py` (`FENCED_OPS`) refuses a realm value that is not
the managed realm for four ops: `keycloak.realm.update` (`realm` and
`representation.realm`), `keycloak.realm.create` (`realm` and
`representation.realm`), `keycloak.realm.delete` (`realm`) and
`keycloak.user.check_login` (`realm`). The
refusal runs twice. `realm_fence_park_check` refuses before the call waits
for approval (and in `preview_operation`), so nothing is stored and nothing
is sent to Keycloak. `realm_param`, with the target, refuses again in the
handler, for a call that does not wait for approval. The text says: use a
target that names that realm as its managed realm. It never repeats the
value the caller gave. The `realm` parameter stays so that a call that names
the managed realm still works; it will be removed. `keycloak.realm.create`
always sends the managed realm as the name of the new realm, also when the
call names none; that name must be plain ASCII. So `keycloak.realm.delete`
deletes only the managed realm of its target. `check_realm_guards` still
refuses `master`, the target's admin realm and MEHO's own login realm. Its
approval card names the realm, with the user, client and group counts.
Every other op takes no realm value and always acts on the managed realm.
`keycloak.realm.get` and `keycloak.realm.update` also check the realm that
Keycloak answers with (`check_answered_realm` in `realm_params.py`): its
`realm` must be exactly the managed realm, with the same case and accents.
Another name, no name, or an answer that is not an object is an error, so
`realm.get` returns no realm data and `realm.update` sends no write.
Every other operation has the same check (`ManagedRealmChecks` in
`managed_realm_check.py`). The request helpers of the connector read the
realm before a request inside it (users, clients, groups, roles, flows) and
before a write of the realm settings, so a wrong answer returns nothing and
sends nothing. This covers approval cards and the `keycloak:` sides of
`secret.move` too. `keycloak.user.check_login` runs it before it sends the
password. An operation that reads the realm settings also checks that
answer; `keycloak.authflow.ensure_passkey_code_skip` checks both realm reads
around its write (a wrong answer before the write sends no PUT). A passed check counts only inside one run of an operation, and
there for at most 5 seconds; each run starts with a new one. A request
outside a run (a `keycloak:` side of `secret.move`, an approval card, the
check before an approved run) reads the realm first every time, so a call
never uses a check of an earlier call. An operation that sends another one
through the connector's `execute` shim starts a run for the inner call, so the
inner approval card and the check before its approved run read the realm
themselves. Every admin login with at least one
`realm-management` role in the realm can read the name. When Keycloak
refuses this read with 403, also the read that `realm.update` makes before
its write and the read that `events.list`, `admin_events.list` and
`auth_flow.step.list` make before they ask for events or flow steps,
nothing more is sent and the result is the usual
`connector_http_403` result (`http_status` 403, `upstream_message`,
`permission_headers`). Its `error` text starts with a fixed sentence: MEHO's
read of the managed realm was refused, and the login needs at least one
`realm-management` role in that realm, for example `view-realm`
(`ManagedRealmReadRefusedError`). The sentence holds no vendor text, so an
operation that sends a secret (`check_login`, `realm.update`) keeps it. A
`keycloak.realm.create` that names no realm (no `realm` value, an empty
name or a null name, also in `representation`) counts as a write in the
login realm on every target, so a platform admin must approve it
(`ops_write_login_realm_rule.py`). A create that names the managed realm is
judged by that name.
The secret broker refs follow the same fence: `managed_realm_problem`
(`secret_endpoint.py`) refuses a `keycloak:` ref whose `<realm>` is not the
managed realm of its target. `check_secret_move_realms`
(`connectors/secret/move_preview.py`) runs in the check of `secret.move`
before it waits for approval, and it is that check for the source of
`secret.handoff.export`. It also refuses a target name that fits more than
one target. When an approved move runs, the sink's `check_target` compares
the realm again before the source is read, and the sink and the source
refuse it again before any call to Keycloak.

**Every answer names the realm.** `answer_realm.py` (`name_the_realm`,
applied to `KeycloakConnector`) wraps each op handler. With the switch
`KEYCLOAK_ANSWER_REALM` on (`Settings.keycloak_answer_realm`, off by
default), a dict answer gets the field `managed_realm` first, set to the
realm the call acted on. A read answer and a write answer show the same
field. With the switch off, no answer has the field. The summary of a long
answer (a list or one large object) keeps the field whole, also when a long
realm name is over the size limit of the other plain values. The dispatcher
passes the field name to the reducer directly
(`operations/required_fields.py`). It is not part of an operation's
instructions: the operation detail does not show it, and an admin's edit of
the instructions does not remove it. With the switch off nothing is passed.
The field changes what
an AI agent reads, so it stays off until it is measured. The `meho keycloak`
commands print it as `managed realm:` when the answer has it.
The approval card of a Keycloak write shows the realm in its opening
summary: the dispatcher stamps `target_realm` on `proposed_effect`
(`target_managed_realm` in `targets/keycloak_realm_warnings.py`) and the
console renders it in the "What this request does" box. A person always sees
it. `meho_approvals_get`, `meho_approvals_list` and the REST reads of an
agent login return it only while the switch is on (`SWITCHED_EFFECT_KEYS` in
`operations/_preview.py`). `meho targets describe` shows a `realms:` line
with the admin realm and the managed realm of a Keycloak target; `meho
targets probe` shows both in its `extras` line, also next to the error when
the probe fails. The `targets.probe` operation returns no extras.

A Keycloak target with no managed realm, or a realm that is not a plain
name, is refused like this:

- **Operations.** Every operation on it fails before any call to Keycloak.
  `auth_headers` checks the realms first, before the credential read and
  also when an admin token is still cached, so no credential is read from
  the secret store and no request is sent. The error text says how to set
  the realm.
- **Probe and fingerprint.** `meho targets probe` answers
  `reachable: false` with the same text.
- **Doctor.** `meho doctor` lists every Keycloak target MEHO refuses, as a
  warning with the fix (`cli/internal/cmd/doctor_keycloak_realm.go`). It
  reads `GET /api/v1/targets/checks/keycloak-realm`
  (`api/v1/targets_keycloak_realm.py`): the caller's tenant, or every
  tenant for a platform admin who is a person. Against an older backplane
  without that route it reads the caller's targets one by one. A realm of
  only spaces counts as no realm, here and everywhere else.
- **Create and update.** `POST /api/v1/targets` and `PATCH` (also
  `meho targets add`, `meho targets update`, `meho targets import` and the
  `targets.register` and `targets.update` operations) answer HTTP 422 with
  the same text. An update is checked on the target as it will be after the
  write: sending `extras` without `managed_realm`, or changing the product to
  `keycloak` on a target without one, is refused. The check lives in
  `targets/required_extras.py`. The console create and edit forms have a
  "Managed realm" field (`ui/routes/connectors/forms_realm.py`); for a
  Keycloak target it is required. The edit form keeps every other extras
  key, so an older target without a realm can be fixed in the console.
- **Settings file import.** `POST /api/v1/settings/import`
  (`instance_settings/service.py`) runs the same check in the preview as in
  the apply, so the preview names the same mistake.

**Allowed, but with a warning.** A managed realm that is the target's
admin realm (`master` by default), or the realm MEHO itself signs in with
(the realm in `keycloak_issuer_url` / `keycloak_admin_url`), is allowed.
`targets/keycloak_realm_warnings.py` gives one line for each case:

- `POST` / `PATCH /api/v1/targets` answer with a `warnings` list
  (`TargetWriteResult`); `meho targets add` / `update` print each line on
  stderr.
- `targets.register` and `targets.update` add `warnings` to their answer,
  only when there is one. A call made with a token waits for approval, so
  its card shows the lines first: each op registers a card-warnings builder
  (`register_card_warnings`, `targets_register_card_warnings` and
  `targets_update_card_warnings`), and the dispatcher stamps the lines as
  `target_warnings`. They come from the target as it will be after the
  write: the sent `product` and `extras`, else the stored ones. A call with
  no warning has a card without the part.
- The console create and edit forms show the lines after the save
  (`_saved_warning_modal.html`, from `forms_realm.saved_with_warnings`)
  instead of going straight back to the targets list.
- The settings file import puts each line, with the path of the target
  entry, in the `warnings` of the preview and of the apply. The import
  writes at once and has no approval card.
- The dispatcher stamps the lines as `target_warnings` on the approval
  card of every write on such a target; the console shows them as a
  "Check the target" box.

To set or correct the realm of an existing target, change that one key.
Every other extra keeps its value:

```console
$ meho targets update <name> --set-extra managed_realm=<realm>
```

## Dependencies

- `connectors/adapters/http.py` — `HttpConnector` base (client pooling,
  retry/timeout, `_get_json`).
- `connectors/_shared/vault_creds.py` — `load_vault_secret_data` (the
  operator-context KV-v2 read) and `VaultCredentialsReadError`.
- `connectors/_shared/vcf_auth.py` — `is_acceptable_auth_model` (the
  shared auth-model boundary gate).
- `connectors/_shared/system_operator.py` — `synthesise_system_operator`
  for the operator-less probe path.
- `operations/typed_register.py` — `register_typed_op_registrar` (the
  T2 seam).
- `httpx` 0.28.x — async HTTP transport.

## Known issues / future work

- `keycloak.idp.create` (identity-provider federation) is deferred — not
  exercised by the bootstrap scripts (#1406). A future task can add it
  under the same registrar walk.
- Object deletes cover users, groups and clients (#3944) and whole realms
  (#3886). There is no client-scope delete.
- No logout-revoke on `aclose` — admin access tokens are short-lived;
  revoke-on-close is deferred (same posture as NSX / vRLI).
- `/admin/serverinfo` is undocumented (though stable across 26.x); the
  version read is best-effort and non-fatal by design.

## References

- Issue: https://github.com/evoila/meho/issues/1393
- Group-lifecycle write ops: https://github.com/evoila/meho/issues/3280
- Governed user / group / client deletes: https://github.com/evoila/meho/issues/3944
- User session logout: https://github.com/evoila/meho/issues/3851
- Governed realm delete: https://github.com/evoila/meho/issues/3886
- Credential whitespace strip + token error_description: https://github.com/evoila/meho/issues/1474
- Parent initiative: https://github.com/evoila/meho/issues/1388
- Keycloak token endpoint + client_credentials grant:
  https://www.keycloak.org/securing-apps/oidc-layers
- OAuth 2.0 token-endpoint error response (RFC 6749 §5.2):
  https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
- RealmRepresentation:
  https://www.keycloak.org/docs-api/latest/javadocs/org/keycloak/representations/idm/RealmRepresentation.html
- ServerInfoRepresentation:
  https://www.keycloak.org/docs-api/latest/javadocs/org/keycloak/representations/info/ServerInfoRepresentation.html
