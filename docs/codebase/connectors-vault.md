# Connector: vault (HashiCorp Vault 1.x)

## Overview

The `vault` connector is a **typed** connector: operations are
hand-coded Python handlers against the `hvac` SDK, registered into the
G0.6 `endpoint_descriptor` table via `register_typed_operation()` at
lifespan startup. It dispatches under the
`(product="vault", version="1.x", impl_id="vault")` registry triple.

Vault publishes an OpenAPI spec, but the shipped chassis already used
hand-coded HTTP against Vault's REST (G0.2-T5 #244), so Vault stays
typed per the minimum-disruption decision in Initiative #366. Switching
to generic-ingested is a v0.2.next consideration if Vault's surface
grows substantially.

Auth model: `shared_service_account`. Every operator's Keycloak JWT is
forwarded to Vault's JWT/OIDC auth method; the resulting per-request
Vault token is revoked on context exit. The unauthenticated
`/sys/health` endpoint is the one exception — it needs no token. The JWT
**role** defaults to the deployment-global `meho-mcp` but is
**per-target overridable** (#3274) — see
[Per-target role resolution](#per-target-role-resolution-3274).

Source: `backend/src/meho_backplane/connectors/vault/`.

## Per-target role resolution (#3274)

The connector is **JWT-federated**: the operator's runtime JWT is
forwarded to Vault's JWT auth method under a **role**, and that role's
policy *is* the ACL for the dispatch. There is no stored per-target
credential — a vault `Target`'s `secret_ref` stays `NULL`. Before #3274
there was exactly one role for all vault dispatch (`meho-mcp`, the #2757
seam keyed only the check-runner). That made a governed teardown's
`vault.kv.delete` run under the read-only `meho-mcp` role and
fail-closed; the only alternatives were widening `meho-mcp` (grants every
operator standing delete) or a dispatch-flag the human/blueprint-initiated
delete does not carry.

#3274 makes the **role target-derived**. A vault `Target` may carry, in
its `extras`, the role — and optionally the JWT auth mount the role lives
on:

| `extras` key | required | meaning | fallback when absent |
|---|---|---|---|
| `vault_role` | selector | JWT role to log in under | `settings.vault_oidc_role` (`meho-mcp`) |
| `vault_mount` | optional | JWT auth-method mount the role lives on | `settings.vault_oidc_mount_path` |

Only a platform admin may set or change these two keys. `POST` and
`PATCH /api/v1/targets`, and `targets.register` (which calls the same
create handler), run `enforce_vault_login_extras_platform_admin`
(`targets/vault_login_extras.py`) before they store `extras`: when the
stored value of `vault_role` or `vault_mount` would change and the
operator has no `platform_admin`, the request gets HTTP 403
`vault_login_role_requires_platform_admin`. A `PATCH` that re-sends the
same values, or touches other fields, passes; so an existing target keeps
its role and still logs in under it. The resolver below does not change.

The login mount (`vault_mount` on a Vault target, and the install setting
`VAULT_OIDC_MOUNT_PATH`) must be a plain mount path such as `jwt` or
`team-a/jwt` (the mount rule of `path_params.py`: no empty, `.` or `..`
part, no `?`, `#`, `%`, backslash or control character): a create or update
of a target with another value gets a 422 and stores nothing
(`check_target_login_mount` in `target_auth.py`), MEHO does not start with
another install value, and every Vault login checks the mount again
(`plain_login_mount` in `auth/vault.py`) and sends no request when it fails.

The Vault **address** stays global (`settings.vault_addr`) — there is one
Vault. Only role + auth-mount are per-target.

`target_auth.py` owns the resolution: `resolve_vault_target_auth(target)`
reads the two keys (product-gated to `product == "vault"`; a blank /
whitespace / non-string value normalises to "no override"), and
`vault_client_for_target(operator, target)` forwards them to
`auth.vault.vault_client_for_operator(operator, role=…, mount_path=…)`.
Every KV handler (`ops.py`), auth handler (`ops_auth.py`,
`ops_auth_write.py`), identity handler (`ops_identity.py`), token handler
(`ops_token.py`, `ops_token_role.py`) and sys handler (`ops_sys.py`,
`ops_sys_bootstrap.py`, `ops_sys_cluster.py`, `ops_sys_policy.py`, #3945)
opens its client through that one helper, so a target naming a role governs
its whole KV, auth, identity, token and sys dispatch (#4970). Only
`vault.sys.health` logs in to nothing: it reads the unauthenticated health
endpoint. Role selection
precedence at the login site (`auth.vault._resolve_login_role`) is:
**per-target override (#3274) → check-runner role (#2757) → per-tenant role
(#3852) → deployment-global `vault_oidc_role`**.

The **per-tenant tier (#3852)** consults `settings.vault_oidc_role_by_tenant`
— a comma-separated `<tenant-uuid>=<role>` map (env `VAULT_OIDC_ROLE_BY_TENANT`,
empty by default) — keyed on `operator.tenant_id`. It lets one fixed role stop
spanning tenants on a shared multi-tenant instance: an
operator of a sandbox tenant logs into a role whose `bound_claims` + Vault
policy it satisfies, for **both** the target-less `vault.kv.*` family (which
dispatches with `target=None`, so the per-target override never fires) and any
target's `secret_ref` read (`_shared/vault_creds.py`, which passes `role=None`).
It sits **below** the check-runner tier deliberately — the synthetic
check-runner operator carries a `tenant_id` too, but its dedicated
background-dispatch role (#2757) must keep winning. An empty map makes the tier
inert (every tenant keeps `vault_oidc_role`). Malformed map entries fail the
pod start (`Settings._vault_oidc_role_by_tenant_must_be_uuid_role_csv`) rather
than silently misrouting a login. The setting only **selects** a role; the
fail-closed isolation boundary is each role's policy + `bound_claims`,
provisioned consumer-side.

The **shared-role list** is `settings.vault_oidc_role_tenants` — a
comma-separated list of tenant UUIDs (env `VAULT_OIDC_ROLE_TENANTS`, empty by
default). Empty means every tenant with no map entry gets `vault_oidc_role`.
When set, only a tenant in the list gets `vault_oidc_role`. A tenant in
neither the list nor `VAULT_OIDC_ROLE_BY_TENANT` gets a `VaultRoleDeniedError`
that names the tenant and tells the admin to add it to
`VAULT_OIDC_ROLE_BY_TENANT`; no Vault call is made. The list also covers the
check-runner login (Sensors and event intake) when `VAULT_CHECK_RUNNER_ROLE` is
empty: that login uses `vault_oidc_role`, so a runner of a tenant in neither
the list nor the map gets the same refusal. The per-target role, a set
check-runner role and the map entries are not affected. A value of only commas
fails the pod start. A tenant id that is
not a UUID fails the pod start. Leave it empty on the chart's built-in Vault,
where one role serves every tenant.

Guarantees:

- **Backward-compatible.** A target naming no role (and every non-vault
  caller — `_shared/vault_creds.py`, `wrapped_creds.py`, the federation
  read) passes `role=None` / `mount_path=None`, so the login resolves the
  settings-global role byte-for-byte. Existing deployments are unchanged.
- **Fail-closed.** A resolved role Vault denies surfaces
  `VaultRoleDeniedError` from the login with **no** fallback to the wide
  role — the #2757 no-silent-widen rule, extended to the per-target role.
- **Null-version safe.** A teardown target (for example `vault-teardown`)
  may ship `version=null`; it resolves to the connector via the wildcard
  registration (G0.15-T6 #1215), and role resolution keys on `product` +
  `extras` alone, never `version`.
- **Preflight-consistent.** The park-time write-capability preflight runs
  under the resolved role too (it takes the dispatch `target`), so the
  approval banner reflects the role that will execute.

Checks/sensors pinned to a role-overridden target authenticate under that
override — so if the override role lacks the grant a sensor's op needs, the
evaluation fails closed to `unknown` (a `VaultRoleDeniedError`), which is a
loud flag of a misconfigured sensor rather than a silent widen; pin
monitoring sensors on the standard target, not the delete-scoped one.

Consumer-side provisioning (the `meho-teardown` role + `vault-teardown`
target registration) is documented in
[`docs/cross-repo/vault-provisioning.md`](../cross-repo/vault-provisioning.md)
§8; verified end-to-end in a lab deployment.

## Key types

- **`VaultConnector`** (`connector.py`) — `Connector` subclass.
  `product="vault"`, `version="1.x"`, `impl_id="vault"`. Its
  `fingerprint` and `probe` methods read `GET /v1/sys/health` through
  the shared `auth.vault` seams. `execute` is a thin shim that
  delegates to the G0.6 dispatcher (parameter validation, policy gate,
  audit, broadcast, JSONFlux) so pre-G0.6 callers keep working.
  `fingerprint` also tells HashiCorp Vault from OpenBao, which share
  this connector and the same API. An OpenBao health answer has no
  `enterprise` key (every HashiCorp answer has one) and its version is
  2.0 or higher. Then the fingerprint says vendor and product
  `openbao`; otherwise `hashicorp` and `vault`.
- **`OpenBaoConnector`** (`connector.py`) — a small subclass of
  `VaultConnector` for OpenBao. `product="vault"`, `version="2.x"`,
  `impl_id="vault-openbao"`. It exists because one class holds one
  version range, and OpenBao 2.x uses the same numbers as HashiCorp
  Vault 2.x. The two ranges:

  | Product | Class | Range |
  |---|---|---|
  | HashiCorp Vault | `VaultConnector` | `>=1.18,<2.0` |
  | OpenBao | `OpenBaoConnector` | `>=2.0,<3.0` |

  Both register under the product `vault`, so a target with product
  `vault` is served by the class whose range holds its probed version.
  `OpenBaoConnector` also sets `fingerprint_products = {"openbao"}`: it
  serves only a target whose probe found OpenBao. So a HashiCorp Vault
  2.x target gets `no_connector`, and so does a 2.x target that was
  never probed (probe it first). The operations are registered once,
  under `vault-1.x`, and run on either class. A Sensor on `vault-1.x`
  fits an OpenBao target too: the Sensor check accepts a connector when
  the resolver picks a subclass of it for the target. `VaultConnector` sets `strict_version_range`, so a
  known version outside both ranges (Vault below 1.18, HashiCorp Vault
  2.x, anything 3.0 or higher) gets a `no_connector` answer that names
  the ranges. A target with no known version still resolves to
  `VaultConnector`, and a probe skips the range check. A version that
  an operator typed by hand as `1.x` or `1` is read as `1.0`, which is
  below 1.18, so that target gets `no_connector`. Set the full version
  (for example `1.18.4`) or clear the field so the probe fills it in.
- **Operator-aware JWT (G0.8-T3 #629)** — the operator's bearer token
  is request-scoped state on the `Operator` the dispatcher threads to
  handlers whose signature names an `operator` parameter
  (`operations/_branches.py::dispatch_typed`). The Vault handlers read
  `operator.raw_jwt`; the token is **never** read off the persisted
  `Target` (a per-request bearer must not live on a shared, persisted
  target row). The pre-G0.3 `VaultTarget` stub that carried `raw_jwt`
  was deleted by #629; `probe`/`fingerprint`/`execute` are typed
  against the real `targets.schemas.Target | None`.
- **KV-v2 op group** (`ops.py`) — `register_vault_typed_operations()`
  registers the `vault.kv.*` surface (G0.6-T-Refactor shipped
  `vault.kv.read`; G3.3-T1 #545 adds list/put/versions/delete). Group
  key `kv`. `vault.kv.read` / `vault.kv.list` are classified
  `credential_read` (decision #3 — aggregate-only broadcast).
- **`sys` op group** (`ops_sys.py`, G3.3-T2 #546; policy ops
  G3.15-T2 #1410; bootstrap ops G3.15-T5 #1413) —
  `register_vault_sys_typed_operations()` registers six read-only
  diagnostics ops, the four ACL-policy ops, and the four bootstrap
  enable/tune ops under group key `sys`. The diagnostics ops are all
  `safety_level='safe'`,
  `requires_approval=False`:
  - `vault.sys.health` — `GET /v1/sys/health`. **Shares** the
    probe-path implementation: calls `auth.vault._build_client`
    (unauthenticated, settings-driven), `_to_thread_read_health`, and
    `_classify_health_response` — the same three seams
    `VaultConnector.probe`/`fingerprint` use. No JWT needed; the
    `target` arg is accepted to satisfy the dispatcher's typed-handler
    signature but is unused.
  - `vault.sys.seal_status` — `GET /v1/sys/seal-status`. Returns the
    raw seal-status object.

    `health` and `seal_status` answer for the **one node** behind the
    target's address. In a cluster with integrated storage (raft) that
    address reaches the active node, so both say `sealed: false` even
    when a standby node came back sealed after a restart. Their
    descriptions and `llm_instructions` say so and point to the two
    cluster-wide reads below.
  - `vault.sys.ha_status` — `GET /v1/sys/ha-status`. Returns
    `{nodes: [...]}`, one row per node the active node has heard from
    (`hostname`, `api_address`, `cluster_address`, `active_node`,
    `last_echo`, `version`, `clock_skew_ms`, `echo_duration_ms`).
    Vault puts the list under `data.Nodes` (capital N); the handler
    also accepts a lower-case key. Enterprise-only fields are dropped.
  - `vault.sys.raft.autopilot_state` —
    `GET /v1/sys/storage/raft/autopilot/state`. Returns `healthy`,
    `failure_tolerance` (how many more nodes may fail before Vault
    stops), `leader`, and `{servers: [...]}` with one row per raft
    server sorted by id (`id`, `name`, `address`, `status`,
    `node_status`, `node_type`, `healthy`, `last_contact`, `last_index`,
    `last_term`, `stable_since`, `version`). Vault returns `servers` as
    a map keyed by raft id; the handler turns it into a list so the
    answer is set-shaped. Vault's `voters` id list is left out on
    purpose: a second top-level list would stop the result reduction
    from finding the server rows, and each row's `status` already says
    whether the server is the leader, a voter or a non-voter. The
    `result_scalars` hint keeps `healthy`, `failure_tolerance` and
    `leader` next to the reduced rows. Only clusters with raft storage
    answer; a Vault on another storage backend returns an error, which
    surfaces as `connector_error`.

    Both live in `ops_sys_cluster.py` (split out to keep `ops_sys.py`
    small) and are registered from
    `register_vault_sys_typed_operations()`. hvac 2.4.0 has no helper
    for either endpoint, so they call `client.adapter.get(<api path>)`
    through the operator client. A 403 raises
    `hvac.exceptions.Forbidden`, which the dispatcher turns into the
    normal `connector_vault_forbidden` error.

    **Vault policy the two reads need.** Both paths need the `read`
    capability. Neither is sudo-protected (Vault's root-protected
    endpoint list does not name them). The autopilot read must run in
    the root namespace. Add this to the policy of MEHO's Vault role
    (the role the operator JWT logs in to: the target's `vault_role`,
    else `VAULT_OIDC_ROLE`):

    ```hcl
    path "sys/ha-status" {
      capabilities = ["read"]
    }
    path "sys/storage/raft/autopilot/state" {
      capabilities = ["read"]
    }
    ```

    Without the grant the ops return `connector_vault_forbidden`.
  - `vault.sys.mounts.list` — `GET /v1/sys/mounts`. Returns the
    envelope's `data` under a `mounts` key.
  - `vault.sys.auth.list` — `GET /v1/sys/auth`. Returns the envelope's
    `data` under an `auth_methods` key.

  The five authenticated ops forward the operator JWT via
  `vault_client_for_target`, so the target's `extras["vault_role"]` picks
  the Vault role, and offload the blocking `hvac` call with
  `asyncio.to_thread`.

  The ACL-policy ops (`ops_sys_policy.py` — handlers/schemas split out
  to keep `ops_sys.py` under the 600-line file budget; registered from
  the same `register_vault_sys_typed_operations()` so the whole `sys`
  group lands from one place):

  | op_id | hvac call | safety_level | requires_approval | op_class |
  |---|---|---|---|---|
  | `vault.sys.policy.read` | `sys.read_policy` | safe | False | `other` |
  | `vault.sys.policy.list` | `sys.list_policies` | safe | False | `read` |
  | `vault.sys.policy.write` | `sys.create_or_update_policy` | dangerous | True | `write` |
  | `vault.sys.policy.delete` | `sys.delete_policy` | dangerous | True | `write` |

  All four forward the operator JWT via `vault_client_for_target`, so the
  target's `extras["vault_role"]` picks the Vault role (#3945), and
  offload the sync `hvac` call with `asyncio.to_thread`. `policy.delete`
  also registers a park-time permission preflight: `sys/capabilities-self`
  must grant `delete` on `sys/policy/<name>` to that role, or the call is
  refused with `write_capability_denied` before an approval row is written.
  The tenant removal runbook that uses it is
  `docs/cross-repo/vault-remove-tenant.md`. `policy.read`
  unwraps the `data.rules` (or `data.policy`) envelope, falling back to
  the legacy top-level keys → `{name, rules}` (rules `None` when
  absent). `policy.list` returns `{policies: [...]}` from the
  envelope's `data.policies`. `policy.write` / `policy.delete` return
  Vault's HTTP 204 with no body, so the handlers synthesize
  `{name, written: true}` / `{name, deleted: true}` (reaching-here =
  success; hvac raises on non-2xx). The shared `name` param uses
  `pattern="^(?=.*\S)[^/]+$"` (the KV-v2 `mount` fragment's shape): a
  blank name fails validation rather than degrading to a runtime error,
  and a slash-bearing name is rejected. `policy.write`'s `policy` param
  is a non-empty HCL/JSON body that **replaces** the policy in full (not
  a merge); the verb layer / agent owns any body linting — this op is a
  thin pass-through and lets Vault reject malformed HCL. `policy.read`
  classifies `other` (its only param is the policy name; `.read` is not
  a read-suffix — see "Broadcast PII discipline"), `policy.list` `read`
  via the `.list` suffix, and `policy.write` / `policy.delete` `write`
  (the `.write` / `.delete` suffixes redact the HCL body).

  The sys bootstrap ops (`ops_sys_bootstrap.py` — same module-split
  rationale as the policy ops; registered from the same
  `register_vault_sys_typed_operations()`) move the auth-method /
  secret-mount enable + tune operations off the break-glass shell
  wrapper. All four are `requires_approval=True`:

  | op_id | hvac call | safety_level | op_class |
  |---|---|---|---|
  | `vault.sys.auth.enable` | `sys.enable_auth_method` | dangerous | `other` |
  | `vault.sys.auth.tune` | `sys.tune_auth_method` | caution | `other` |
  | `vault.sys.mounts.enable` | `sys.enable_secrets_engine` | dangerous | `other` |
  | `vault.sys.mounts.tune` | `sys.tune_mount_configuration` | caution | `other` |

  Enables are `dangerous` (a new auth method / secret engine widens the
  cluster's credential surface); tunes are `caution` (they reconfigure
  an already-enabled mount — lease TTLs, description, listing
  visibility — without standing up a new path). The `path` param uses
  the policy-name pattern shape (`^(?=.*\S)[^/]+$`): a blank or
  slash-bearing path fails validation. Enables take a required type
  (`method_type` / `backend_type`) plus an optional `description`;
  tunes take only the supplied config knobs (an omitted knob leaves
  Vault's current value untouched). All four forward the operator JWT
  via `vault_client_for_target` (the target's role) and offload the sync `hvac` call with
  `asyncio.to_thread`.

  **Enable idempotency.** A duplicate `enable` (same type at an
  already-mounted path) is Vault's HTTP 400 "path is already in use".
  The enable handlers unwrap *that one* `hvac.exceptions.InvalidRequest`
  into a `{created: false}` success (matching the connector's
  error-unwrapping posture); every other 400 (unknown type, malformed
  config) re-raises for the dispatcher's `connector_error` branch. Tunes
  are naturally idempotent on Vault's side (a no-op 204) and synthesize
  `{path, tuned: true}`.

  **Broadcast classification.** All four classify `other` — `.enable` /
  `.tune` are deliberately **not** added to the classifier's
  write-suffix tuple. Adding `.enable` there would reclassify the
  unrelated `meho_connector_enable` MCP admin tool (whose broadcast
  op_class is derived from `classify_op` on the tool name) from `other`
  to `write`, an out-of-scope behaviour change. None of these ops carry
  secret material in their params (type, path, lease TTLs,
  descriptions — config only), so the full-detail `other` broadcast
  leaks nothing; `other` is both the cleaner and the more scoped choice.
- **`auth` read op group** (`ops_auth.py`, G3.3-T3 #547) —
  `register_vault_auth_operations()` registers `vault.auth.userpass.list`
  / `vault.auth.userpass.read` / `vault.auth.approle.list` /
  `vault.auth.approle.read` under group key `auth`, all
  `safety_level='safe'`. Mount path is parameterised (defaults
  `userpass` / `approle`); a not-mounted backend raises
  `VaultAuthBackendNotMountedError`. It is registered from its own
  module via the `register_vault_auth_operations()` call at the end of
  `register_vault_typed_operations()`.
- **`auth` write op group** (`ops_auth_write.py` /
  `ops_auth_write_schemas.py`, G3.15-T3 #1411) —
  `register_vault_auth_write_operations()` registers the userpass +
  approle credential lifecycle under the same `auth` group key, all
  `requires_approval=True`:

  | op_id | hvac call | safety_level | op_class (broadcast) |
  |---|---|---|---|
  | `vault.auth.userpass.write` | `create_or_update_user` | dangerous | `credential_write` |
  | `vault.auth.userpass.update_password` | `update_password_on_user` | dangerous | `credential_write` |
  | `vault.auth.userpass.delete` | `delete_user` | dangerous | `write` |
  | `vault.auth.approle.write` | `create_or_update_approle` | dangerous | `write` |
  | `vault.auth.approle.delete` | `delete_role` | dangerous | `write` |
  | `vault.auth.approle.generate_secret_id` | `generate_secret_id` | dangerous | `credential_mint` |

  Passwords (userpass write / update_password) are **request-side**
  secret material → `credential_write` (aggregate-only broadcast); the
  handlers also return a value-free confirmation (username/mount/policies,
  never the password). `generate_secret_id` makes a SecretID →
  `credential_mint`; it is **non-idempotent** (a fresh SecretID per
  call), flagged as such in its `llm_instructions`. Its handler is in
  `ops_auth_approle_secret_id.py`. The call needs `store.vault_kv`
  (`path`, optional `field`, default `secret_id`, and `mount`, default
  `secret`): without it a params check refuses the call before Vault is
  asked and before it can wait for approval. MEHO writes the SecretID to
  that KV place on the same Vault target (`vault.kv.patch`, or
  `vault.kv.put` with `cas=0` for a new item) and answers with
  `status: "stored"`, `stored_to`, a keyed fingerprint, the length, the
  SecretID accessor and its TTL, never the SecretID. When the write
  fails, MEHO destroys the new SecretID by its accessor
  (`destroy_secret_id_accessor`), and the error says whether that worked.
  The approval card (a preview builder in the same module) shows the role,
  the AppRole mount, the `cidr_list` / `token_bound_cidrs` and `metadata`
  the call sets (values under secret-looking keys and
  secret-looking values such as bearer tokens hidden) and the KV place,
  with the same defaults and mount cleanup the handler uses. It reads no
  Vault and holds no SecretID.
  The broadcast is aggregate-only. `delete` / `approle.write` carry no secret and
  classify plain `write` off their suffix. Registered from its own
  module via the `register_vault_auth_write_operations()` call at the end
  of `register_vault_typed_operations()`. `_reclassify_not_found` /
  `VaultAuthBackendNotMountedError` are reused from `ops_auth.py` so a
  404 from an unmounted backend surfaces the same error class as the
  read ops.
- **userpass password sources and the on/off switch**
  (`userpass_password.py`, `ops_userpass_write_schemas.py`,
  `ops_userpass_lifecycle.py`, `ops_userpass_lifecycle_schemas.py`) —
  `vault.auth.userpass.write` takes the password from exactly one of:
  - `password` (in the request, as before);
  - `password_secret_ref` (a KV-v2 path in the same Vault, with
    `password_secret_mount`, default `secret`, and `password_secret_key`,
    default `password`). MEHO reads the password and sets it. An onboarding
    never passes a password through an agent or a chat;
  - `generate_password` (`{path, mount?, field?, length?}`, length 16 to
    128, default 32). MEHO makes a random password, writes it to the KV
    path first (with `cas`, so a second writer is not overwritten), and then
    sets it on the login. A password already in KV is used for a new login.
    It is safe to run twice: when the login exists and the path holds a
    password, nothing changes (`written: false`), except a changed
    `token_policies`. `rotate: true` makes a new password. If a run stops
    after the KV write, run it again with `rotate: true`. For a login that
    exists, MEHO sets the new password in its own request on the path
    `auth/<mount>/users/<name>`, with the password as the only field, and
    changes the policies in a second request. Vault keeps the login's
    policies on that password request, and it needs no other Vault
    capability than `create`, `update` and `read` on that path and the
    rights on the KV path. MEHO reads the login right before that password
    request. When an admin removed the login during the KV write, MEHO sets
    nothing and does not make the login again. The answer is then an error
    (`PasswordStoredNotSetError`): its `error` text and
    `extras.exception_message` say that the new password was stored and not
    set, and name the KV mount, path and field. `extras` also holds
    `password_stored: true`, `password_set: false`, `stored_mount`,
    `stored_path` and `stored_field`. The audit row holds the same fields.
    Neither holds the password.

  The result never holds the password. It says `credential_source`
  (`request`, `kv_path` or `generated`), `credential_generated` and
  `stored_mount`, `stored_path` and `stored_field`. These key names avoid the words
  `password`, `secret` and `token` on purpose: the result redaction hides
  values under such keys. The approval preview shows the same location, not
  the value.

  | op_id | what it does | safety_level |
  |---|---|---|
  | `vault.auth.userpass.disable` | sets `disabled` on the login's identity entity; `revoke_tokens: true` also revokes the user's tokens | dangerous, approval |
  | `vault.auth.userpass.enable` | sets `disabled` back to false | dangerous, approval |

  Vault has no switch on the userpass login itself, so both ops use the
  identity entity behind the login's alias (alias name is the lower case
  username, on the mount accessor from `sys/auth`). `disable` creates a new
  entity and the alias when they are missing. It sends no entity name, so
  Vault picks a unique one: an entity found by name may belong to another
  login, so it is never reused. `enable` does nothing for a
  login without an entity (Vault makes an enabled one at the first login).
  A login that does not exist raises `VaultUserpassUserNotFoundError`; no
  entity is made for it. A disabled entity makes the login fail with
  permission denied and makes its tokens unusable, but does not revoke them
  (Vault docs). `revoke_tokens` calls `sys/leases/revoke-prefix` with
  `auth/<mount>/login/<username>/`: Vault stores a login token under the path
  of its login request, and revoke-prefix revokes tokens by that path (read
  in the Vault source: `vault/request_handling.go`, `vault/expiration.go`;
  the endpoint needs `sudo`). Vault revokes in the background, so the result
  says `revoke_requested`. A login typed as `ALICE` has its own path, so the
  op lists `sys/leases/lookup/auth/<mount>/login/` (also `sudo`) and revokes
  every spelling of the username found there, plus the given and the lower
  case spelling. Both ops refuse a `username` with `/` and a
  `mount` with `..`.
- **`auth` group, JWT/OIDC login roles** (`ops_auth_jwt.py` /
  `ops_auth_jwt_schemas.py`, #3694). The JWT/OIDC login method is how
  people and services log in to Vault with a token from an identity
  provider; MEHO itself logs in this way. Four ops in the `auth` group:

  | op_id | Vault call | safety_level | approval | op_class (broadcast) |
  |---|---|---|---|---|
  | `vault.auth.jwt.role.list` | `LIST /v1/auth/<mount>/role` | safe | no | `read` |
  | `vault.auth.jwt.role.read` | `GET /v1/auth/<mount>/role/<name>` | safe | no | `other` |
  | `vault.auth.jwt.role.write` | `POST /v1/auth/<mount>/role/<name>` | dangerous | yes | `write` |
  | `vault.auth.jwt.config.read` | `GET /v1/auth/<mount>/config` | safe | no | `other` |

  - The mount is a parameter (`mount`, default `jwt`). One plugin serves
    both `jwt` and `oidc` mounts, and a site often runs one of each.
    The schema allows only letters, digits, `_`, `-`, `.` and `/`
    between parts, and no part may start with `.`, so a call cannot
    leave `auth/<mount>/`.
  - All four handlers call `client.adapter` (`list` / `get` / `post`)
    on the same paths hvac uses. A role write must keep every field the
    caller does not give. Vault keeps most fields that are not in the
    body, but sets a missing `role_type` back to `oidc` and a missing
    `bound_claims_type` back to `string`. So a `token_ttl` change alone
    would turn a `jwt` role into an `oidc` role (and Vault then refuses
    it, because an `oidc` role needs redirect URIs). The write therefore
    reads the current role first and sends those two values again when
    the caller did not give them; the answer lists them under
    `kept_from_current_role`. A new role (`404` on the read) gets only
    the given fields. hvac's `auth.jwt.create_role` is not used because
    it always sends `role_type`, `bound_claims_type` and
    `verbose_oidc_logging` with its own defaults. The dev-Vault test
    checks this: after a one-field write, only that field differs.
  - Tokens issued before a role write keep their old lease. The write's
    answer carries a `note` that says only new logins get the new
    settings, so a read-back with an old token is not taken for a failed
    write.
  - `config.read` returns only the fields in
    `VAULT_AUTH_JWT_CONFIG_FIELDS`. `oidc_client_secret` and
    `provider_config` (which can hold a provider key) are never
    returned, and a field a later Vault adds is dropped until it is
    reviewed and added to that list.
  - `role.list` turns Vault's empty-list `404` into `{"keys": []}`.
    Vault answers `404` both for a mount with no roles and for a path
    with no JWT/OIDC method; only the first is empty (see "Empty folder"
    below), the second fails with `InvalidPath`, and the guidance points
    to `vault.sys.auth.list`. `role.read` and `config.read` let the `404` surface
    as a `connector_error` with `exception_class="InvalidPath"`.
  - The write has a park-time permission preflight (see below) on
    `auth/<mount>/role/<name>`.
  - Registered by `register_vault_auth_jwt_operations()`, its own
    lifespan registrar entry queued after `register_vault_typed_operations`
    (which creates the `auth` group). The group text is the shared
    `AUTH_WHEN_TO_USE` in `ops_auth.py`, which names all three login
    methods. Group text is first-write-wins: a database whose `auth`
    group row already exists keeps its old text until an operator edits
    the group. Unit coverage in `test_connectors_vault_auth_jwt.py`.
- **`identity` op group** (`ops_identity.py` / `ops_identity_schemas.py`,
  G3.15-T4 #1412) — entity / entity-alias / group lifecycle on the core
  `identity/` engine, group key `identity`:

  | op_id | hvac call | safety_level | approval | op_class |
  |---|---|---|---|---|
  | `vault.identity.entity.write` | `create_or_update_entity` | dangerous | True | `write` |
  | `vault.identity.entity_alias.write` | `create_or_update_entity_alias` | dangerous | True | `write` |
  | `vault.identity.group.write` | `create_or_update_group` | dangerous | True | `write` |
  | `vault.identity.group.delete` | `delete_group_by_name` | dangerous | True | `write` |
  | `vault.identity.entity.read` | `read_entity` | safe | False | `other` |
  | `vault.identity.group.read` | `read_group_by_name` | safe | False | `other` |
  | `vault.identity.list` | `list_groups` / `list_entities` | safe | False | `read` |

  Entity/group policy bindings are privilege assignments and group
  membership is privilege plumbing, so the four writes are approval-gated.
  The read primitives are registered **safe** (not `caution`) even though
  the lookups are HTTP POST/LIST, so a create-if-absent flow does not
  stall on approval (the issue's explicit ask). `entity.read` /
  `group.read` classify `other` (`.read` is deliberately not a
  read-suffix, matching the `vault.auth.*.read` convention);
  `list` classifies `read` via the `.list` suffix and normalises an
  empty-store 404 to `{"keys": []}`. None of the identity objects carry
  secret material.

  **Identity token roles and keys** (`ops_identity_oidc.py` /
  `ops_identity_oidc_schemas.py`) are in the same `identity` group. Vault
  signs identity tokens (JWTs) that another system trusts: a role under
  `identity/oidc/role/<name>` names the key under
  `identity/oidc/key/<name>` that signs its tokens, the audience
  (`client_id`), `ttl` and `template`. These are not the login roles of
  the JWT/OIDC auth method (`auth/<mount>/role`).

  | op_id | hvac call | safety_level | approval | op_class |
  |---|---|---|---|---|
  | `vault.identity.oidc.role.list` | `secrets.identity.list_roles` | safe | False | `read` |
  | `vault.identity.oidc.role.read` | `secrets.identity.read_role` | safe | False | `other` |
  | `vault.identity.oidc.role.delete` | `secrets.identity.delete_role` | dangerous | True | `write` |
  | `vault.identity.oidc.key.list` | `secrets.identity.list_named_keys` | safe | False | `read` |
  | `vault.identity.oidc.key.read` | `secrets.identity.read_named_key` | safe | False | `other` |
  | `vault.identity.oidc.key.delete` | `secrets.identity.delete_named_key` | dangerous | True | `write` |

  Lists turn the empty-store 404 into `{"keys": []}`; a read of an
  unknown name surfaces `InvalidPath`. Nothing is a secret (a key read
  never returns the private key). Vault refuses to delete a key that a
  role (or an OIDC provider client or a mount) still uses; the key delete
  turns that 400 into `VaultOidcKeyInUseError` (a `ConnectorUpstreamError`)
  whose `remediation` names the roles. Like the other identity ops, all
  six log in through `vault_client_for_target`, so the target's
  `extras["vault_role"]` decides which Vault role runs the call. Both
  deletes register a park-time permission preflight for `delete` on their
  path (see the preflight section below). The policy rules are in
  [`connector-vault-policy.md`](../cross-repo/connector-vault-policy.md)
  §6.7.
- **`token` op group** (`ops_token.py` / `ops_token_schemas.py`,
  G3.15-T4 #1412) — token lifecycle on the core `token` backend, group
  key `token`:

  | op_id | hvac call | safety_level | approval | op_class |
  |---|---|---|---|---|
  | `vault.token.create` | `auth.token.create` | dangerous | True | `credential_mint` |
  | `vault.token.revoke_accessor` | `auth.token.revoke_accessor` | dangerous | True | `other` |
  | `vault.token.list_accessors` | `auth.token.list_accessors` | safe | False | `other` |
  | `vault.token.lookup_accessor` | `auth.token.lookup_accessor` | safe | False | `other` |
  | `vault.token.role.write` | `adapter.post` on `/v1/auth/token/roles/<role_name>` | dangerous | True | `write` |
  | `vault.token.role.read` | `auth.token.read_role` | safe | False | `other` |
  | `vault.token.role.list` | `auth.token.list_roles` | safe | False | `read` |
  | `vault.token.create_and_store` | `auth.token.create(role_name=...)` / `auth.token.create_orphan`, then the `vault.kv.patch` / `vault.kv.put` or `k8s.secret.update` handler | dangerous | True | `credential_mint` |

  `token.create` **makes no token**: a params check refuses every call
  before Vault is asked and before it can wait for approval, and the
  handler refuses too. The refusal names `vault.token.create_and_store`
  (an orphan token, written to a Vault KV path or a Kubernetes Secret,
  answered with the place). The op classifies `credential_mint`. `revoke_accessor` is
  **surgical** — it revokes exactly one token by accessor; there is
  intentionally **no bulk-revoke op** (the vault skill's loudest
  Don't-rule). Token accessors are non-secret reference handles, so they
  are not redacted (`revoke_accessor` / `lookup_accessor` param /
  `list_accessors` response classify `other`). A revoked token cannot
  come back, so `revoke_accessor` declares that a person approves each
  call (`declare_per_call_approval` in `ops_token.py`): no standing grant
  and no run approval covers it.

  `lookup_accessor` (#2844, Initiative #2833) reads one token's metadata
  by its accessor (Vault's `POST /v1/auth/token/lookup-accessor`) —
  `policies`, `ttl`, `expire_time`, `period` (non-null only for periodic
  tokens), `display_name`, `creation_time`, `renewable`, unwrapped from
  the `{'data': {...}}` envelope like `identity.entity.read`. It closes
  the audit gap behind the scheduler periodic-token death
  (#2328 / #2652): `list_accessors` answers *which* accessors exist,
  `lookup_accessor` answers *what a token carries and when it expires* —
  without falling back to a break-glass `vault token lookup` that bypasses
  policy / audit / broadcast. Vault deliberately blanks the token `id` in
  a lookup-accessor response, so the read exposes no secret — the same
  non-secret-reference-handle framing that keeps it `safe` /
  `requires_approval=False` / `other`-class. Unlike `list_accessors`
  (empty-store `404` → `{"keys": []}`), a single-accessor lookup has no
  legitimately-empty case, so an unknown accessor's `404` surfaces as the
  underlying `hvac.exceptions.InvalidPath` rather than being swallowed.

  **Token roles** (`ops_token_role.py` / `ops_token_role_schemas.py`)
  are saved sets of rules in Vault for making tokens: which policies a
  token may get (`allowed_policies` / `disallowed_policies`), whether it
  has a parent token (`orphan`), whether it can be renewed (`renewable`),
  and how long it lives between renewals (`token_period`,
  `token_explicit_max_ttl`). They live on the core `token` backend under
  `auth/token/roles/<role_name>` and hold no secret, so nothing is
  redacted. `role.write` sends **only the fields the caller gives**:
  Vault's token-role write changes just the fields in the request body
  and keeps the others, but hvac's `auth.token.create_or_update_role`
  always sends `orphan` and `renewable` (they have defaults), so a change
  to one field would silently reset those two. The handler therefore
  posts the body itself through `client.adapter.post` on the same API
  path hvac uses, and returns `{role_name, written, settings}` where
  `settings` is exactly what was sent. The `role_name` schema accepts the
  name shape Vault itself accepts (letters, digits, `_`, `-`, `.`), so a
  name can never carry a `/` that points the call at another Vault path.
  `role.read` unwraps Vault's `data` envelope (durations come back as
  seconds); an unknown role surfaces the underlying
  `hvac.exceptions.InvalidPath` like `lookup_accessor`. `role.list`
  normalises the empty-store `404` to `{"keys": []}` like
  `list_accessors`. `role.write` registers a park-time permission
  preflight on `auth/token/roles/<role_name>` (see the preflight section
  below). All three log in through `vault_client_for_target`, so the
  target's `extras["vault_role"]` decides which Vault role makes the
  change.

  **Make a token and store it** (`ops_token_store.py`, with
  `ops_token_store_schemas.py` and `ops_token_store_preview.py`).
  `vault.token.create_and_store` makes a token and writes it straight to
  the place the caller names, so nobody sees it: a KV v2 path on the same
  Vault target (`store.vault_kv`: `path`, `field` default `token`, `mount`
  default `secret`), or one key of an existing Kubernetes Secret
  (`store.k8s_secret`: `target`, `namespace`, `name`, `key`). The steps:

  1. Check the destination before the token exists. `vault_kv`: the path
     shape and the tenant check. `k8s_secret`: the target exists in the
     caller's tenant and resolves to the Kubernetes connector, MEHO policy
     allows `k8s.secret.update` on it (the shared second-target check,
     `operations/secondary_target_policy.py`: the caller's `deny` refuses,
     a `needs-approval` verdict counts only on this op's own approved
     run, and when a reviewer runs the approved request the requester's
     policy on that target is checked again), and the Secret exists and
     is not immutable (key names only).
  2. Make the token under the target's Vault role
     (`vault_client_for_target`): `POST auth/token/create/<role_name>`,
     or `auth/token/create-orphan` when no role is given.
  3. Check `auth.orphan`. **Why the token must be an orphan:** MEHO's own
     Vault login token is revoked when the login block ends
     (`vault_client_for_operator` calls `revoke-self`), and Vault revokes
     every child token with its parent. A token with a parent would die
     right after the call. So when Vault answers `orphan: false`, MEHO
     revokes the token at once (still inside the login) and stops; the
     error says the token role must set `orphan=true`.
  4. Write the token by calling the handlers directly: `vault_kv_patch`
     (`vault_kv_put` with `cas=0` when the path is new, so Vault creates
     it only when it is still missing; a path another writer made in the
     meantime is kept and the call fails), or `k8s_secret_update` in
     `patch` mode. No second operation is started, so the token is never
     in any operation's parameters or audit row.
  5. On any failure after step 2, also a cancellation, revoke the new token
     with the token itself (`auth/token/revoke-self`, in Vault's `default`
     policy), shielded from cancellation. A cancellation that arrives
     while Vault is still making the token waits for Vault's answer
     (`_create_token`), so the token Vault may have made is revoked too.
     When that revoke also fails, the error names the accessor and
     `vault.token.revoke_accessor`.
  6. Return `{accessor, expire_time, ttl_seconds, policies, stored_to}`;
     `expire_time` is the creation time plus `auth.lease_duration`. A
     `credential_mint` op keeps a part of its answer only through its own
     hint, so a `result_scalars` hint keeps the three scalars inline and a
     `result_objects` hint keeps `stored_to` when a long policy list is
     moved behind a result handle.

  The op is pinned `credential_mint` (aggregate-only broadcast, no
  flight-recorder bodies) and its tags mark it secret-bearing, so the
  dispatcher withholds error message text; every error carries MEHO's own
  text as `remediation`. A preview builder shows the token settings and
  the destination. A permission preflight probes, under the target's role,
  `update` on the create path and, for a `vault_kv` store, `create` +
  `read` + `update` on `<mount>/data/<path>` (what `vault.kv.put` and
  `vault.kv.patch` need). For a `k8s_secret` store it also records the
  requester's policy for `k8s.secret.update` on that target on the
  approval card (`requester_denied`). The token role and policy setup is in
  [`docs/cross-repo/connector-vault-policy.md`](../cross-repo/connector-vault-policy.md)
  §6.8. Coverage in `test_connectors_vault_token_store.py` and the
  dev-mode lane of `tests/integration/test_connectors_vault_dev_e2e.py`.

  Both groups register from `ops_identity.py` / `ops_identity_oidc.py` / `ops_token.py` /
  `ops_token_role.py` / `ops_token_store.py` spec tables, composed by the thin
  `register_vault_identity_token_operations()` registrar
  (`ops_identity_token.py`), which is queued from the package `__init__`
  as its own lifespan registrar entry (independent of the KV / sys / auth
  registrars). `identity/` and `token` are core backends (always
  mounted), so there is no backend-not-mounted reclassification — a 404
  means a missing entity/group/accessor and surfaces as the underlying
  `hvac.exceptions.InvalidPath`.

## KV-v2 op group

| op_id | hvac call | safety_level | op_class (broadcast) |
|---|---|---|---|
| `vault.kv.read` | `read_secret_version` | safe | `credential_read` |
| `vault.kv.list` | `list_secrets` | safe | `credential_read` |
| `vault.kv.versions` | `read_secret_metadata` | safe | `read` |
| `vault.kv.put` | `create_or_update_secret` | dangerous | `credential_write` |
| `vault.kv.patch` | `patch` | dangerous | `credential_write` |
| `vault.kv.delete` | `delete_secret_versions` | dangerous | `write` |
| `vault.kv.metadata.delete` | `delete_metadata_and_all_versions` | destructive | `write` |
| `vault.kv.folder.delete` | `list_secrets` + `read_secret_metadata` + `delete_secret_versions` | dangerous | `write` |
| `vault.kv.compare` | `read_secret_version` (per copy) | safe | `credential_read` |
| `vault.kv.generate` | `read_secret_version` + `create_or_update_secret` | dangerous | `credential_mint` |
| `vault.kv.read_hidden` | `read_secret_version` | safe | `credential_read` |

All eleven register into operation group `kv`.

**What `vault.kv.read` returns.** The answer keeps the key names under
`data` and the `version`. Every value is hidden as
`[REDACTED:secret_value]` (`operations/_secret_values.py`,
`_VALUE_HIDING_OPS`). A `version` that is not a whole number or `null` is
hidden like a value under `data`, and on the value page `version` never
counts as a field with a value. A deleted version has no data: the answer is
`data: null` with the version number, and nothing is hidden. MEHO keeps
this answer only in its exact shape: the two fields `data` and `version`
and no other, `data` is `null`, and `version` is a whole number or
`null`. MEHO shows secret values only in the web console,
to a signed-in person: a call with `reveal_secret: true` from a token, a
service principal or an agent is refused and does not run. The op is
registered `safe`, so a call without the flag runs at
once with no approval. A call with the flag from the Vault page of the
console is at least `caution` and
waits for a second person's approval (`operations/credential_read.py`).
Approving runs nothing. After the approval, the person who asked presses
"Show value" on the value page of the request in the console: the read
runs then,
once, within 15 minutes of the approval, and MEHO stores no value
([approvals.md](approvals.md#an-approved-secret-reveal-runs-when-the-person-who-asked-fetches-it)).
`vault.kv.list`, `vault.kv.compare` and `vault.kv.read_hidden` return
no secret value, so they stay `safe` and run at once. See
[redaction.md](redaction.md#secret-named-fields-in-every-answer-reveal_secret-for-people-and-service-principals).

**Key names only (`vault.kv.read_hidden`, `ops_kv_read_hidden.py`).**
Reads one entry with the caller's own Vault login and the same tenant guard
as `vault.kv.read`, and returns only the key names and the version
metadata. It never returns a value.

- Params: those of `vault.kv.read`. A call with `reveal_secret` is refused
  with `invalid_params` (`register_reveal_refused` in
  `operations/_secret_values.py`). The mark is set when
  `ops_kv_read_hidden.py` is loaded, so it does not depend on the order in
  which a process starts.
- Answer: `{keys, version, created_time, deletion_time, destroyed}`.
  `keys` are the sorted key names of `data.data`. `custom_metadata` is
  left out: a person may have filled it with anything.
- Each part of Vault's answer is checked for its type and format:
  `data.data` is a map with text keys, `version` a whole number of 1 or
  more (not true or false), `created_time` an RFC 3339 timestamp,
  `deletion_time` empty or such a timestamp, `destroyed` true or false.
  A timestamp is a date, a time, and `Z` or an offset with hours 00 to 23
  and minutes 00 to 59. The offset is checked before the time is read.
  The answer holds the parsed values: times are written again in UTC, and
  an empty `deletion_time` becomes `null`.
- `data.data` may be missing only when the version is destroyed, or its
  `deletion_time` has passed. Such a version has `keys: []`, also when
  `data.data` is there; its shape is still checked. A missing `data.data`
  with a deletion time in the future is an error.
- Anything else is an error for the whole call. The error names the part
  (for example `data.metadata.deletion_time`), never a value.
- Vault answers a deleted or destroyed version with a `404` that still
  holds the metadata. The op asks hvac to raise every `404`. It keeps the
  body only when the body proves that the version is gone: `data.data` is
  missing or null, and `destroyed` is true or `deletion_time` is a valid
  timestamp that has passed. Any other `404` stays an error, also one with
  a data map or a deletion time in the future. That error holds nothing of
  the body: the op raises a new hvac `InvalidPath` with only the method and
  the address, and no link to hvac's own error. The caller gets the same
  error as `vault.kv.read` gives for a `404` with an empty body, and the
  body reaches no log, audit row or traceback.
- The op id is on `_CREDENTIAL_READ_OPS` and on
  `_VAULT_NO_SECRET_VALUE_OPS`: the backplane gets the values from Vault
  and drops them, so the flight recorder never stores the vendor body.

**Make a password (`vault.kv.generate`, `ops_kv_generate.py`).** Makes a
random password that meets a product's rules and stores it in one KV field.
Other operations then use it by reference (path and field). Its class is
`credential_mint` (`_CREDENTIAL_MINT_OPS` in `broadcast/events.py`): it
makes a credential. Since release 0.50, a standing grant or a run approval covers it by its risk level in force, up to `dangerous` ([policy.md](policy.md), "The decision of a call"); on a target marked high risk (MEHO's own
secret store) it is `destructive`, and no grant covers it.

- Params: `mount`, `path`, `field` (default `password`), `length` (default
  24), `min_upper`, `min_lower`, `min_digits` (default 1 each), `min_special`
  (default 0), `special_chars` (default `!@#$%^&*-_=+`; an empty string means
  none), `max_repeat` (the longest run of one character) and `rotate`.
- `PasswordRules` checks that the rules can be met (the minimums fit in the
  length, `min_special` needs special characters, and with one allowed
  special character the specials fit between the other characters under
  `max_repeat`). A bad rule set is refused before any Vault call. The value
  comes from Python `secrets`. It is built one character at a time: a
  character that would make a run longer than `max_repeat` is left out of
  the next pick, so every rule set that passes the check works at once,
  without retries.
- The read and the write are shared with the userpass password source
  (`userpass_password.py`): the write uses `cas`, so a second writer is not
  overwritten, and it keeps the other fields at the path.
- Safe to run twice: a field that holds text is left alone
  (`generated: false`). A field that holds a value that is not text (a
  number, a list, an object) is also left alone: the op fails with an error
  and writes nothing. An empty field counts as missing. `rotate: true`
  writes a new version in every case.
- The result is `{mount, path, field, version, generated}`. The params hold
  no value, so the op class is plain `write`. The approval preview shows the
  path, the field and the rules, never a value. The Vault rights it needs
  are `read`, `create` and `update` on `<mount>/data/<path>`.

**Folder delete (`vault.kv.folder.delete`, `ops_kv_folder.py`).** Soft-deletes
many secrets under one folder with one approval. Before it, each secret
needed its own `vault.kv.delete` call and its own approval.

- The caller first runs `vault.kv.list` with `recursive=true`. That walks
  every sub-folder (`kv_tree.list_kv_tree`) and returns the secret paths
  relative to the folder (`run1/token`), without folder entries.
- The caller passes the folder (`mount`, `path`) and that list (`keys`).
  The list is part of the params, so the approval is bound to it: the call
  can only delete what the approver saw. The preview builder
  (`_folder_delete_preview`) reads only the params, so `preview_operation`
  and the approval card show the same block: every key path and the count
  (`key_paths`, `key_count`). Never a value.
- When it runs, the handler lists the folder again. For each listed key that
  is still there it reads the version metadata and soft-deletes every
  version that is not yet deleted or destroyed (the same soft delete as
  `vault.kv.delete`; Vault can undelete). A version counts as deleted only
  when its `deletion_time` has passed: Vault also fills that field for a
  deletion it has only scheduled (`delete_version_after`), and such a
  version is still live, so the op deletes it now. Each key gets a status:
  `deleted` (with `versions`), `already_deleted` (no live version left, so
  it is safe to run twice), `not_found`, or `failed` (with the error type;
  one failure does not stop the others). A secret in the folder that is not
  listed (for example one added after the approval) is left alone and
  reported as `not_on_list`. The result carries the counts plus one row
  per key under `results`, so a long result comes back as a result handle.
- Guards: the mount root and an empty path fail the param check. Keys must
  be relative paths without empty, `.` or `..` parts. The setting
  `vault_kv_folder_max_keys` (`VAULT_KV_FOLDER_MAX_KEYS`, default 500) caps
  the `keys` list in the param schema (read at start-up), so a longer list
  is refused before the call waits for approval. The same limit stops the
  recursive list and the walk when the call runs
  (`VaultFolderTooLargeError`; nothing is deleted then).
- Permission check before approval (`_folder_delete_preflight`): it first
  runs the folder, key and tenant checks the delete itself runs
  (`_folder_and_keys`, `enforce_tenant_scope`), before it opens a Vault
  client. A folder outside the caller's tenant, or a bad folder or key, is
  refused right there with `write_capability_denied` (the `reason` names
  the error), with no Vault call and no approval request. So the walk below
  never lists a folder of another tenant. Then it walks the folder
  (`kv_tree.list_kv_folders`, the same walk the delete does) to find every
  sub-folder the delete will list, also one no listed key is in. A
  sub-folder Vault refuses to list is kept and not entered. Then it needs
  `list` on `<mount>/metadata/<folder>` and on every one of
  these sub-folders (plus every sub-folder a listed key is in), and for
  every listed key `read` on its metadata path and `update` on its delete
  path. Vault rights can differ per key and per sub-folder, so all paths
  are probed, in one `sys/capabilities-self` call
  (`vault_capabilities_preflight`). When one is missing the call is refused
  with `write_capability_denied` naming that path, and no approval is
  requested.
**Compare copies (`vault.kv.compare`, `kv_compare.py`).** Checks that 2 to
10 copies of one secret hold the same value, without showing it. Params:
`paths`, a list of `{path, key, mount?}`. The first item is the reference.

- Each copy is read with the caller's own Vault login (same role and same
  tenant guard as `vault.kv.read`).
- The value under `key` becomes a `StoredValue`: its kind (`text` for a
  string, `json` for any other JSON value) and its bytes (UTF-8 text, or
  canonical JSON). Two copies match only when the kind and the bytes
  match, compared by `hmac.compare_digest` (constant time); then the value
  is dropped. So the string `"123"` never matches the number `123`, and
  `"null"` never matches `null`.
- Answer: `{same, copies: [{mount, path, key, found, matches_first,
  version, reason}]}`. `same` is true only when every copy was found and
  matches. Never a value, never a hash: a hash of a short password can be
  guessed offline.
- A copy that cannot be read does not fail the call. It answers
  `found: false` with `reason` `forbidden` (Vault 403, or a path outside
  the caller's tenant), `not_found` (no secret, or the latest version is
  deleted) or `key_not_found`. A login failure, an unreachable Vault or a
  path that repeats the mount segment still fails the whole call.
- The op id is on `_CREDENTIAL_READ_OPS`. The backplane reads secret
  values to answer it, so the flight recorder never stores a vendor body
  for it and the broadcast feed shows only the outcome.
- `read_kv_copy`, `compare_copies` and `text_value` are shared with
  `k8s.secret.compare_to_ref` (a Kubernetes Secret key against one Vault
  copy; see `connectors-kubernetes.md`).

**Empty folder vs missing mount (every Vault list op).** Vault answers a
LIST that finds nothing with `404` and the body `{"errors": []}`. A LIST
on a mount that does not exist is a `404` too, but the body names the
error (`no handler for route ...`). hvac raises both as `InvalidPath`.
`list_answer.list_or_empty` returns `[]` only for the empty answer; any
other `404` (missing mount, wrong path, a body that is no JSON) raises a
new `InvalidPath` with a fixed text and no part of the body, so a typo in
the mount is never "0 secrets". A `200` answer without a `data.keys` list
of names raises `VaultListAnswerError`. `Forbidden`, `5xx` and timeouts
are raised unchanged. Used by `vault.kv.list` (also `recursive`, and the
walk of `vault.kv.folder.delete`), `vault.auth.jwt.role.list`,
`vault.token.role.list`, `vault.token.list_accessors`,
`vault.identity.list` and `vault.identity.oidc.role.list` / `key.list`.
`ops_auth._extract_keys` (userpass and approle lists) uses the same strict
`list_keys`.

**Permanent delete (`vault.kv.metadata.delete`, #3424).** `kv.delete` is a
soft delete: Vault keeps the data and an undelete brings it back.
`kv.metadata.delete` removes the whole secret for good: every version and
its metadata (`DELETE /v1/<mount>/metadata/<path>`). Only the secret at that
exact path goes; secrets below it (`<path>/...`) are not touched. Because it
cannot be undone, it is in the `destructive` tier (`requires_approval=True`):

- The caller must run `preview_operation` first and pass its `preview_hash`
  to `call_operation`. A second person must approve; agents are denied.
- The preview builder (`kv_write_preview._kv_metadata_delete_preview`) reads
  only the params. The approver sees the mount, the path and a
  `blast_radius` block: the secret, what goes with it (all versions and the
  metadata) and `irreversibility: "permanent"`. Never a secret value.
- The handler reads the metadata before and after the delete, because Vault
  answers the DELETE with 204 whether or not the secret existed. It returns
  `status: "unchanged"` when nothing was there (nothing is sent, so it is
  safe to run twice), `"deleted"` only when the read after the delete finds
  nothing, and `"still_present"` when the secret is still there. The status
  names follow the governed teardown deletes. The result names the mount and
  path only (`{status, object: {kind, mount, path}, guidance}`).
- After a delete, `vault.kv.versions` on the same path fails with
  `exception_class="InvalidPath"` (Vault's 404), the same not-found shape as
  every other KV read.

**`kv.put` vs. `kv.patch`.** `kv.put` replaces the latest version
wholesale (KV v2 does not merge — omitted keys are dropped). `kv.patch`
is the partial-write counterpart (G3.15-T1 #1409): hvac's
`secrets.kv.v2.patch` reads the current version, JSON-merges the
supplied `data` over its top-level keys (`dict.update`), and writes the
result as a new version, so top-level keys absent from the request are
kept. A value that is an object replaces the whole stored object, so keys
inside it that are not sent are removed. That is why `kv.patch` declares
`deletes` (pinned by
`test_patch_with_an_object_value_removes_the_keys_it_does_not_send`). The
secret must already exist (patching a missing path fails). `patch` exposes no `cas` guard
(it issues its own internal read+write), so the `kv.patch` schema —
unlike `kv.put` — has no `cas` property and `additionalProperties=False`
rejects a stray one.

`kv.patch` rejects a `null` at every depth: its `data` schema
constrains each value to a *recursive* non-null JSON subschema
(`$defs/nonNullJsonValue`) — a scalar (`string`/`number`/`boolean`), or
an `object` whose values recurse the same constraint, or an `array`
whose items recurse it, but never `null` at any nesting level. In a
native JSON Merge Patch (RFC 7396) a `null` means "delete this key", so
the schema rejects it at validation time (`invalid_params`) before it
reaches Vault. A `null` never removes a key. Removing a field on purpose
is an explicit operation: use `kv.put` to replace the version wholesale
(omitted keys drop) or `kv.delete` to soft-delete a version.

**Mount handling.** Every handler — including `vault.kv.read` —
accepts an optional `mount` param (JSON Schema default `"secret"`,
mirroring hvac's `mount_point` default) forwarded as hvac's
`mount_point`. The pre-existing `vault.kv.read` `path`-only call sites
keep working on the default; the consumer wrappers pass
`<mount> <path>` explicitly for non-default mounts (the Initiative
#366 goal — retiring `scripts/_secret-read.sh`, which derived the
mount from the path's first segment). The shared `mount` schema
fragment uses `pattern="^(?=.*\S)[^/]+$"`: the `(?=.*\S)` lookahead
makes an all-whitespace value a validation-time `invalid_params`
failure rather than a value that `.strip()`s to an empty mount and
degrades to a runtime `connector_error`; `[^/]+` rejects a
slash-bearing value (`"secret/data"`) where hvac expects the bare
mount handle.

**Mount-included `path` guard.** The seven handlers in `ops.py`, plus
`vault.kv.folder.delete` and `vault.kv.compare`, resolve their
`(mount, path)` pair through the shared `_extract_mount_and_path(op_id,
params)` helper, which applies the `mount` default + `.strip()` and adds
a **path-shape pre-flight**: a `path` beginning with `"<mount>/"` raises
`VaultPathShapeError` *before* the Vault round-trip (and before
`enforce_tenant_scope`). hvac addresses a KV-v2 secret as
`v1/<mount>/data/<path>`, so a caller that re-includes the mount in the
`path` (`path="secret/meho/test/federation"` with the default
`mount="secret"`) would double the mount segment to
`v1/secret/data/secret/meho/test/federation` — a path the Vault ACL
policy rejects with an opaque `Forbidden` 403 indistinguishable from a
genuine permission denial. The `path` schema documents "no mount prefix"
but cannot enforce it (the mount name is not known at schema-validation
time), so this runtime guard names the mistake. The error message names
the mount-relative form to use (e.g. `'meho/test/federation', not
'secret/meho/test/federation'`) and echoes only the (non-secret)
mount/path the caller already supplied — an actionable error over an
opaque 403, per `docs/codebase/error-message-shape.md`. The guard
**rejects** rather than silently stripping the prefix: an operator whose
tenant layout legitimately starts a logical path with the mount name
would be surprised by a silent rewrite. It fires only on the `"<mount>/"`
*prefix* — a bare `path == mount` (a single-segment secret named after
the mount) is forwarded unchanged. Tenant-scope denial (#1725) and this
path-shape hint are distinct: the tenant guard's `VaultTenantScopeError`
flags an out-of-namespace path, while `VaultPathShapeError` flags the
mount-double-prefix typo specifically; the path-shape check runs first
so its more specific message wins.

**Two-phase failure model.** Login-side failures (Vault unreachable,
role denied) raise `VaultClientError` subclasses; read/write-side
failures (KV miss, malformed payload, CAS mismatch, permission
denied) raise the underlying exception. Callers that need the
distinction (the `/api/v1/health` route) string-match
`extras["exception_class"]` against the known `VaultClientError`
subclass names. Structural unwrap of the hvac payload raises
`KeyError` on a malformed envelope so the dispatcher reports a
structured error rather than an unhandled exception.

## Broadcast PII discipline (decision #3)

The G6 broadcast publisher emits an aggregate-only payload for
`credential_read` and `audit_query` ops. The sensitivity class is
derived **from the op-id**, not a per-descriptor field:
`broadcast.events.classify_op` consults the `_CREDENTIAL_READ_OPS`
allowlist (for this connector `{vault.kv.read, vault.kv.list,
vault.kv.compare, vault.kv.read_hidden}`), the
`_CREDENTIAL_WRITE_OPS` allowlist (for this connector `{vault.kv.put,
vault.kv.patch, vault.auth.userpass.write,
vault.auth.userpass.update_password}`; the Kubernetes connector declares
`k8s.secret.create`, `k8s.secret.update` and `k8s.job.create` in its own
`connectors/kubernetes/op_classes.py`),
and the `_WRITE_SUFFIXES` / `_READ_SUFFIXES`
tuples. The shipped G0.6 `endpoint_descriptor` table has **no
`op_class` column** — decision #3 locks the classifier on the op-id, so
the register-time signal is the op-id itself. `vault.kv.versions` reads
only version metadata (never secret values) and is deliberately a plain
`read`, not `credential_read`.

`vault.kv.put` classifies `credential_write` (G11.7-T1 #1401): the
secret `data` is in the *request params*, and the broadcast ships
params, so it must collapse to aggregate-only. It previously
classified plain `write` via the `.put` write-suffix (#545), which kept
it out of the `other` class but still broadcast the written secret in
full — the `credential_write` reclassification closes that.
`vault.kv.patch` (G3.15-T1 #1409) gets the same explicit pin for the
same reason: its merged fields ride in `params`, and without the
allowlist entry the `.patch` write-suffix would broadcast the partial
secret in full. The auth-write ops (G3.15-T3 #1411)
`vault.auth.userpass.write` / `vault.auth.userpass.update_password` are
also `credential_write` — the password is in their request params.
Response-side secret-mint ops (`vault.token.create`,
`vault.auth.approle.generate_secret_id`, and
`vault.token.create_and_store`, which never returns its token) classify
`credential_mint`
alongside `harbor.robot.create`: the broadcast collapses to aggregate-only,
and the audit row's raw copy has every secret-named value replaced.
`vault.auth.approle.generate_secret_id` and `harbor.robot.create` store the
new secret in Vault and answer with the place; `vault.token.create` refuses
every call; `vault.token.create_and_store` returns no token. The answer of
every `credential_mint` op goes through the same default view as any other
answer, so a secret-named field in it is hidden, also on a
`reveal_secret: true`. See `docs/codebase/broadcast.md` for the full sensitivity
taxonomy.

`vault.sys.policy.write` (G3.15-T2 #1410) classifies `write` via the
`.write` write-suffix (added to `_WRITE_SUFFIXES` for this op): the HCL
policy body is in the request params, so without the suffix it would
fall through to `other` and broadcast the policy text in full. The
`_CREDENTIAL_WRITE_OPS` allowlist is consulted first, so the
`.write`-shaped `vault.auth.userpass.write` keeps its `credential_write`
class. `vault.sys.policy.delete` is `write` via `.delete`;
`vault.sys.policy.list` is `read` via `.list`. `vault.sys.policy.read`
classifies `other` — `.read` is deliberately **not** a read-suffix (it
would over-match the `credential_read`-allowlisted `vault.kv.read`), and
the policy-read param is only the policy name, so the `other` full-param
broadcast is the consistent, safe direction (same rationale as the
`vault.auth.*.read` auth-config ops).

## Names and mounts in a Vault path

A name that a Vault operation puts into a Vault path (for example `username`, `role_name`, `name`, `entity_id`, or the `path` of `vault.sys.auth.enable`) is one plain part: no `/`, not `.` or `..`, and no `?`, `#`, `%`, backslash or control character; a `mount` is one or more such parts split by `/` (for example `team-a/userpass`), with no empty part. The one list of these values is `VAULT_PATH_PARAMS` in `connectors/vault/path_params.py`: each listed operation refuses a bad value as `invalid_params` before an approval request is stored and before any request to Vault, its schema carries the same rule as a `pattern`, and `tests/test_connectors_vault_path_params.py` fails for a Vault operation with a name-like parameter that is in neither this list nor `VAULT_NAME_PARAMS_NOT_IN_PATH`.

## Approval gating

The mutating KV ops — `vault.kv.put` (`dangerous`), `vault.kv.patch`
(`dangerous`), `vault.kv.delete` (`dangerous`), `vault.kv.metadata.delete`
(`destructive`, #3424), `vault.kv.folder.delete` (`dangerous`), `vault.kv.generate` (`dangerous`) — register `requires_approval=True` (G3.15-T1
#1409). The flag became meaningful
once G11.7-T1 (#1401) routed human principals hitting a
`requires_approval` op to the **approval queue** (park for review)
instead of hard-denying — so the gate no longer blocks the operator,
it parks the write. The read ops (`vault.kv.read` / `vault.kv.list` /
`vault.kv.versions`, `vault.kv.compare` and `vault.kv.read_hidden`) set
it `False`. Every
spec in `_KV_OP_SPECS` states `safety_level` and `requires_approval`,
and the registration loop passes the spec through as it is.
`safety_level` also decides what runs at once (`operations/_validate.py`):
an agent, and a person's call made with a token, run only `safe`
operations at once; in the web interface a person runs `safe` and
`caution` at once. Everything else waits for approval.

The auth-write ops (G3.15-T3 #1411) likewise register
`requires_approval=True`: each is a privilege assignment (binding
`token_policies`), an irreversible identity removal, or a secret mint.
By the same G11.7-T1 (#1401) policy gate a human/service principal
hitting a `requires_approval=True` op is routed to the approval queue
(parked durably with synchronous `approval.request` / `approval.decision`
audit rows) rather than hard-denied; the call executes on the
approvals-API resume path once approved. `requires_approval` is a static
boolean on the descriptor and `safety_level` is the load-bearing signal
the gate keys on.

`vault.sys.policy.write` / `vault.sys.policy.delete` (G3.15-T2 #1410)
also register `requires_approval=True` (`safety_level='dangerous'`): a
bad HCL body can lock everyone out or silently widen access, so both
are approval-gated. A dispatch by a human/service principal therefore
parks as `awaiting_approval` before reaching Vault (proven in
`test_connectors_vault_sys.py`); the handler's hvac-forwarding logic is
exercised by calling it directly in the unit suite. The policy reads
(`policy.read` / `policy.list`) stay `requires_approval=False`.

The identity write ops (`identity.entity.write` / `entity_alias.write` /
`group.write` / `group.delete`, and `oidc.role.delete` /
`oidc.key.delete`) and the token write ops
(`token.create` / `token.revoke_accessor`, and `token.role.write`, whose
`allowed_policies` decide what a token made from the role can do)
(G3.15-T4 #1412) likewise
register `requires_approval=True` — each is a privilege assignment,
privilege-plumbing membership change, irreversible removal, or a secret
mint. `requires_approval` / `safety_level` are carried per-op in the
`IDENTITY_OP_SPECS` / `IDENTITY_OIDC_OP_SPECS` / `TOKEN_OP_SPECS` /
`TOKEN_ROLE_OP_SPECS` rows. The
identity reads (`entity.read` / `group.read` / `list`, and the
`oidc.role` / `oidc.key` list and read),
`token.list_accessors` and the token-role reads (`token.role.read` /
`token.role.list`) stay `requires_approval=False`, registered `safe` so
create-if-absent flows do not stall. The integration tests drive the gated writes via the
approvals-API resume path (`dispatch(..., _approved=True)`), the same
path that runs once a human approves.

## Park-time write-capability preflight (G0.20-T4 #1504)

A `requires_approval` KV write parks for a four-eyes review. That review
is **wasted** if the approved write then hits Vault `permission denied` —
a real consumer incident was exactly this: the
`meho-mcp` role's templated policy granted `read` but no
`create`/`update` on the write path, so every approved KV write failed
post-approval.

To surface that **before** parking, `_handle_needs_approval`
(`operations/dispatcher.py`) runs a permission preflight for the KV write
ops. The preflight is `vault_kv_write_capability_preflight` (`ops.py`):
it logs in exactly as the real write does (through
`vault_client_for_target`, under the **resolved per-target role** — the
target's `extras["vault_role"]` or the settings-global `meho-mcp`, #3274 —
so the banner reflects the role that will execute) and issues
`POST sys/capabilities-self` on the exact path the op authorizes against
(`client.sys.get_capabilities(paths=[...])`). That path is op-aware
(`vault_kv_write_target_path`): `put`/`patch` render `<mount>/data/<path>`,
but `vault.kv.delete`'s version soft-delete POSTs to `<mount>/delete/<path>`
and Vault authorizes it with `update` on that **`/delete/`** path — not the
data path (#3274; probing `/data/` for a delete gave a false pass).
`vault.kv.metadata.delete` renders `<mount>/metadata/<path>` (#3424). It
compares the granted capabilities against the per-op requirement in
`VAULT_KV_WRITE_CAPABILITIES` (`put` needs `create`+`update` on the data
path; `patch` needs `read`+`update` there, because hvac reads the current
version first and then writes to a secret that already exists, so it never
needs `create` (#4831, #3897); `delete` needs `update` on the delete path;
`metadata.delete` needs `read`+`delete` on the metadata path, because it
reads the path before and after the delete) and returns a redaction-safe
summary:

```python
{"check": "vault.capabilities-self", "path": "secret/data/...",
 "required": ["create", "update"], "granted": ["read"],
 "will_be_denied": True, "principal_sub": "<dispatching-op-sub>"}
```

The dispatcher merges that under
`ApprovalRequest.proposed_effect["permission_preflight"]`. When
`will_be_denied` is `True`, the dispatcher refuses the park instead: no
approval row is written and the caller gets `denied` /
`write_capability_denied` with `path`, `granted`, `required` and a
`doc_ref` to the write policy (#3542). The refused attempt is still
recorded as a `denied` audit row, like a policy denial. This holds for a
top-level call and for a step inside a multi-step operation. A probe that fails
returns `None` (fail-soft), so it never refuses a park.

Two design points keep this correct:

- **It is a permission check, not a preview.** The
  `proposed_effect` *builder* hook (`_preview.py::build_proposed_effect`)
  is structurally **suppressed** for credential-class ops (a
  value-revealing dry-run of a credential write would leak the secret).
  `vault.kv.put`/`patch` classify `credential_write`, so they get **no**
  builder preview. The preflight is a **separate** hook
  (`_preview.py::build_permission_preflight` + a
  `_PERMISSION_PREFLIGHTS` registry) that is **not** subject to that
  suppression: `sys/capabilities-self` returns only capability names —
  never a secret value — so it is redaction-safe and runs for exactly
  the credential-class ops the preview can't cover.
- **Whose token?** The preflight runs under the **dispatching**
  operator's token (the only identity available at park time). An
  *approved* re-dispatch runs under the **reviewing** operator's token
  (`approval_queue.resume_dispatch_after_approval`). Both share the
  `meho-mcp` role policy, so the dispatcher's answer is the right early
  signal — but the reviewer's token must also carry the write grant.
  The summary names the probed `principal_sub` so the caveat is auditable
  on the row; the doc-side write policy + verify command live in
  [`docs/cross-repo/connector-vault-policy.md`](../cross-repo/connector-vault-policy.md)
  §6.

Fail-soft, mirroring the `proposed_effect` builder: a probe fault (Vault
unreachable, role login error) degrades to **no banner** (the park always
proceeds); a non-write op short-circuits to `None`. Unit + dispatcher
integration coverage in `test_connectors_vault.py`,
`test_operations_preview.py`, and `test_operations_dispatcher.py`.

The probe itself is the shared `vault_capability_preflight(operator,
op_id, auth_path, required, target)` in `ops.py`;
`vault_kv_write_capability_preflight` only picks the KV path and
requirement and calls it. It is a one-path wrapper around
`vault_capabilities_preflight(operator, op_id, checks, target)`, which
probes a list of `(path, required)` pairs in one `sys/capabilities-self`
call and returns the first denied path (`vault.kv.folder.delete` uses it
for every listed key). **`vault.token.role.write`** registers a second
preflight on the same hook (`ops_token_role.py`, wired at import time
like the KV preview builders): it probes `auth/token/roles/<role_name>`
under the target's role for `create` + `update` (Vault asks for `create`
when the role is new and `update` when it exists). When either is
missing, the call is refused with `write_capability_denied` before any
approval request is written, exactly like a KV write. The policy lines a
deployment adds are in
[`docs/cross-repo/connector-vault-policy.md`](../cross-repo/connector-vault-policy.md)
§6.4. Coverage in `test_connectors_vault_token_role.py`.
**`vault.auth.jwt.role.write`** registers a third preflight
(`ops_auth_jwt.py`) on `auth/<mount>/role/<name>`. It needs `create`,
`read` and `update`, because the write reads the current role first. Coverage in
`test_connectors_vault_auth_jwt.py`. `vault.identity.oidc.role.delete` and `vault.identity.oidc.key.delete`
register the same kind of preflight (`ops_identity_oidc.py`): `delete` on
`identity/oidc/role/<name>` or `identity/oidc/key/<name>` (policy doc
§6.7, coverage in `test_connectors_vault_identity_oidc.py`).

## JSONFlux result-handle path (`vault.kv.list`)

`vault.kv.list` is the main set-shaped op of the Vault connector
(it returns `{"keys": [...]}`). `vault.sys.ha_status` (`nodes`) and
`vault.sys.raft.autopilot_state` (`servers`) answer with lists too. Per v0.1-spec §4 / CLAUDE.md postulate 6, a
set larger than the JSONFlux threshold (~50 rows / 4 KB) must come
back as a sample + `ResultHandle`, not the raw list.

The wrapping is the **dispatcher's** job, not the handler's: the
handler returns `{"keys": [...]}` verbatim and `dispatch` passes it
through the configured `Reducer` before audit/broadcast. The default
reducer is the threshold-aware
[`JsonFluxReducer`](../architecture/jsonflux.md) (G0.6.1, #750) —
`vault.kv.list` with ≤50 keys (≤4 KB) passes through inline with
`OperationResult.handle is None`; a larger list returns a sample +
`ResultHandle`. The `result_query` meta-tool reads a handle back — it
pages the spilled rows by `offset` / `limit` (#1507 / #3179); server-side
filtering / aggregation over a handle is not available.

`vault.kv.list` with `recursive=true` and `vault.kv.folder.delete` (its
`results` rows) take the same path, so a big folder comes back as a handle.

`tests/test_vault_kv_list_jsonflux.py` (G3.3-T4) pins both halves of
the contract: ≤50 keys stays inline with no handle, and >50 keys
produces `{sample, ...}` on `result` plus a `ResultHandle` whose
`total_rows` / `sample_rows` carry exactly what `result_query` reads when
it pages the handle. The agent never sees the
raw >50-key list once a handle is produced.

## What a target needs

Extra settings: `vault_role` and `vault_mount`, both optional (the server's own role and mount are used when empty). No secret is stored (`credential_ways` is empty): MEHO forwards the caller's own login to Vault. Test read of `VaultConnector`: `vault.sys.policy.list` (it logs in with the target's own role and mount). `OpenBaoConnector` declares no test read, because its operation rows are written under the Vault line.
See [connector-target-form.md](connector-target-form.md).

## Control flow

1. Importing `connectors.vault` (package `__init__.py`) registers
   `VaultConnector` against the v2 registry synchronously and queues
   four typed-op registrars (`register_vault_typed_operations`,
   `register_vault_sys_typed_operations`,
   `register_vault_identity_token_operations`,
   `register_vault_auth_jwt_operations`) onto the lifespan-driven
   registrar list. `register_vault_typed_operations` registers the
   KV-v2 group (with `vault.kv.compare` and, from `ops_kv_folder.py`,
   `vault.kv.folder.delete`) and then calls `register_vault_auth_operations` (auth
   read) + `register_vault_auth_write_operations` (auth write).
   `register_vault_identity_token_operations` composes the `identity` +
   `token` groups from their per-module spec tables (`ops_identity.py`,
   `ops_identity_oidc.py`, `ops_token.py`, `ops_token_role.py`,
   `ops_token_store.py`).
2. At FastAPI lifespan startup, `run_typed_op_registrars()` invokes
   all registrars, which upsert the `endpoint_descriptor` rows. Upsert
   is idempotent: a restart against unchanged descriptions is a no-op
   for the embedding pipeline (body-hash skip in
   `register_typed_operation`).
3. A `call_operation` (CLI or MCP) dispatches via
   `meho_backplane.operations.dispatch`, which validates params against
   the registered `parameter_schema`, applies the policy gate, invokes
   the typed handler, writes the synchronous audit row, publishes the
   broadcast event, and reduces the result (JSONFlux).
4. `op_class` for audit/broadcast is **derived from the op-id suffix**
   by `broadcast.events.classify_op`, not passed at registration. The
   six `sys` diagnostics ops classify as `read` — `.list` was already a
   read suffix; `.health` and `.seal_status` were added to the
   read-suffix tuple by #546, and `.ha_status` / `.autopilot_state` for
   the cluster-wide reads (no secret content, so they broadcast at the
   same sensitivity as `.list`/`.get` rather than falling through to
   the full-detail `other` class).

## Error handling

Typed handlers **raise** on failure rather than returning a structured
result. The dispatcher's `connector_error` branch turns the raised
exception into an `OperationResult(status="error")` with the exception
class name in `extras["exception_class"]`. Callers (e.g. the
`/api/v1/health` route) string-match that class name to distinguish
login-phase failure (any `VaultClientError` subclass:
`VaultUnreachableError`, `VaultRoleDeniedError`) from read-phase
failure (anything else). An unreachable or sealed Vault therefore never
surfaces a raw traceback to the agent.

The Vault client follows no redirect, also not on the same host. Both
places that build a Vault client set this: `_build_client` in
`auth/vault.py` and the unwrap client of the satellite runner in
`connectors/_shared/wrapped_creds.py`. Each passes
`allow_redirects=False` to hvac and adds one response hook
(`stop_at_redirect`) to the session that hvac makes itself. So the client
keeps the transport settings of hvac: the CA file (`VAULT_CACERT`), the
client certificate, the proxies and the timeout.

A 3xx answer ends the call with `VaultRedirectError` (a
`VaultClientError`), and no request goes to the redirect address. The
answer holds the fixed sentence "The secret store answered with a
redirect. MEHO does not follow a redirect." It names no address. The
server log event `vault_redirect_not_followed` holds the status
(`store_status`) and the host of the redirect (`redirect_host`), with no
path and no query. A `Location` that cannot be read gives the same
sentence and the same event, with `<unparseable-location>` as the host.

Every caller answers this error as a failed Vault call:

- The scheduler's token check answers "not ok" with the reason
  `redirect_not_followed`. It writes no `scheduler_vault_token_dead`
  event, as a redirect says nothing about the token. Its renew logs the
  failure. Neither raises.
- A scheduler read or write raises `SchedulerVaultBrokerError`, so the
  read falls back to the environment value.
- The health probe answers "not ok".
- The token revoke at the end of a call is a clean-up. A redirect there
  is logged and not followed, and the call keeps its own result.
- The runner's unwrap error holds the fixed redirect sentence.

The address settings must be the final address of Vault: `VAULT_ADDR` for
the backplane and `MEHO_RUNNER_VAULT_ADDR` for the satellite runner. A
proxy in front of Vault that answers with a redirect (for example from
http to https) ends the call. A standby node of a Vault cluster forwards
a request to the active node and sends no redirect. It answers with a
redirect to the active node only when it cannot forward the request. In
that case, point the address at the active node.

Two pre-flight rejections raise **before** any Vault round-trip and so
land as read-phase `connector_error`s with their own
`extras["exception_class"]`, never a `VaultClientError`:
`VaultTenantScopeError` (path outside the operator's tenant namespace,
#1643/#1725) and `VaultPathShapeError` (the `path` re-includes the
`"<mount>/"` segment, #1755 — see *Mount-included `path` guard* above).
Both name only the non-secret mount/path the caller supplied, so an
agent gets an actionable hint rather than the opaque `Forbidden` 403 the
underlying mistake would otherwise produce.

## Dependencies

- `hvac` — synchronous Vault SDK (built on `requests`); every call is
  wrapped in `asyncio.to_thread` to keep the event loop responsive.
- `meho_backplane.auth.vault` — the OIDC forward-auth middle link;
  owns `_build_client`, `vault_client_for_operator`,
  `_to_thread_read_health`, `_classify_health_response`. The
  `_build_client` function is the single test seam (monkeypatched by
  `tests/_vault_fakes.py`).
- `meho_backplane.operations.typed_register` — `register_typed_operation`
  / `register_typed_op_registrar`.
- `meho_backplane.broadcast.events` — `classify_op` (op-id → op_class).

## Integration harness (G3.3-T7, dev-mode CI)

The unit suites mock hvac through `tests/_vault_fakes.py` (the
`_build_client` seam). The real-Vault layer lives in
`backend/tests/integration/test_connectors_vault_dev_e2e.py`: it boots
a `hashicorp/vault:1.18` server and an OpenBao 2.x server (`openbao/openbao` from Docker Hub, set with `MEHO_TEST_OPENBAO_IMAGE`) in dev mode via testcontainers'
`DockerContainer`, seeds the surfaces every op touches, then
dispatches every registered `vault.kv.*` / `vault.sys.*` /
`vault.auth.*` op through the real `dispatch()` against the live Vault
and a real Postgres audit store (reusing the integration conftest's
`pg_engine` fixture).

- **Container.** Default entrypoint runs `vault server -dev`;
  `VAULT_DEV_ROOT_TOKEN_ID` pins the generated root token,
  `VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200` makes the host-mapped port
  reachable, `IPC_LOCK` is granted (Vault mlocks memory). Image
  overridable via `MEHO_TEST_VAULT_IMAGE` (same env-knob shape as
  `MEHO_TEST_PGVECTOR_IMAGE`); `ci.yml` sets it to the Harbor proxy
  mirror. Docker-socket-absent sandbox skips cleanly — the gate
  matches `tests/integration/conftest.py`. The OpenBao container runs
  `server -dev` with the same flags on the command line. The module
  fixture has two parameters, so every test runs once on each server,
  and `test_fingerprint_and_range_against_dev_server` checks the
  detected product and the class the resolver picks.
- **Seed.** Dev mode mounts KV-v2 at `secret/`. The fixture writes a
  plain secret, a twice-written secret (so `vault.kv.versions` sees
  `current_version == 2`), and a `bulk/` folder with > 50 child keys
  (the set-shape fixture G3.3-T4's threshold test also consumes). It
  enables `userpass` + `approle` and seeds one user / one role.
- **Permanent delete.** The `kv.metadata.delete` case seeds two
  versions at its own path, checks `status: "deleted"`, then checks
  with the root client that a metadata read and a read of each
  version find nothing. A second run on the same path must return
  `status: "unchanged"` (safe to run twice).
- **Client seam.** Dev mode has no OIDC method, so the test
  monkeypatches `vault_client_for_operator` to yield a root-token
  client bound to the container and pins `VAULT_ADDR` for the
  `_build_client` path (`sys.health` / `sys.seal_status`). Only
  credential acquisition is swapped; the full handler → hvac →
  unwrap → dispatcher → audit → broadcast path runs unchanged.
- **Assertions.** Each op asserts the live response shape, a single
  synchronously-committed `audit_log` row (postulate 7), and the
  broadcast `op_class` — `credential_write` for `kv.put` (G11.7-T1
  #1401) and `write` for `kv.delete` / `kv.metadata.delete`,
  `credential_read` for `kv.read` / `kv.list`, `read` for the
  KV-v2 / sys metadata reads and the `.list` auth ops
  (`auth.userpass.list` / `auth.approle.list`), and `other` for the
  two `.read` auth-config ops (`auth.userpass.read` /
  `auth.approle.read`). The `.read` suffix is deliberately absent
  from `_READ_SUFFIXES` so the suffix check never over-matches the
  `credential_read`-allowlisted `vault.kv.read`; the auth-config
  `.read` ops therefore fall through to `other`, which is the safe
  over-broadcast direction for non-secret auth-method metadata
  (decision #3).
- **Secrets discipline.** The dev-root token is generated into the
  in-memory throwaway container and only ever lives in the fixture's
  return value — never logged, never asserted, never persisted.

## Known issues

- Connection params (address/namespace/timeout) come from
  `get_settings()`, not the target — Vault is a deployment-level
  singleton in v0.2, so `probe`/`fingerprint` accept `Target | None`
  and ignore the value. (The pre-G0.3 `VaultTarget` stub was removed
  by G0.8-T3 #629; the operator JWT now comes from request-scoped
  `Operator` context, not a persisted target field.)
- `vault.sys.seal_status` is unauthenticated on Vault's side but is
  routed through `vault_client_for_operator` for uniform per-operator
  audit attribution — at the cost of one extra OIDC login + revoke per
  call. Acceptable under v0.2 dogfood load (per-request login is
  already the v0.1/v0.2 model); revisit if a per-operator token cache
  lands.
- `vault.sys.health` and `vault.sys.seal_status` see only the node
  behind the target's address. Use `vault.sys.ha_status` or
  `vault.sys.raft.autopilot_state` for the whole cluster. There is no
  per-node seal read yet (that would need a per-node address on the
  target).
- `sys` policy writes (`policy.write` / `policy.delete`) landed in
  G3.15-T2 (#1410), approval-gated; the sys bootstrap writes
  (`auth.enable` / `auth.tune` / `mounts.enable` / `mounts.tune`)
  landed in G3.15-T5 (#1413), also approval-gated. Unseal / rekey
  (destructive cluster-lifecycle ops) remain out of scope — not in the
  govc-parity verb set, not filed.

## References

- Initiative #366 (G3.3 vault-1.x typed op surface); Goal #214.
- Tasks: #545 (G3.3-T1 KV-v2), #546 (G3.3-T2 sys read group),
  #547 (G3.3-T3 auth read group), #551 (G3.3-T7 dev-mode CI
  integration harness), #1409 (G3.15-T1 KV writes), #1410 (G3.15-T2
  policy ops), #1411 (G3.15-T3 auth credential lifecycle), #1412
  (G3.15-T4 identity + token ops), #2844 (token lookup_accessor detail
  read — TTL/policy/expiry audit; Initiative #2833).
- Vault dev mode: https://developer.hashicorp.com/vault/docs/concepts/dev-server
- Substrate: #388 (G0.6 operation registry), #390 (Refactor-Vault).
- Vault API: https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2
  (KV-v2), https://developer.hashicorp.com/vault/api-docs/system (sys),
  https://developer.hashicorp.com/vault/api-docs/auth/userpass
  (userpass), https://developer.hashicorp.com/vault/api-docs/auth/approle
  (approle), https://developer.hashicorp.com/vault/api-docs/secret/identity
  (identity), https://developer.hashicorp.com/vault/api-docs/auth/token
  (token).
- Decision #3 PII redaction: `docs/decisions/locked-decisions.md`.
- CLAUDE.md postulates 1 (typed connectors first-class) and 7
  (synchronous append-only audit).
