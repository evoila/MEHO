# Secret broker (`connectors/secret`)

## Overview

The secret broker moves a single credential field from one store to
another **server-side**, so the agent driving the move never observes
the value. It exists because an autonomous agent can orchestrate almost
every operational step except moving a secret from system A to system B:
reading the value into the agent's context lands it in the model/API
transcript (forcing a rotation), and bouncing to a human terminal breaks
unattended operation. The broker is the safe primitive for "take the
value at A, put it at B, agent never observes it, with provenance."

This task (#1577, Initiative #581 T1) establishes the **mechanism**: the
adapter protocol, the kind-keyed registry, the synthetic `secret.move`
typed op + handler, and the first adapter pair (vault-kv source AND
vault-kv sink). Sibling tasks add further adapter kinds (#1578 keycloak
sink), the approval-queue gating (#1579), the CLI verb (#1580), and the
docs page (#1581). Those reuse the names established here.

## Core invariant

The secret value must **never** appear in:

- the op params / the agent's args / the transcript,
- a log event,
- the op response or a broadcast payload,
- the audit row.

Only the move **status**, the value's **keyed fingerprint**, and its **byte
length** are surfaced. This holds **by construction**, not by relying on
boundary redaction:

- The agent submits only declarative `<kind>:<ref>` references. The
  value is read inside the backplane, never passed in params.
- `SecretMaterial` (the in-memory carrier) redacts its value in
  `__repr__` / `__str__`, so a stray log-bind or f-string renders
  `<SecretMaterial len=N fingerprint=…>`, not the value.
- The handler returns only `{status, value_fingerprint, length}`. The
  dispatcher stores `params_hash` (not the params) in the audit row's
  `payload`, and the handler's return dict in `raw_payload` — so neither
  audit column carries the value.
- `value_fingerprint` is a keyed fingerprint, not a plain hash: HMAC-SHA256
  under the server key (`compute_value_fingerprint` in
  `operations/_validate.py`, the same key the audit params hash uses),
  64 hex characters. Equal values give equal fingerprints inside one
  install, so an auditor can still match two rows that moved the same
  value. Without the server key the fingerprint cannot be computed again
  from a value, so it tells nothing about a short or common value.

## Key types

- **`SecretMaterial`** (`endpoints.py`) — wraps the moved value as
  `bytes`. Exposes `value` (read once by a sink's `write_secret`),
  `length`, and the keyed `fingerprint`. `__repr__`/`__str__` redact.
- **`SecretEndpoint`** (`endpoints.py`) — a `runtime_checkable`
  `typing.Protocol`. A source adapter implements
  `async read_secret(operator) -> SecretMaterial`; a sink adapter
  implements `async write_secret(operator, material) -> None`. Both take
  the request-scoped `Operator` so the store access runs under the
  operator's own credentials. An adapter that is both (vault-kv)
  implements both methods.
- **`SecretRef`** + **`parse_secret_ref`** (`endpoints.py`) — parse a
  `"<kind>:<ref>"` intent string on the **first** colon (so the ref may
  contain colons). Both halves must be non-empty.
- **`SECRET_ENDPOINT_REGISTRY`** + **`register_secret_endpoint`**
  (`endpoints.py`) — kind-string → endpoint-factory registry. Each
  adapter registers its kind(s) at import time. The move handler resolves
  a parsed `<kind>` to the factory that builds the per-move endpoint from
  the `ref`. This is the extension seam sibling adapter tasks register
  into; duplicate-kind registration raises.
- **`VaultKvSecretEndpoint`** (`vault_endpoint.py`) — the first adapter,
  registered under kind `"vault"`. Addresses a KV-v2 secret as
  `<path>#<field>` (the `#<field>` fragment is required and selects one
  field). Reads via `read_secret_version` + the KV-v2 `data.data`
  double-unwrap + `strip_credential_value`; writes via
  `create_or_update_secret` (a single-field body, `cas=None`). Both
  through `vault_client_for_operator`. Because this is a **second** KV-v2
  read/write path alongside the `vault.kv.*` handlers, both methods call
  the default-on `enforce_tenant_scope` guard
  ([`vault/tenant_scope.py`](connectors-vault-tenant-scope.md), `read_only=True`
  on read, `read_only=False` on write) **before** the Vault login, so a
  cross-tenant `secret.move` is denied at the app layer before any Vault
  round-trip (S08, #296).
- **Kind `"keycloak"`** (`connectors/keycloak/secret_endpoint.py`) — the
  broker's second kind (#1578), carrying **two** ref shapes.
  `build_keycloak_secret_endpoint` is the callable registered under the
  kind; it dual-dispatches on the ref's **structure** (not its `#field`):
  a `<target>/<realm>/clients/<clientId>` ref (four address segments whose
  third is the literal `clients`) → the client-secret **source**; any
  other ref → the user-password **sink**. A user literally named `clients`
  is three segments, so it still routes to the sink.
  - **`KeycloakCredentialSecretEndpoint`** (sink, #1578). **Sink-only**:
    Keycloak user credentials are write-only (Keycloak hashes them; the
    plaintext is unrecoverable), so `read_secret` raises
    `NotImplementedError`. Addresses one user credential as
    `<target>/<realm>/<username>#password` (the `#password` field is the
    only writable one). `write_secret` resolves the target by name
    (tenant-scoped `resolve_target`), gets the `KeycloakConnector`
    instance from the dispatcher's instance cache, resolves username→UUID
    via `_find_user_uuid`, and PUTs `.../users/{id}/reset-password` with a
    permanent password CredentialRepresentation via `_write_admin` — it
    opens no HTTP client of its own. The value is `strip_credential_value`-d
    before the PUT. This is the broker's second kind, so a cross-kind
    `vault:` → `keycloak:` move proves the initiative's "≥2 kinds" DoD.
    The sink refuses the user its Keycloak target signs in with, when the
    ref's realm is the realm the target signs in to: a new password would
    lock MEHO out. `secret.move` asks the sink before the request waits for
    approval (park check `refuse_sink_before_approval` in
    `move_preview.py`, which calls the sink's `refuse_before_approval`),
    and `write_secret` checks again before the PUT. It is the same check as
    `keycloak.user.reset_password` (`ops_user_login_guard.py`). In MEHO's
    own login realm the sink also refuses a login MEHO itself uses, the
    last active platform admin, and the account that asks
    (`ops_user_meho_access_guard.py`, see "Writes that could take MEHO's
    own access away" in `connectors-keycloak.md`). There `write_secret`
    holds the lock of the login realm from the count until the PUT is
    done (`ops_meho_access_lock.py`). In another realm the park check
    calls no Keycloak.
  - **`KeycloakClientSecretSourceEndpoint`** (source, #3619). **Source-only**:
    unlike a user password, a confidential client's secret IS served by
    the Admin REST API (`GET .../clients/{uuid}/client-secret` →
    `{"type":"secret","value":…}`), so a broker source is legitimate;
    `write_secret` raises `NotImplementedError`. Addresses one client
    secret as `<target>/<realm>/clients/<clientId>#secret` (the `#secret`
    field is the only readable one; any other `#field` on a `clients/`
    ref is rejected with a value-free error). `read_secret` resolves the
    target by name, gets the `KeycloakConnector` from the instance cache,
    resolves clientId→UUID via `_find_client_uuid` (the `?clientId=<id>`
    exact lookup), and reads the secret via `_get_admin_json` — reusing
    the connector's admin session-cache and Bearer mint, opening no HTTP
    client of its own. The value is `strip_credential_value`-d before it
    is wrapped in `SecretMaterial`. This lets a move land a confidential
    realm client's secret in Vault without the value transiting a human
    or agent context (the governed add-on launch path).
- **`secret_move`** + **`register_secret_broker_operations`**
  (`ops.py`) — the module-level handler and its lifespan registrar.
- **`resolve_secret_endpoint`** (`endpoints.py`) — turns a parsed
  `<kind>:<ref>` into an endpoint through the registry. Shared by
  `secret.move` and the two handoff steps.
- **`secret_handoff_export`** / **`secret_handoff_import`**
  (`handoff.py`), their registrar `register_secret_handoff_operations`
  (`handoff_ops.py`) and their approval previews (`handoff_preview.py`)
  — the two steps that move a secret to another MEHO instance. See the
  next section.

## Vault target refs and the merge option

Kind `vault-target` (`vault_target_endpoint.py`) is the Vault kind that
acts through a registered Vault target. Ref: `<target>/<path>#<field>`,
for example `vault-target:vault-prod/secret/app/db#password`.

- The adapter finds the target by name in the caller's tenant, and logs
  in to Vault under that target's role (`extras["vault_role"]`). A target
  that is not a Vault target, or a Vault target without its own
  `vault_role`, is refused before any Vault login.
- The tenant path rule of the `vault:` kind also applies to `vault-target:`
  refs: a source or sink path outside the caller's tenant path is refused
  before any Vault login.
- The caller needs rights on the named target. MEHO checks the caller's
  policy for `vault.kv.read` (source), `vault.kv.put` (sink) or
  `vault.kv.patch` (sink with `merge`) on that target, with
  `operations/secondary_target_policy.py`. A `deny` refuses. When the move
  would wait for approval, the permission check
  (`vault_target_move_preflight`) refuses it at once instead, so no person
  is asked to approve a move that cannot run. When a reviewer runs an
  approved move, the requester's policy is checked again.
- The move checks the sink path and both `vault-target` sides before it
  reads the source.
- Source and sink each name their own target. They can use different
  roles in one move. The plain `vault:` kind is unchanged and always uses
  the operator's own Vault role.
- `merge: true` on `secret.move` is a sink option, off by default. The sink
  reads the secret, changes only the named field, and writes it back with
  check-and-set on the version it read (`cas=0` when the secret does not
  exist yet). If someone else changed the secret in between, Vault
  refuses the write and the move fails. MEHO then reads the version again
  and tells the caller which case it is: the secret changed
  (`SecretMergeChangedError`, run the move again) or Vault refused for
  another reason, for example a Vault policy that allows the read but
  not the write (`SecretMergeRefusedError`; its message also says when
  MEHO could not read the version again). Both messages are fixed MEHO
  sentences, with no Vault text and no value. If the latest version is
  deleted or destroyed, the move fails and writes nothing
  (`SecretMergeDeletedVersionError`). Without `merge`, a Vault sink
  replaces the whole secret. A sink kind without merge support makes the
  move fail before the source is read.
- The approval preview names both sides and the merge flag. A
  `vault-target` side shows the name as typed (`target`), the target it
  points to (`target_id`, `target_name`), that target's Vault role
  (`vault_role`) and its Vault login mount (`vault_mount`: the target's
  `extras.vault_mount`, or the deployment's `VAULT_OIDC_MOUNT_PATH`). No
  value is in the preview or in the audit row. The agent's own
  `preview_operation` shows only the refs (`kind`, `ref` and, for a
  `vault-target` side, `target`) and makes no lookup.
- The sink shows whether its secret exists (`secret_exists`) and, with
  `merge`, whether the field exists (`field_exists`). MEHO reads this
  when the request is made, not when the move runs. The lookup uses only
  the write right on the sink: the same tenant path rule, MEHO policy
  check and Vault login as the write, and only when both `vault-target`
  sides pass their checks. It needs no other right. The answer holds
  only `"yes"`, `"no"` or `"not known"`; the read data is dropped at
  once. Only a Vault sink can say yes or no. Every other sink kind, and
  a failed lookup, says `"not known"`.
- The approved run holds a Vault sink to a `"no"` on the approval
  (`_approved_sink_expectation` in `vault_endpoint.py`):
  - `secret_exists: "no"`, without `merge`: the write uses `cas=0`, so
    Vault refuses it if the secret exists by then.
  - `secret_exists: "no"`, with `merge`: a secret found by the run's read
    refuses the write; the write uses `cas=0`, so a secret made after
    that read is refused too.
  - `field_exists: "no"` (with `merge`): the field found by the run's
    read refuses the write; the check-and-set on the read version covers
    the time up to the write.
  - Each refusal is `SecretSinkChangedError`: the sink changed since the
    approval, nothing was written, send a new request. The fields of a
    sink secret that exists by then stay as they are.
  - `"yes"` and `"not known"` bind nothing: the run writes as an ordinary
    move does (without `merge` it replaces the secret; with `merge` it
    keeps the other fields, guarded by check-and-set).
  - The check is atomic: only a Vault sink says yes or no, and Vault
    refuses the guarded write itself (check-and-set). No sink kind
    without check-and-set gives an answer that binds the run.
- The approved run of a move compares the target it finds for each
  `vault-target` side with the approval (`approved_preview("secret.move")`,
  checked in `check_access`): `target_id`, `vault_role` and `vault_mount`.
  Another target, another Vault role or login mount, or an approval
  without one of them, refuses the run with `VaultTargetChangedError`
  before any Vault login. So the run acts on the targets the approver
  saw, with the role and the mount the approver saw, even when a name or
  alias points to another target by then. A name that finds no target
  (or more than one) refuses the run with `VaultTargetNotFoundError`,
  before any Vault login; nothing is read or written. An approval made
  before MEHO showed target ids is refused too; the requester sends a new
  request.
- The approval binds every side that names a MEHO target. For a `linux:`
  sink the card shows the name as typed (`target`), the Linux target it
  points to (`target_id`, `target_name`), its `host` and its SSH `port`
  (22 when the target names none). The approved run compares the id, the
  host and the port with the target it finds (`check_target` of the
  `linux:` store, in `connectors/linux/secret_sink_target.py`). Another
  target, a new host or port on the same target, or a card without one of
  them, refuses the run with `LinuxTargetChangedError`: "Nothing was read
  or written. Send a new request". The check runs before the sudo password
  lookup, before the source is read and before any SSH call. A `vault:`
  side names no MEHO target.
- For each `keycloak:` side (a user password sink or a client secret
  source) the card shows the Keycloak target the name points to
  (`target_id`, `target_name`), how MEHO connects to it (`host`, `port`,
  `scheme` and the TLS check `tls`) and the reference of its admin login
  (`secret_ref`). The `port` is the one MEHO dials: the target's own port,
  or 443 for https and 80 for http. `tls` says whether MEHO checks the
  certificate, and names a pinned CA (by a short SHA-256 digest) and a TLS
  server name when the target sets them. The server name shows also when
  MEHO does not check the certificate, because MEHO still sends it in the
  TLS handshake. The approved run compares the
  id, these connection fields and the secret reference with the target it
  finds (`connectors/keycloak/secret_move_target.py`, called where the
  Keycloak store finds its target). Another target, a new host, port,
  scheme, TLS setting or secret reference on the same target, or a card
  without one of them, refuses the run with `KeycloakTargetChangedError`:
  "Nothing was read or written. Send a new request". The check runs before
  any Keycloak login; for a sink it also runs before the source is read.
  `preview_operation`, `meho_approvals_get` and `meho_approvals_list`
  leave these fields out; only the card a person reads shows them.
- A move with a `keycloak:` side is a change of rights, like
  `keycloak.user.reset_password`: it sets a Keycloak user's password or
  reads a client secret. The request carries the rights-change mark
  (`register_rights_change_check("secret.move", has_keycloak_side)` in
  `move_preview.py`). It always waits, also for an admin in the web
  console. Only an admin (a tenant admin or a platform admin) approves it,
  with a click in the web console; the admin may be the requester. A move
  between two
  Vault places (or to a `linux:` place) is not a change of rights.
- Before the `linux:` store uses SSH, it drops the SSH logins this server
  keeps for the target when a person changed the target since this server
  last saw it (`forget_target_if_changed`). It drops them too the first
  time this server sees the target. So the script goes to the host and
  port the row holds now, also when another server made the change.
- What a caller reads about a `linux:` side is behind the switch
  `SECRET_MOVE_LINUX_TARGET_CARD` (off by default). Off,
  `preview_operation` shows only `kind` and `ref` for a `linux:` side, and
  `meho_approvals_get` and `meho_approvals_list` leave out `target`,
  `target_id`, `target_name`, `host` and `port`. On, they show them. The
  card a person reads in the console and the check of the approved run do
  not depend on the switch.
- `secret.handoff.export` refuses a `vault-target:` source (its params
  check and its handler). Move the secret to a `vault:` place first.
- `secret.handoff.export` from a `keycloak:` client secret follows the
  same rules as a `secret.move` from that source: it is a change of
  rights (only an admin approves it, in the web console), its card carries
  the `grant` block (a platform admin approves it in MEHO's own login
  realm) and names the Keycloak target (id, host, port, scheme, TLS check,
  admin login reference). The approved run refuses another Keycloak
  target before any Keycloak call (`KeycloakTargetChangedError`), and no
  handoff is made. The agent's views leave the target fields out
  (`handoff_preview.py`).
- `meho secret move --merge` sends `merge: true`.

## Move a secret to another MEHO instance (handoff)

`secret.move` works inside one MEHO: both sides use this instance's own
Vault (`settings.vault_addr`). To move a target's login from instance A
to instance B, the value must cross into B's store. Two approved steps
do that, and nobody sees the value:

1. **On A: `secret.handoff.export`.** Params: `from` (`<kind>:<ref>`),
   optional `ttl_seconds` (60 to 86400, default 3600), `reason`. The
   handler reads the value through the source adapter (so `vault:` keeps
   the tenant check), then calls `sys/wrapping/wrap` on A's own Vault,
   logged in as the operator. Vault returns a **response-wrapping
   token**: a token that works once, has a short life, and does not hold
   the value — the value stays in A's store. Next to the value, the
   handoff carries a random key (`check_key`) that MEHO stores nowhere.
   The result is `{status: "exported", value_fingerprint, length,
   handoff_token, handoff_ttl_seconds}`.
2. **On B: `secret.handoff.import`.** Params: `handoff_token`, `store`
   (the name of a target on B, product `vault`, whose host is A's Vault
   or OpenBao), `to` (a `vault:` place on B), optional
   `expect_fingerprint`, `reason`. The handler:
   - refuses a `to` of any other kind, for example `linux:`, before it
     uses the handoff. Only `secret.move` writes to a `linux:` place, and
     a person approves each move;
   - builds the sink and runs its write check first
     (`VaultKvSecretEndpoint.check_write_allowed`, the tenant check), so
     a wrong sink path does not use up the handoff;
   - in an approved run, compares the `store` target it finds with the
     `store` block of the approval card (id, name, host, port, scheme,
     TLS check, `store_target_card`). Another target, a changed field or
     a card without them refuses the run with
     `SecretHandoffStoreChangedError`, and the handoff stays usable.
     The card shows `store` only for a Vault or OpenBao target, and the
     agent's views leave it out;
   - resolves the `store` target tenant-scoped and builds its URL
     (`https` unless `extras.scheme` says `http`; `verify_tls` is kept;
     a `tls_ca_pin` is refused for now);
   - calls `sys/wrapping/unwrap` at that URL with the handoff as the
     only credential. The call is one HTTP `POST` over an `httpx` client
     on the shared address-pinning transport
     (`connectors/_shared/pinned_transport.py`) with the target
     destination guard (`targets/ssrf_guard.py`) as its resolver, the
     same screen every other target dial gets. The host is screened
     before the request and again when the socket opens, and the socket
     dials only an address that passed. A store whose DNS answer changed
     after registration is refused, and nothing is sent. The client
     follows no redirect: a `3xx` answer is reported as an error. Seam:
     `handoff._build_store_client`;
   - checks `expect_fingerprint` when it is set, and writes nothing on a
     mismatch;
   - writes the value through the sink (for `vault:`, B's own Vault,
     only under B's tenant path) and returns
     `{status: "imported", value_fingerprint, length}`.

Both ops are `dangerous` with `requires_approval=True`, so each waits
until a second person approves it on its own instance.

**Why this way, and not a second Vault as a `secret.move` sink.** The
other way would let A write straight into B's store. It needs a login on
A that B's store accepts (for example an AppRole kept in A's Vault), and
A would have to know B's tenant path. B's MEHO would not see the move, so
only A would write an audit record. With the handoff, each instance runs
its own step under its own operator, its own tenant check and its own
approval, and each writes its own audit record. No instance needs a
long-lived login for the other's store: the handoff token is the only
credential, and it works once. Vault's default policy allows
`sys/wrapping/wrap` and `sys/wrapping/unwrap`; OpenBao has the same API.

**What carries the fingerprint.** Each side's dispatch audit row stores
the handler's result in `raw_payload`. Both results carry the same
`value_fingerprint`, so an auditor can match A's export row to B's import
row. For the handoff it is the HMAC-SHA256 of the value under the random
key inside the handoff, not the server-keyed fingerprint `secret.move`
answers: the two instances share no server key, but both read the key
from the handoff. The key is gone once the handoff is used or expired, so
the fingerprint on an audit row cannot be computed again from a value. A
handoff made by an
older MEHO carries no key: then the import refuses an `expect_fingerprint`
(nothing is written, the handoff is used), and without one it answers
this install's own server-keyed fingerprint of the value.

**Where the handoff token goes.** It is not the value, but it can fetch
the value once, so it is handled as a credential:

- `secret.handoff.export` is pinned `credential_mint` and
  `secret.handoff.import` is pinned `credential_write` in
  `broadcast/events.py`. While the import waits for approval its params
  (with the token) are stored encrypted (`approval_handoff.py`), not on
  the approval row.
- The import's approval preview (`handoff_preview.py`) shows the store
  target, the sink and `expect_fingerprint`, never the token.
- The export needs approval, and approving it runs nothing. A hosted agent
  run that still waits runs it in its wait. Else the person who asked runs
  it once with `run_approved_request` (REST, `meho operation call ...
  --approval <id>`, or MCP with `MCP_RUN_APPROVED_REQUEST` on). It runs
  under their login, and only they get the token
  ([approvals.md](approvals.md)). The approver never gets it.
- The export result returns the token to the caller. No copy that MEHO
  stores keeps it: `handoff_ops.py` declares `handoff_token` caller-only
  (`register_caller_only_fields` in `operations/_secret_values.py`). A's
  audit row (`raw_payload`), the stored answer of a background run
  (`operation_run.result`) and the saved events of a hosted agent run
  (`agent_session_event.data`, written by `session_store/hosted_runs.py`)
  keep `status`, `value_fingerprint`, `length` and `handoff_ttl_seconds`,
  and the fixed mark `[NOT_STORED:caller_only]` in place of the token. The
  agent itself reads the whole answer in its run. The stored copy on the approval request keeps no
  answer at all, like every operation that makes a new credential. The
  export and import audit rows match by `value_fingerprint`.
- The import gets the token as an input. `handoff_ops.py` declares that
  input caller-only too (`register_caller_only_inputs`). The import runs
  with the token. The saved copy of the import call in a hosted agent run
  (`agent_session_event.data`, the `tool_call` event) holds the fixed mark
  in its place. The import's audit row and its run row keep no params
  (only their hash), and the params of a waiting import are stored
  encrypted (`approval_handoff.py`).

**Errors** (`handoff.py`, all subclasses of `SecretHandoffError`). Each
message names the store, the Vault path and the next step, never the
value, the token, or text from the store, the sink or a client library.
Both ops send a secret, so the dispatcher withholds the raised message
(`extras.exception_message`) from the error result
(`operations/_vendor_text.py`). Every error therefore sets `remediation`
to the same MEHO-written text, and that is what the caller reads in
`extras.remediation`. The source and sink adapters raise their own
errors, which carry no remediation. So the export maps what the source
read raises (a refused login, an unreachable store, a denied tenant
path, a missing field) into a handoff error naming the source address,
and the import maps a denied sink tenant path the same way, before the
handoff is used.

| Error | When |
|---|---|
| `SecretHandoffUnreachableError` | the store cannot be reached (wrong address, network, TLS): A's own store on the source read or the wrap, the store target on the unwrap |
| `SecretHandoffDestinationBlockedError` | the store target is, or now resolves to, an address this MEHO does not dial; nothing was sent, the handoff is still usable |
| `SecretHandoffRefusedError` | the store refused the login or the call, or the source or sink path is outside the operator's tenant path |
| `SecretHandoffInvalidError` | the handoff was already used, expired, or was made by another store |
| `SecretHandoffDigestMismatchError` | the handoff does not give `expect_fingerprint`: the value's fingerprint is another one, or the handoff was made by an older MEHO and carries no key; nothing was written |
| `SecretHandoffSinkWriteError` | the handoff was used but the sink write failed; make a new handoff |
| `SecretHandoffStoreError` | a bad store target (not product `vault`, a pinned CA), a redirect, another HTTP status, a malformed reply, or a source path or field that cannot be read |

## Ops example — move a Keycloak client secret into Vault

An approved flow provisions a confidential realm client and needs its
generated secret in Vault, without any human or agent ever observing the
value (the governed add-on launch path). Both endpoints are addressed by
declarative `<kind>:<ref>` strings; the value is read and written entirely
server-side:

```
meho secret move \
  --from 'keycloak:my-keycloak/example-realm/clients/launcher-app#secret' \
  --to   'vault:tenants/<tenant-id>/launcher-app#client_secret' \
  --reason 'seed launcher confidential-client secret'
```

- `--from` reads the `launcher-app` client's secret from the
  `example-realm` realm on the `my-keycloak` target (clientId→UUID via the
  `?clientId=` exact lookup, then `GET .../clients/{uuid}/client-secret`).
  `example-realm` must be the managed realm of `my-keycloak`: a Keycloak
  target works on one realm only, so a `keycloak:` ref (source or sink) on
  another realm is refused before the move waits for approval.
- `--to` writes it into the `client_secret` field of the KV-v2 secret at
  `tenants/<tenant-id>/launcher-app` (under the deployment's default
  `secret` mount, inside the operator's tenant subtree).
- The op is `requires_approval=True`, so the move waits for approval
  before it runs. A `keycloak:` side makes it a change of rights, so an
  admin approves it with a click in the web console. The response
  is only `{status: "moved", value_fingerprint, length}` — the value never
  appears in the CLI/MCP output, a log event, or the audit row.

The same move over MCP is `call_operation(connector_id="secret-broker-1.x",
op_id="secret.move", params={"from": "keycloak:…#secret", "to": "vault:…#client_secret",
"reason": "…"})`.

## Ops example — a machine login for an agent seat

An operator makes a machine login for an agent seat only through MEHO. A
machine login is a Keycloak client that signs in without a person. An
agent seat is a machine where an AI agent works with its own MEHO login.
Nobody sees the client secret: not the operator, not the agent, not the
result, not the audit row.

The recipe is three governed calls. Each one waits for approval. Run them
in order.

**1. Create the client** with `keycloak.client.create` on the Keycloak
target. Use this `representation`. Replace the three placeholders: the
client id, the tenant id, and the MEHO audience (the audience your MEHO
checks, `KEYCLOAK_AUDIENCE`). `tenant_role` is the tenant role the seat
gets. Keep it `operator`. Never use `tenant_admin`.

Step 1 creates a new login with tenant rights. An admin approves it in the
web console before it runs.

<!-- recipe:keycloak-client-representation -->
```json
{
  "clientId": "<client-id>",
  "enabled": true,
  "publicClient": false,
  "serviceAccountsEnabled": true,
  "standardFlowEnabled": false,
  "implicitFlowEnabled": false,
  "directAccessGrantsEnabled": false,
  "defaultClientScopes": ["basic", "roles", "web-origins", "acr"],
  "protocolMappers": [
    {
      "name": "audience-mapper",
      "protocol": "openid-connect",
      "protocolMapper": "oidc-audience-mapper",
      "config": {
        "included.custom.audience": "<audience>",
        "id.token.claim": "false",
        "access.token.claim": "true"
      }
    },
    {
      "name": "tenant-id-claim",
      "protocol": "openid-connect",
      "protocolMapper": "oidc-hardcoded-claim-mapper",
      "config": {
        "claim.name": "tenant_id",
        "claim.value": "<tenant-id>",
        "jsonType.label": "String",
        "access.token.claim": "true",
        "id.token.claim": "false",
        "userinfo.token.claim": "false"
      }
    },
    {
      "name": "tenant-role-claim",
      "protocol": "openid-connect",
      "protocolMapper": "oidc-hardcoded-claim-mapper",
      "config": {
        "claim.name": "tenant_role",
        "claim.value": "operator",
        "jsonType.label": "String",
        "access.token.claim": "true",
        "id.token.claim": "false",
        "userinfo.token.claim": "false"
      }
    },
    {
      "name": "principal-kind-claim",
      "protocol": "openid-connect",
      "protocolMapper": "oidc-hardcoded-claim-mapper",
      "config": {
        "claim.name": "principal_kind",
        "claim.value": "service",
        "jsonType.label": "String",
        "access.token.claim": "true",
        "id.token.claim": "false",
        "userinfo.token.claim": "false"
      }
    }
  ]
}
```

The `defaultClientScopes` line is what puts `sub` into the token. The
answer holds the client id and its internal id, never the secret.

**2. Move the secret into Vault or OpenBao** (`secret.move`):

```
meho secret move \
  --from 'keycloak:<keycloak-target>/<realm>/clients/<client-id>#secret' \
  --to   'vault:tenants/<tenant-id>/<seat-name>#client_secret' \
  --reason 'store the seat login secret'
```

**3. Optional: put the secret in a file on the seat's host** (`secret.move`
to a `linux:` ref):

```
meho secret move \
  --from 'vault:tenants/<tenant-id>/<seat-name>#client_secret' \
  --to   'linux:<host-target>/home/<owner>/.config/meho/client-secret#<owner>' \
  --reason 'place the seat login secret for the agent'
```

The file gets mode 0600 and the owner you name. A file that already exists
at the path is replaced. The path must be inside the owner's home, and the
owner is never `root`. See "The `linux:` store" below.

The audit rows and the approval previews of the three calls show only the
client id, the target names, and the paths. For a `linux:` move the approval
card shows the path, the owner, the target, its host and its port, never
the content. The person who approves
reads both: the path says where the secret goes, the owner says who can read
it.

A person approves each `secret.move`. No standing grant and no run approval
covers it, because a move writes a secret into a store or onto a host.

**Safe to run twice.** A second run changes nothing that matters. The client
create answers `conflict` and leaves the client as it is. The two moves
write the same value again. This holds as long as nobody rotated the
secret in between. The recipe does not rotate a secret.

## The `linux:` store (a file on a Linux host)

`linux` is a **write-only** store (a sink). It puts a secret into a file on
a host that a `linux-ssh` target reaches. Reading from a `linux:` ref
fails with an error that names no value.

```
linux:<target>/<absolute path>#<owner>
```

- `<target>` is a `linux-ssh` target name (or alias). MEHO refuses a target
  of another kind before it reads any credential or opens SSH.
- `<absolute path>` is the file. One slash or two after the target both work.
- `<owner>` is the Linux user who will own the file. A user name only:
  lower-case letters, digits, `_` and `-`. A normal user: never `root`,
  never a user with user id 0, and never a system user (a user id below the
  host's first normal user id), and never a user with a user id above the
  host's last normal user id.
- A ref has no spaces, because the `secret.move` parameter schema refuses
  them.

What MEHO does on the host:

- The only allowed place is the home directory of `<owner>`. A short list of
  allowed places can be complete; a list of refused places never is.
- It writes the value in one atomic step: a temp file, then a rename. The
  owner does every step (`runuser -u <owner>`): the folders, the temp file
  and the rename. Root only checks; it never writes the file and never
  makes a folder. So root never follows a link that the owner could have
  made.
- The owner walks from the home to the file one folder at a time, and checks
  the real folder after each step. A link in any folder of the path below the
  home stops the write with the reason `link`. A link could lead into a
  refused place or out of the home. The temp file and the rename happen in
  the folder the owner already stands in, so a link made after the check
  cannot move the write. A link in place of the file itself is replaced,
  never followed.
- The file gets mode 0600. A missing parent directory is made with mode
  0700.
- Before it opens any SSH connection, MEHO refuses:
  - a relative path, `..`, a backslash, and any character that is not
    printable (for example a tab, ESC or a right-to-left mark);
  - a place that is never a home: `/etc`, `/run`, `/usr` (also
    `/usr/local`), `/var/lib`, `/opt`, `/srv`, `/proc`, `/sys`, `/dev`,
    `/boot`, `/bin`, `/sbin`, `/lib*` and `/tmp`. A normal user's home under
    `/var` (for example `/var/home/app`) is allowed;
  - a place inside a home that the system runs or reads for logins
    (`_SYSTEM_RUNS` in the code): a `.ssh` folder anywhere in the path, the
    folders `.config/systemd`, `.config/autostart`, `.config/fish`,
    `.config/environment.d`, `.config/plasma-workspace` and
    `.local/share/systemd`, `.config/nvim`, `.config/git/config`,
    `.local/bin`, `bin`, `.local/share/bash-completion`, `.oh-my-zsh` and
    any `site-packages` folder under `.local/lib`, and the file names `authorized_keys`,
    `authorized_keys2`, `.bashrc`, `.bash_profile`, `.bash_login`,
    `.bash_logout`, `.bash_aliases`, `.profile`, `.zshrc`, `.zshenv`,
    `.zprofile`, `.zlogin`, `.zlogout`, `.cshrc`, `.tcshrc`, `.login`,
    `.logout`, `.kshrc`, `.mkshrc`, `.xprofile`, `.xinitrc`, `.xsession`,
    `.xsessionrc`, `.pam_environment`, `.forward`, `.procmailrc`,
    `.mailfilter`, `.qmail`, `.rhosts`, `.shosts`, `.k5login`, `.gitconfig`, `.vimrc`, `.inputrc`,
    `.tmux.conf`, `.bash_completion`. The list is not complete. Files where
    a tool keeps its own login (`.netrc`, `.kube/config`,
    `.docker/config.json`, `.npmrc`) stay allowed. Names are
    compared in lower case, so `.BashRC` is refused too.
- `secret.move` runs the same checks before the call can wait for approval.
  A refused place makes no approval card: the call fails with
  `invalid_params`.
- Both scripts on the host first check that `realpath -m` works. When it
  does not, they stop with the reason `realpath` and write nothing.
- MEHO then asks the host for the owner's home (`getent passwd`). This short
  script carries no secret. It stops with:
  - the reason `root-owner` for an owner with user id 0;
  - the reason `system-owner` for an owner whose user id is below the
    host's first normal user id (`UID_MIN` in `/etc/login.defs`; 1000 when
    the file gives none). A system user's home is often a folder that others
    read or share, for example a web root or a mail spool, so a secret
    written there would not stay with one user;
  - the reason `system-owner` also for an owner whose user id is above the
    host's last normal user id (`UID_MAX` in `/etc/login.defs`; 60000 when
    the file gives none), for example `nobody`. A user from a directory service (for example SSSD,
    FreeIPA or Active Directory) often has a much larger user id, so it is
    refused with `system-owner` too. To allow such users, an admin of the
    host raises `UID_MAX` in `/etc/login.defs`;
  - the reason `no-home` when the home does not exist.

  When the path is not inside the home, MEHO stops before it sends the
  secret. So a normal user's home in any place works, for example
  `/data/app`.
- The script that writes the file checks the owner and the home again, with
  the path as the caller wrote it. It uses the same reasons.
- The value travels only inside the SSH channel (standard input), through
  the same sudo helper as `linux.file.write`. During the write the helper
  keeps the script in a temp file of mode 0600 on the host, and removes the
  file when the script ends. It is never in the remote
  command line, a log line, or an error text. An error names only a short
  reason such as `place` or `owner`.

Code: `backend/src/meho_backplane/connectors/linux/secret_endpoint.py`.
Tests: `backend/tests/test_secret_broker_linux_sink.py`; the machine login
itself is tested against a real Keycloak in
`backend/tests/integration/test_service_principal_recipe.py`.

## Control flow

A move dispatches through the standard typed-op path:

1. A caller dispatches `connector_id="secret-broker-1.x"`,
   `op_id="secret.move"`, `target=None`, params
   `{"from": "<kind>:<ref>", "to": "<kind>:<ref>", "reason": ...}`.
2. `parse_connector_id("secret-broker-1.x")` →
   `("secret", "1.x", "secret-broker")` (the natural key the descriptor
   is registered under). The version segment is digit-led (`1.x`) and the
   product is the head's first hyphen segment, both required for the id
   to round-trip — a colon form or a non-digit-led version would make the
   descriptor unreachable.
3. The dispatcher validates params against the op's
   `parameter_schema`, then runs the policy gate. Because the op is
   `requires_approval=True`, an ordinary dispatch is parked at
   `awaiting_approval` and the handler never runs; the approval-resume
   path (`_approved=True`) skips the gate and runs the handler.
4. The handler is **module-level** (no `self`), so
   `_resolve_connector_instance` returns `(None, None, None)` and the op
   dispatches with `connector_instance=None`. The synthetic `secret`
   product has no connector class.
5. `secret_move` parses both refs, resolves each kind to a
   `SecretEndpoint` via the registry, `read_secret` from the source
   (value enters memory only as a `SecretMaterial`), `write_secret` to
   the sink — entirely server-side. It returns
   `{status, value_fingerprint, length}`.
6. The dispatcher redacts → reduces → audits the return dict. Since the
   return carries no value, the audit row's `raw_payload` and `payload`
   carry no value.

## The synthetic identity

`secret-broker-1.x` is the first **synthetic** connector identity in the
codebase: no vendor connector backs it. The package `__init__` calls
neither `register_connector` nor `register_connector_v2` (every other
connector subpackage registers a connector class). It only:

- imports `vault_endpoint` for its module-level
  `register_secret_endpoint("vault", …)` side effect, and
- queues `register_secret_broker_operations` onto the lifespan registrar
  list via `register_typed_op_registrar`.

The lifespan's `_eager_import_connectors` pass imports the
`connectors/secret/` subpackage (it walks every subpackage), so both
import-time effects land before `run_typed_op_registrars` runs.

## Change-class posture

The op registers `safety_level="dangerous"` + `requires_approval=True`,
so the **existing** approval gate parks an unapproved move (#1577 sets
the posture and relies on the existing gate). The policy refinement
(#1579) reuses the same substrate — no new infrastructure:

- **Ref-only `proposed_effect`.** A park-time preview builder
  (`move_preview.py`, registered via `register_preview_builder("secret.move", …)`)
  populates `ApprovalRequest.proposed_effect` with a ref-only summary —
  the parsed `{kind, ref}` of `--from`/`--to` plus the operator `reason`,
  never the value. A `vault-target` side and the sink add the fields of
  the section "Vault target refs and the merge option". `secret.move` classifies `"other"` (so the
  credential-class preview suppression does not fire) and carries no
  value in its params, so the summary is value-free by construction.
- **Time-boxed scope.** The grant is the existing `AgentPermission`
  (`op_pattern`/`verdict`/`expires_at`) + the approval's `expires_at` —
  no bearer token. A grant whose `expires_at` has passed is excluded by
  the resolver, so an agent reverts to baseline. For a `dangerous` op an
  agent with no live grant waits for a person's approval, and a live
  `auto-execute` grant is capped to needs-approval (`_SAFETY_DEFAULT` and
  `_SAFETY_CEILING` in `auth/permissions.py`). So an agent never runs a
  credential move at once. A grant can only make it stricter (`deny`).
  A parked row past its `expires_at` is
  swept to `EXPIRED` and is no longer decidable (`/decide` → 409).

## Dependencies

- `meho_backplane.operations.typed_register` — `register_typed_operation`
  (op upsert), `register_typed_op_registrar` (lifespan wiring).
- `meho_backplane.operations.dispatcher` — the dispatch path, the policy
  gate, the redact→reduce→audit sequence (value-free for this op).
- `meho_backplane.operations._lookup.parse_connector_id` — the
  connector-id round-trip the synthetic identity is built to satisfy.
- `meho_backplane.auth.vault.vault_client_for_operator` — the
  operator-scoped Vault client (JWT/OIDC login, token revoked on exit).
- `meho_backplane.connectors._shared.vault_creds` — `strip_credential_value`
  + the `data.data` double-unwrap shape, mirrored by the vault adapter.

## Known issues / scope boundaries

- The handoff import does not support a store target with a pinned CA
  (`tls_ca_pin`) yet; it refuses such a target with a plain error.
- vault-kv (source+sink) and keycloak (user-password sink #1578 +
  client-secret source #3619, dual-dispatched under the one kind) and linux
  (a file on a host, sink only) are the registered adapter kinds; further kinds are separate tasks reusing the
  `SecretEndpoint` contract.
- The vault adapter forwards the `ref` to hvac's `path=` and defaults the
  mount to `"secret"`; a non-default mount is a richer-ref-grammar
  follow-up, not wired here.
- **Tenant scope (S08, #296):** the vault-kv adapter enforces the same
  default-on per-tenant subtree as the `vault.kv.*` handlers via
  `enforce_tenant_scope` before each Vault call. The keycloak sink and
  source are Keycloak-admin paths (not KV-v2) and are out of that guard's
  scope — they already resolve their target through the tenant-scoped
  `resolve_target`.
- The `reason` param is recorded for the approver/audit trail but is not
  read by the handler; it is surfaced to the approver in the ref-only
  `proposed_effect` summary (#1579).
- **Read-surface projection (#2496):** the synthetic `secret-broker-1.x`
  identity has no connector class, so `resolve_authoring_kind`'s resolver
  replay misses. It keys on the row's own `source_kind` to recognize this
  class-less typed mold, so the connector listing and
  `meho_connector_review` report `secret-broker-1.x` as `kind="typed"` /
  `dispatchable=true` rather than the `ingested-shim` dead end.

## References

- `backend/src/meho_backplane/connectors/secret/endpoints.py`
- `backend/src/meho_backplane/connectors/secret/vault_endpoint.py`
- `backend/src/meho_backplane/connectors/secret/ops.py`
- `backend/src/meho_backplane/connectors/secret/move_preview.py`
- `backend/src/meho_backplane/connectors/secret/handoff.py`
- `backend/src/meho_backplane/connectors/secret/handoff_ops.py`
- `backend/src/meho_backplane/connectors/secret/handoff_preview.py`
- `backend/src/meho_backplane/connectors/secret/__init__.py`
- `backend/src/meho_backplane/connectors/keycloak/secret_endpoint.py`
- `backend/tests/test_connectors_secret_broker.py`
- `backend/tests/test_secret_broker_keycloak_sink.py`
- `backend/tests/test_secret_broker_keycloak_client_secret_source.py`
- `backend/tests/test_secret_move_approval.py`
- `backend/tests/test_secret_broker_handoff.py`
- Initiative #581 (G0.22 Secret broker), Goal #221; #1578 (keycloak
  user-password sink); #3619 (keycloak client-secret source).
