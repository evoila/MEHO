<!--
SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 evoila Group
-->

# Secret broker — `meho secret move` (operator runbook)

> The secret broker copies **one credential field** from one store to
> another **server-side**, so the agent driving the move — and the
> operator running the CLI — never observe the cleartext. The agent
> submits only declarative `<kind>:<ref>` references; the backplane reads
> the value, writes it to the sink, and returns only the move **status**,
> the value's keyed **fingerprint**, and its **byte length** — never the value. The
> move is change-class (`safety_level="dangerous"`,
> `requires_approval=True`): it routes through the existing approval
> queue before it executes. This page is the operator/reviewer-facing
> guide to the intent schema, the no-observe guarantee and *why* it
> holds, and the enlarged threat model. The engineering companion is
> [`docs/codebase/connectors-secret-broker.md`](../codebase/connectors-secret-broker.md).

## When to use it (and when not)

Use `secret.move` when an operational flow needs a credential **copied
from store A to store B** and reading the value into the agent's context
would force a rotation (e.g. provisioning a standby database, or seeding
a Keycloak user's password from a credential held in Vault). The broker
is the safe primitive for *"take the value at A, put it at B, the agent
never observes it, with provenance."*

Do **not** reach for it to *read* a secret — there is no read verb, by
design. A read would land the value in the transcript. The broker only
*moves*. It also moves a **single named field**, not a whole secret body:
naming the field is what keeps the `value_fingerprint` / `length` in the
response meaningful as provenance.

The op is operator-only on the CLI surface (per CLAUDE.md postulate 5);
agents reach `secret.move` through the narrow-waist `search_operations` /
`call_operation` meta-tools, never a dedicated agent verb.

## 1. The move intent

### 1.1 The CLI verb

```bash
meho secret move \
  --from <kind>:<ref> \
  --to   <kind>:<ref> \
  --reason 'why this move is happening' \
  [--merge] [--json] [--backplane <url>]
```

`meho secret move` is a thin Cobra layer over
`POST /api/v1/operations/call`, pre-baking the synthetic broker
`connector_id` `secret-broker-1.x` so an operator does not type it on
every dispatch
([`cli/internal/cmd/secret/secret.go`](../../cli/internal/cmd/secret/secret.go),
[`move.go`](../../cli/internal/cmd/secret/move.go)). What the verb sends
across the wire is **only** the two references and the reason:

```json
{ "from": "<kind>:<ref>", "to": "<kind>:<ref>", "reason": "…" }
```

With `--merge`, the verb also sends `"merge": true`. `merge` is a sink
option of `secret.move`, off by default. When it is on, the sink keeps the
other fields of the secret and changes only the named field, with
check-and-set against a parallel change. Only the `vault` and
`vault-target` sinks support it; another sink kind makes the move fail
before the source is read. Without `merge`, a Vault sink replaces the
whole secret. A merge into a secret whose latest version is deleted fails
and writes nothing. When Vault refuses the merge write, the error says
whether the secret changed after MEHO read it (`SecretMergeChangedError`:
run the move again) or Vault refused for another reason
(`SecretMergeRefusedError`). The approval says whether the sink secret
exists and, with `merge`, whether the field exists: "yes", "no" or
"not known". MEHO reads this when the request is made, with only the
write right on the sink. When the approval says "no", the approved run
holds to it: a sink secret or field that exists by then refuses the run
(`SecretSinkChangedError`) and nothing is written. Vault's check-and-set
makes this check part of the write. "yes" and "not known" do not bind
the run.

There is deliberately **no** `--value` / `--secret` / `--password` flag
of any kind. The value is never a CLI argument, flag, env var, or prompt,
so it never lands in `argv`, shell history, `ps` output, or the op
params.

> **`--reason` is required by the CLI, optional in the op schema.**
> `meho secret move` marks all three of `--from` / `--to` / `--reason`
> required ([`move.go`](../../cli/internal/cmd/secret/move.go),
> `MarkFlagRequired`). The backend op
> `parameter_schema` requires only `from` and `to`; `reason` is optional
> there ([`ops.py`](../../backend/src/meho_backplane/connectors/secret/ops.py),
> `SECRET_MOVE_PARAMETER_SCHEMA`). The CLI tightens the contract so every
> operator-initiated move carries an audit justification for the
> approver — a direct `call_operation` may omit it, but you should not.

### 1.2 The `<kind>:<ref>` grammar

A reference is a `"<kind>:<ref>"` string. The split is on the **first**
colon ([`parse_secret_ref`](../../backend/src/meho_backplane/connectors/secret/endpoints.py)),
so the store-specific `ref` may itself contain colons. Both halves must
be non-empty — a malformed intent is rejected at param validation
(`pattern: ^\S+:\S+$`,
[`ops.py`](../../backend/src/meho_backplane/connectors/secret/ops.py)),
not deep inside the handler. `kind` selects the store adapter from the
registry; `ref` is the store-specific address that adapter interprets.

Four kinds ship today. A move may be **same-kind** (`vault` → `vault`) or
**cross-kind** (`vault` → `keycloak`, `vault` → `linux`):

| `kind` | Role | `ref` grammar | Example |
| --- | --- | --- | --- |
| `vault` | source **and** sink | `<path>#<field>` — a KV-v2 path with a required `#<field>` fragment selecting one field | `vault:secret/db/prod#password` |
| `vault-target` | source **and** sink | `<target>/<path>#<field>` — a registered Vault target, then the same KV-v2 address as `vault` | `vault-target:vault-prod/secret/db/prod#password` |
| `keycloak` | sink **only** | `<target>/<realm>/<username>#password` — `#password` is the only writable field | `keycloak:kc/meho/operator-a#password` |
| `linux` | sink **only** | `<target>/<absolute path>#<owner>` — a file in the home of `<owner>` (a normal user: never `root`, never a system user) on a host of a `linux-ssh` target, mode 0600, written as `<owner>` | `linux:app-host/home/app/.config/app/key#app` |

**vault** (`vault:` —
[`vault_endpoint.py`](../../backend/src/meho_backplane/connectors/secret/vault_endpoint.py)).
A vault-kv adapter is both a source (`read_secret`) and a sink
(`write_secret`). The `#<field>` fragment is **required** — the broker
moves one field, not a whole secret body. The mount defaults to `secret`
(the deployment KV-v2 mount); a non-default mount is a richer-ref-grammar
follow-up, not wired here. Reads and writes go through
[`vault_client_for_operator`](../../backend/src/meho_backplane/auth/vault.py)
under the **operator's** own Vault token (JWT/OIDC login, revoked on
exit), so the move runs inside the operator's existing authorization
envelope and per-operator Vault policy — see
[`connector-vault-policy.md`](./connector-vault-policy.md) for the read
(§2) and write (§6) ACL stanzas the operator's token needs.

**vault-target** (`vault-target:` —
[`vault_target_endpoint.py`](../../backend/src/meho_backplane/connectors/secret/vault_target_endpoint.py)).
Like `vault`, but the read or write logs in to Vault under the role of a
registered Vault target (`extras["vault_role"]`), not the operator's own
role. Source and sink each name their own target. Before any Vault login,
MEHO checks: the tenant path rule of `vault`; the target is a Vault target
of the caller's tenant with its own role; and the caller's MEHO policy for
the matching op on that target (`vault.kv.read` for a source,
`vault.kv.put` for a sink, `vault.kv.patch` for a sink with `merge`). A
move that fails these checks does not wait for approval.
The approval shows, for each `vault-target` side, the name as typed, the
target it points to (name and id), that target's Vault role and its
Vault login mount. The approved run compares the target ids, roles and
mounts with the approval. If a name points to another target by then,
the role or the mount of the target changed, or the approval does not
show them, the run is refused before any Vault login and nothing is read
or written. A target that is not found at the run is refused the same
way, with a message that says so.
`secret.handoff.export` does not accept a `vault-target:` source.

**keycloak** (`keycloak:` —
[`secret_endpoint.py`](../../backend/src/meho_backplane/connectors/keycloak/secret_endpoint.py)).
A keycloak adapter is a **sink only**: Keycloak hashes credentials and
never serves the plaintext back over the Admin REST API, so a keycloak
**source** has nothing to read and `read_secret` raises a clear
unsupported error (the dispatcher maps it to a `connector_error` naming
the kind, never a value). The sink resolves `<target>` tenant-scoped by
name, resolves `<username>`→UUID, and `PUT`s a permanent password
`CredentialRepresentation` to `.../users/{id}/reset-password` by reusing
the connector's existing admin-write path. Two identities are in play
here: the **operator's JWT** authorises only the per-operator target
resolution, while the Keycloak admin `PUT` itself is minted under the
**connector's own admin credential** — the operator's token never reaches
Keycloak.

**linux** (`linux:` —
[`secret_endpoint.py`](../../backend/src/meho_backplane/connectors/linux/secret_endpoint.py)).
A linux adapter is a **sink only**. It writes the value to one file on the
host of a `linux-ssh` target, over SSH with sudo. The file must be inside the
home of its owner, and the owner writes it. A target of another kind is
refused. `secret.handoff.import` never writes to a `linux:` place. The
allowed place, the paths it refuses and the link rules are in
[`connectors-secret-broker.md`](../codebase/connectors-secret-broker.md),
"The `linux:` store". A person approves each move: no standing grant and no
run approval covers `secret.move`.

### 1.3 The response — value-free by schema

On success the op returns **only**:

```json
{ "status": "moved", "value_fingerprint": "<hex>", "length": <int> }
```

The response schema is `additionalProperties: false` over exactly these
three fields ([`ops.py`](../../backend/src/meho_backplane/connectors/secret/ops.py),
`_SECRET_MOVE_RESPONSE_SCHEMA`), so nothing value-derived beyond the
fingerprint and the byte length can ride out. The CLI renders the same
three scalars and nothing else
([`move.go`](../../cli/internal/cmd/secret/move.go), `moveResultKeyOrder`).

`value_fingerprint` is the **provenance** signal: an auditor can confirm
the value that landed at the sink is the value that was read from the
source, without anyone ever seeing the value. It is a keyed fingerprint
(HMAC-SHA256 under a key only the backplane holds, computed over the
exact bytes written, after whitespace normalization), not a plain hash:
the same value gives the same fingerprint on one install, and without
the key it cannot be computed from a value. `length` is the byte length of
the same bytes.

### 1.4 What the agent submits vs. what the backplane does

| The agent / operator submits | The backplane does, server-side |
| --- | --- |
| `from` `<kind>:<ref>` — an **address** | parse → resolve the kind's adapter → `read_secret` into an in-memory `SecretMaterial` |
| `to` `<kind>:<ref>` — an **address** | resolve the kind's adapter → `write_secret(material)` into the sink |
| `reason` — audit justification | record it on the audit row (via the params hash) + surface it to the approver |
| *(nothing else — no value)* | fingerprint + measure the bytes; return `{status, value_fingerprint, length}` |

The value enters memory **only** as a `SecretMaterial` between the source
read and the sink write
([`ops.py`](../../backend/src/meho_backplane/connectors/secret/ops.py),
`secret_move`). It never crosses back to the caller.

## 2. The no-observe guarantee — and *why* it holds

The core invariant (Initiative #581): **the secret value never appears**
in the agent's args / the transcript, a log event, the op response, a
broadcast payload, an audit row, or the approval's `proposed_effect`.
This holds **by construction**, not by relying on boundary redaction.
Each claim below ties to the mechanism that enforces it.

| The value is absent from… | …because |
| --- | --- |
| **CLI args / argv / shell history / `ps`** | there is no value-bearing flag — `--from`/`--to`/`--reason` carry only addresses + a reason ([`move.go`](../../cli/internal/cmd/secret/move.go)). The value is never typed. |
| **Op params** | `additionalProperties: false` on the param schema rejects a smuggled value field; the params carry only references + reason ([`ops.py`](../../backend/src/meho_backplane/connectors/secret/ops.py), `SECRET_MOVE_PARAMETER_SCHEMA`). |
| **The op response** | the handler returns only `{status, value_fingerprint, length}`; the response schema is `additionalProperties: false` over those three ([`ops.py`](../../backend/src/meho_backplane/connectors/secret/ops.py)). |
| **Logs** | the only in-memory carrier, [`SecretMaterial`](../../backend/src/meho_backplane/connectors/secret/endpoints.py), overrides `__repr__`/`__str__` to render `<SecretMaterial len=N fingerprint=…>` — so a stray `logger.info(..., material=m)` or f-string renders the redacted form, never the value. Adapters log only field **names**/paths, never values, mirroring [`strip_credential_value`](../../backend/src/meho_backplane/connectors/_shared/vault_creds.py)'s "No secret in logs" discipline. |
| **The audit row** | this is the load-bearing distinction. The generic dispatch path persists the raw payload behind redaction ([`dispatcher.py`](../../backend/src/meho_backplane/operations/dispatcher.py) module docstring, step 9). For `secret.move` there is **no raw value for the audit row to carry in the first place**: the value was never in the params (only references) and never in the response (only a keyed fingerprint + length). The audit row stores the value-free params + the value-free return. There is nothing to redact. |
| **The approval `proposed_effect`** | the park-time preview builder ([`move_preview.py`](../../backend/src/meho_backplane/connectors/secret/move_preview.py)) summarises the parsed `{kind, ref}` of `--from`/`--to` plus the operator `reason`. For a `vault-target` side it adds the target the name points to, that target's Vault role and its Vault login mount. It never reads the source. For a Vault sink it looks up whether the secret (and with `merge`, the field) exists and keeps only "yes", "no" or "not known"; the read data is dropped at once. |
| **Broadcast / event payloads** | [`classify_op("secret.move")`](../../backend/src/meho_backplane/broadcast/events.py) returns `"other"` (`.move` is in neither the read- nor write-suffix set, and `secret.move` is in no credential allowlist). The broadcast carries the same value-free params + response the audit row sees — there is no value in them to broadcast. |

The transfer is **server-side**: read from source → write to sink, both
under the operator's identity (for the vault adapter, via
`vault_client_for_operator`). The value lives only inside the
`SecretMaterial` for the duration of one handler call, is read back
exactly once by the sink's `write_secret`, and is otherwise inert.

This is the honest difference from the generic connector path. A normal
op can carry secret-bearing params or a credential-minting response, so
the dispatch path leans on redaction and the credential broadcast classes
to keep values out of logs/broadcasts. `secret.move` does not need that
safety net for the **value**, because the value is never in the params or
the response to begin with — only its hash and length.

## 3. Threat model

### 3.1 The enlarged blast radius

The broker is a deliberate trust shift. The existing connector model only
ever **reads** a vendor credential under the acting operator's identity
and uses it to talk to *that one vendor* — so a compromised backplane can
read no more than the currently-acting operator could
([`connector-vault-policy.md`](./connector-vault-policy.md) §5). The
secret broker breaks that single-store assumption: a single synthetic
`secret.move` op can **read from one store and write to another**,
potentially across two different kinds (`vault` → `keycloak`). The
backplane is now a credential-bearing **intermediary** that touches both
sides of a move.

That is the new blast radius to reason about. The mitigations below each
map to a primitive that **actually ships** — MEHO holds no broad backplane
token (its own Vault logins, the scheduler token and the check runner's
login, are listed in [`connector-vault-policy.md`](./connector-vault-policy.md)
§5), and no value ever rests in a durable artifact.

### 3.2 Mitigations (each maps to a shipped primitive)

1. **Operator-context credential reads — no broad backplane token.** The vault
   adapter reads and writes under the **operator's own** Vault token via
   [`vault_client_for_operator`](../../backend/src/meho_backplane/auth/vault.py),
   bounded by that operator's Vault policy (per-operator RBAC + audit
   through one role — see
   [`connector-vault-policy.md`](./connector-vault-policy.md) §2/§5/§6).
   The backplane never holds a broad backplane policy for the move. The
   operator identity is carried by
   [`Operator`](../../backend/src/meho_backplane/auth/operator.py),
   whose `raw_jwt` is `repr=False` so it never leaks via `repr()`.

2. **Change-class / `dangerous` classification.** The op registers
   `safety_level="dangerous"` + `requires_approval=True`
   ([`ops.py`](../../backend/src/meho_backplane/connectors/secret/ops.py),
   `register_secret_broker_operations`). In the policy gate
   ([`auth/permissions.py`](../../backend/src/meho_backplane/auth/permissions.py))
   `dangerous` carries **two distinct properties** that are worth
   stating precisely, because they are stronger than "parked":

   - **No live grant ⇒ refused.** An agent with no matching
     `AgentPermission` grant — or one whose grant has expired — is
     refused (`agent_no_grant`). It never auto-executes.
   - **Ceiling ⇒ `needs-approval`.** A grant can make the verdict
     stricter (`deny`), but a grant that carries `auto-execute` is
     **capped to `needs-approval`** for a `dangerous` op. No grant can
     make a credential move auto-execute.

   In short: no grant ⇒ refused; a `deny` grant ⇒ denied; an
   `auto-execute` grant ⇒ still waits for approval. A credential move
   never runs without a human in the loop.

3. **Mandatory approval-queue gating (four-eyes).** A change-class
   dispatch parks at `status=awaiting_approval`
   ([`dispatcher.py`](../../backend/src/meho_backplane/operations/dispatcher.py))
   and the handler never runs until a human approves through the queue
   (`POST /api/v1/approvals/{id}/decide`,
   [`api/v1/approvals.py`](../../backend/src/meho_backplane/api/v1/approvals.py)).
   The CLI surfaces `awaiting_approval` verbatim (rendered, **exit 0** —
   parked is not failed) rather than treating it as an error
   ([`move.go`](../../cli/internal/cmd/secret/move.go),
   `renderMoveResult`). Approving through the queue **executes** the
   move; the operator does not re-dispatch.

4. **Time-boxed grant + approval `expires_at`.** The scope is the
   existing
   [`AgentPermission`](../../backend/src/meho_backplane/db/models/grants.py)
   row — an `op_pattern` glob (e.g. `secret.*`), a `target_scope`, a
   `verdict`, and a bounded `expires_at` — **not** a bearer token an
   operator passes on the command line. An expired grant is excluded by
   the resolver, so the agent falls back to the default: the move waits
   for a person's approval. The pending
   approval request likewise carries an `expires_at`; a parked row swept
   to `EXPIRED` is no longer decidable (`/decide` → 409).

5. **`params_hash` tamper-evidence on the approved intent.** The approval
   request stores a `params_hash` — a keyed hash (HMAC-SHA256 with a
   server key) over the canonicalised params. The approver decides against the exact `{from, to, reason}`
   references that were submitted; a post-approval tamper of the params
   would not match the hash the approval was granted against.

6. **Ref-only `proposed_effect` + hash-only audit.** The approver sees
   the parsed `{kind, ref}` of source and sink plus the reason
   ([`move_preview.py`](../../backend/src/meho_backplane/connectors/secret/move_preview.py)).
   For a `vault-target` side the approver also sees the target the name
   points to (name and id) and its Vault role, and for the sink whether
   the secret exists. The approved run reads and writes only on the
   targets the approval showed. And the audit row carries the value-free params hash + the value-free
   return — so neither the approval surface nor the durable audit trail
   ever holds the value (§2).

### 3.3 Deferred — not built in this initiative (do **not** assume these ship)

These are deferred follow-ups (related deferred work tracks under G11.7
[#1397](https://github.com/evoila/meho/issues/1397)). The page names them
so a reader does not assume a capability that the shipped code does not
provide:

- **Grant token-minting (approval-as-capability).** The deferred
  "approval-as-capability" follow-up where the backplane **mints** a
  scoped bearer grant token an operator would pass to the CLI as a token
  flag. No task builds it. The shipped substrate is the stored
  `AgentPermission` verdict + the four-eyes
  `POST /api/v1/approvals/{id}/decide` path (§3.2) — **not** a passed-in
  grant-token flag. There is no token flag on `meho secret move`.
- **Diff-shaped approval.** Showing the approver a rendered structured
  diff of the proposed effect. Deferred. The shipped approval surfaces
  `proposed_effect` (the ref-only summary) + `params_hash`, not a
  rendered diff.
- **General secret storage** — the broker *moves* a value between two
  existing stores; it is not a store and does not retain anything.
- **Non-secret data movement** — the broker moves credential material
  only. Moving arbitrary non-secret data is a separate, deferred concern.
- **Vault ACL policy provisioning** for a write path — that belongs in
  the [`connector-vault-policy.md`](./connector-vault-policy.md)
  write-stanza family (§6), referenced here, not re-specified.

## 4. Worked examples

Same-kind move (Vault KV → Vault KV — promote a credential to a standby
path):

```bash
meho secret move \
  --from vault:secret/db/prod#password \
  --to   vault:secret/db/standby#password \
  --reason 'provision standby DB credential'
```

Cross-kind move (Vault KV → Keycloak user password — seed an operator
account from a Vault-held credential, proving the "≥2 kinds" surface):

```bash
meho secret move \
  --from vault:secret/identity/operator-a#password \
  --to   keycloak:kc/meho/operator-a#password \
  --reason 'seed operator-a Keycloak password from Vault'
```

Both park first:

```text
secret-broker-1.x secret.move — status=awaiting_approval (12ms)
  parked for human approval — approving it executes the operation; do not re-dispatch
  approval id: 3f8c… — inspect with: meho approvals show 3f8c…
```

Approving the parked request **executes** the move — the approve
endpoint re-hydrates the target and re-dispatches internally (see
`docs/codebase/approvals.md`; #1503 / #3548). Do **not** re-run the
command afterwards; that would create a second park / double execution.
On a successful approved execution the value-free confirmation is:

```text
secret-broker-1.x secret.move — status=moved (34ms)
  status:        moved
  value_fingerprint: 2c6136bb6fb27fb8f45b46fb566e9ce3501e838dc9199e11b761d6425367e35c
  length:        14
```

(The `value_fingerprint` is the keyed fingerprint of the moved bytes;
`length` is their byte count — here a 14-byte credential. An auditor can
confirm the value that landed at the sink matches the value read from the
source by comparing this fingerprint, without ever seeing the value.)

## 5. Move a target to another MEHO instance

A target has two parts, and each part moves in its own way:

1. **The target row** — name, host, port, product, `secret_ref` and the
   other settings. The row never holds the login itself, only
   `secret_ref`, the path to it. Write the targets to a file and load
   that file on the new instance with `meho targets import`
   ([`import.go`](../../cli/internal/cmd/targets/import.go)). Write the
   file by hand or from `meho targets list --json`. Since 0.45.0,
   `GET /api/v1/settings/export` also writes the targets of a tenant,
   with the policies and conventions, into one file that
   `POST /api/v1/settings/import` loads on the new instance; the command
   line has no verb for it yet.
2. **The login** — the value at `secret_ref` in the old instance's
   Vault. `secret.move` cannot do this: it only works inside one
   instance. Use the two handoff steps below. Nobody sees the value.

In this section, **A** is the instance that has the login now, and
**B** is the instance that gets it.

### 5.1 How the handoff works

- **On A, `secret.handoff.export`** reads the value and puts it into a
  one-time **handoff** in A's Vault (a Vault response-wrapping token).
  The handoff is not the value. It works **once**, and it expires after
  `ttl_seconds` (default one hour, at most one day). The value stays in
  A's Vault until the handoff is used.
- **On B, `secret.handoff.import`** uses the handoff once at A's Vault
  and writes the value into B's store. B reaches A's Vault through a
  target registered on B (product `vault`, host = A's Vault or OpenBao).
  B needs no other login for A's Vault: the handoff is the only key.
- Both steps are `dangerous` with `requires_approval: true`. Each one
  waits until a second person approves it on its own instance.
- Both results carry only the status, the value's keyed fingerprint
  (HMAC-SHA256 under a random key that lives only in the handoff) and
  its length (the export also carries the handoff). Each instance writes
  an audit record for its own step, and the **two records carry the same
  fingerprint**, so an auditor can match them.

### 5.2 Steps

1. **On B**, register a target that points at A's Vault, if there is
   none yet. For example: name `instance-a-vault`, product `vault`, host
   and port of A's Vault. Use `verify_tls` as for any target; a pinned
   CA (`tls_ca_pin`) is not supported for this step yet.
2. **On A**, run the export. Use the target's `secret_ref` as the
   source:

   ```text
   call_operation(connector_id="secret-broker-1.x",
                  op_id="secret.handoff.export",
                  params={"from": "vault:tenants/<tenant-a>/targets/db#password",
                          "ttl_seconds": 3600,
                          "reason": "move target db to instance B"})
   ```

   A second person on A approves it. The result is
   `{status: "exported", value_fingerprint, length, handoff_token,
   handoff_ttl_seconds}`.
3. **On B**, run the import before the handoff expires. Set
   `expect_fingerprint` to the export's `value_fingerprint` (both
   instances must run a MEHO version that answers it; with an older
   instance on A, leave it out):

   ```text
   call_operation(connector_id="secret-broker-1.x",
                  op_id="secret.handoff.import",
                  params={"handoff_token": "<handoff_token from step 2>",
                          "store": "instance-a-vault",
                          "to": "vault:tenants/<tenant-b>/targets/db#password",
                          "expect_fingerprint": "<value_fingerprint from step 2>",
                          "reason": "move target db from instance A"})
   ```

   A second person on B approves it. The result is
   `{status: "imported", value_fingerprint, length}`. Check that
   `value_fingerprint` is the same as in step 2.
4. **On B**, import the target row (`meho targets import`) with
   `secret_ref` set to the sink path from step 3.

### 5.3 Rules that still hold

- **The value is never shown.** It is not in the params, the results, a
  log event, a broadcast or an audit record, on either instance.
- **Tenant checks on both sides.** On A, a `vault:` source must be
  inside the operator's tenant path. On B, a `vault:` sink must be
  inside B's tenant path. B checks the sink **before** it uses the
  handoff, so a wrong sink path does not use it up.
- **The handoff is handled as a credential.** The export is pinned
  `credential_mint` and the import `credential_write`, so the handoff
  stays off the activity feed. While the import waits for approval, its
  params are stored encrypted, and the approver sees only the store
  target, the sink and `expect_fingerprint`, never the handoff.

### 5.4 When it fails

Every error names the store, the Vault path
(`sys/wrapping/wrap` on A, `sys/wrapping/unwrap` on B) and the next
step, never the value. Both steps send a secret, so the error result
hides the raised message; read the details in `extras.remediation`.

| What you see | What it means | What to do |
|---|---|---|
| could not reach the store | wrong address, network or TLS problem | on A: check A's own store, then export again; on B: fix the store target on B, then import again with the same handoff |
| the store's address is not dialed | the store target points at, or now resolves to, an address MEHO does not dial (not a public address); nothing was sent | fix the store target's host, or add the address to the allowlist if it is trusted |
| the store answered with a redirect | B does not follow redirects | register the store target with the address the store itself listens on |
| the store refused the login or the call | the operator's Vault login or policy does not allow the call | fix the Vault role or policy |
| the source or sink is outside this operator's tenant path | the `from` or `to` path is not under the operator's tenant; nothing was read or sent | use a path under the tenant, then run the step again |
| the source could not be read | the `from` path or field does not exist | check the path and the field name, then export again |
| the store did not accept the handoff | the handoff was already used, expired, or was made by another store | run the export on A again |
| the fingerprint does not match `expect_fingerprint` | the value is not the one the export reported, or an older MEHO made the handoff | nothing was written; find out why, then export again |
| the handoff was used, but writing failed | the sink write on B failed after the handoff was used | fix the sink, then export again |

If an import says the handoff was **already used** and you did not use
it, someone else did. Treat the login as exposed and change it.

## References

- Engineering companion (mechanism, control flow, synthetic identity):
  [`docs/codebase/connectors-secret-broker.md`](../codebase/connectors-secret-broker.md)
- Adapter protocol + `SecretMaterial` + ref parser + registry:
  [`backend/src/meho_backplane/connectors/secret/endpoints.py`](../../backend/src/meho_backplane/connectors/secret/endpoints.py)
- `secret.move` op + handler + schemas + synthetic identity:
  [`backend/src/meho_backplane/connectors/secret/ops.py`](../../backend/src/meho_backplane/connectors/secret/ops.py)
- Vault KV adapter (source+sink, `<path>#<field>`):
  [`backend/src/meho_backplane/connectors/secret/vault_endpoint.py`](../../backend/src/meho_backplane/connectors/secret/vault_endpoint.py)
- Keycloak sink (write-only, `<target>/<realm>/<user>#password`):
  [`backend/src/meho_backplane/connectors/keycloak/secret_endpoint.py`](../../backend/src/meho_backplane/connectors/keycloak/secret_endpoint.py)
- Handoff steps that move a secret to another MEHO instance (§5):
  [`backend/src/meho_backplane/connectors/secret/handoff.py`](../../backend/src/meho_backplane/connectors/secret/handoff.py),
  [`handoff_ops.py`](../../backend/src/meho_backplane/connectors/secret/handoff_ops.py),
  [`handoff_preview.py`](../../backend/src/meho_backplane/connectors/secret/handoff_preview.py)
- Ref-only park-time `proposed_effect`:
  [`backend/src/meho_backplane/connectors/secret/move_preview.py`](../../backend/src/meho_backplane/connectors/secret/move_preview.py)
- CLI verb (references-not-values, `awaiting_approval` rendering):
  [`cli/internal/cmd/secret/secret.go`](../../cli/internal/cmd/secret/secret.go),
  [`cli/internal/cmd/secret/move.go`](../../cli/internal/cmd/secret/move.go)
- Operator-context Vault client (per-operator RBAC):
  [`backend/src/meho_backplane/auth/vault.py`](../../backend/src/meho_backplane/auth/vault.py)
- "No secret in logs" discipline the adapters mirror:
  [`backend/src/meho_backplane/connectors/_shared/vault_creds.py`](../../backend/src/meho_backplane/connectors/_shared/vault_creds.py)
- Operator identity (`raw_jwt` `repr=False`):
  [`backend/src/meho_backplane/auth/operator.py`](../../backend/src/meho_backplane/auth/operator.py)
- `dangerous` safety rule (an agent's call waits for a person's approval; no grant can let it run on its own):
  [`backend/src/meho_backplane/auth/permissions.py`](../../backend/src/meho_backplane/auth/permissions.py)
- Dispatch policy gate + audit + redaction (why the value would otherwise
  land in an audit row):
  [`backend/src/meho_backplane/operations/dispatcher.py`](../../backend/src/meho_backplane/operations/dispatcher.py)
- Approval decide route:
  [`backend/src/meho_backplane/api/v1/approvals.py`](../../backend/src/meho_backplane/api/v1/approvals.py)
- Broadcast op classification (`secret.move` → `other`):
  [`backend/src/meho_backplane/broadcast/events.py`](../../backend/src/meho_backplane/broadcast/events.py)
- Per-target Vault policy (read §2, write §6, blast-radius §5):
  [`connector-vault-policy.md`](./connector-vault-policy.md)
- Initiative [#581](https://github.com/evoila/meho/issues/581) (G0.22
  Secret broker), Goal [#221](https://github.com/evoila/meho/issues/221);
  deferred follow-ups under
  [#1397](https://github.com/evoila/meho/issues/1397).
