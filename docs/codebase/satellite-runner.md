# Satellite runner — headless push-only deploy mode (Initiative #2415)

## Overview

The **satellite runner** is a second deploy mode of the one backplane
codebase. The central instance runs the FastAPI app
(`uvicorn meho_backplane.main:app`); a runner runs
`python -m meho_backplane.runner` — the third execution mode of the
shared container image, alongside Serve and Migrate
(`backend/Dockerfile`).

A runner exists to give the backplane reach into networks its central pod
cannot dial: targets behind NAT, private control planes, ClusterIP-only
services. The path is one-directional — a runner inside the isolated
network dials the central instance outbound, never the reverse — so the
runner is **push-only**: it initiates every connection; the center is
passive.

A runner is a *dumb executor of centrally-authorized work*. It has **no**
local Postgres, Valkey, UI, MCP, or inbound listener. Each tick it polls
central for its assignment, executes the work items locally against the
same connector surface the central instance uses, and reports results
back. All authorization, approval, and audit stay central; the runner
never self-authorizes.

What a runner runs depends on the `safety_level` of the operation. There
are three outcomes:

- `safe` operations (reads) run. This is the default, and the only kind
  that can be in a recurring assignment.
- `caution` operations (low-risk writes) are screened by the write gate in
  the code: a person's approval, a signature from the central instance, and
  an allowlist entry at the center and on the runner. Nothing sends a
  `caution` item to a runner yet (not built yet), so none runs there.
- `dangerous` and `destructive` operations never run on a runner.

See "Satellite-mint tier ladder" below for the details.

This package (`backend/src/meho_backplane/runner/`, #2497) is the runner
**chassis**: entrypoint, settings, tick loop, poll/report client,
on-disk retry spool, and work-item executor. The central endpoints the
client polls are `GET /api/v1/checks/assignment` and
`POST /api/v1/checks/results`. The long-poll command plane is
`GET /api/v1/gateway/{runner}/next` and
`POST /api/v1/gateway/{runner}/result`.

## Key types

- **`runner.wire`** — the pydantic models shared verbatim with the
  central endpoints (#2499 imports these; it may widen them here, and
  must not fork a parallel copy — one codebase, one schema). Their
  version is `SCHEMA_VERSION` (the wire version); see "Wire version
  check" below for how both sides use it, and "Connector package set
  check" for the package set digest:
  - `RunnerAssignment` — `assignment_version` (an opaque content digest
    the runner uses only as a cache key; the digest contract is #2499's)
    plus `items`.
  - `RunnerWorkItem` — one authorized op: `check_ref`, `op_id`,
    `(product, version, impl_id)`, `handler_ref`, `params`,
    `safety_level`, a `RunnerPrincipal`, an optional
    `ResolvedTargetDescriptor`, and `package_set` (the connector package
    set digest the item needs; `None` for an op built into MEHO).
  - `ResolvedTargetDescriptor` — the centrally-resolved target
    attributes a connector handler duck-reads (the runner has no local
    target table). v1 carries `name` / `product` / `version` /
    `fingerprint` / `extras` / `preferred_impl_id`; #2499 widens it with
    the connection-routing set (host/port/secret_ref/TLS). #3879 adds
    `updated_at`, and #6504 adds `connection_changed_at` (the time a
    person last changed the connection). The executor drops the login
    it keeps for the target when `connection_changed_at`, or the
    connector class that serves the target, differs from what it saw
    last, so a changed secret or host is used on the next run and not
    only after the kept login expires. It uses `updated_at` only when
    the gateway sends no `connection_changed_at` (an older gateway). A
    probe moves `updated_at` but does not drop the login. See
    [targets.md](targets.md).
  - `RunnerResult` / `RunnerResultBatch` — each result carries a
    runner-generated `result_uid` (uuid4) so central ingest can
    deduplicate spool re-posts idempotently. `status` is a runner-level
    tri-state: `ok` (handler ran, returned a payload), `refused` (runner
    declined), `error` (handler raised).
- **`RunnerSettings`** (`runner.settings`) — the `MEHO_RUNNER_*` config,
  a separate model from the chassis `Settings` (which hard-requires
  Keycloak + `DATABASE_URL` env a runner does not have). Resolved once
  via `get_runner_settings()`; a missing/malformed required var raises
  `RunnerConfigError` naming the variable.
- **`RunnerClient`** (`runner.client`) — an `httpx.AsyncClient` wrapper
  for the two calls (`fetch_assignment`, `post_results`). Every request
  carries the wire version in the `X-MEHO-Runner-Wire-Version` header
  and the connector package set digest in the `X-MEHO-Runner-Package-Set`
  header.
  Both calls raise `RunnerClientError` on any transport or non-success
  status, and its subclass `RunnerWireVersionMismatchError` when central
  refuses the wire version; a `304` fetch returns the
  `ASSIGNMENT_UNCHANGED` sentinel.
- **`ResultSpool`** (`runner.spool`) — a directory of un-posted result
  batches, one atomic JSON file per batch, drained oldest-first, bounded
  by `spool_max_files`.
- **`execute_work_item`** (`runner.executor`) — resolves and invokes one
  work item's handler locally.

## Control flow

`python -m meho_backplane.runner` → `runner/__main__.py::main()`:

1. `run_runner()` calls `configure_logging()`, then
   `get_runner_settings()` (a `RunnerConfigError` here propagates to
   `main`, which prints it to stderr and exits 1), then
   `_eager_import_connectors()` (DB-free — imports every connector
   subpackage so registrations land in the in-memory registry), then
   `asyncio.run(_async_main(settings))`.
2. `_async_main` starts the tick loop as a task and wires SIGTERM/SIGINT
   to cancel it. On signal, the task is cancelled, the loop unwinds
   (closing the httpx client via its async context manager), and the
   process exits 0.
3. The tick loop (`_run_loop`) is **sweep-then-sleep** — moulded on the
   in-process interval-tick sweepers (`topology/scheduler.py`,
   `memory/expiry.py`), **not** the DB-session-bound scheduler trigger
   loop. A fresh runner sweeps immediately rather than sleeping a full
   cadence first. Each tick's body is fully guarded: an unexpected error
   logs and waits for the next cadence; `CancelledError` propagates.

Each tick (`run_one_tick`):

1. **Drain the spool** oldest-first, stopping at the first re-post
   failure (a still-down uplink must not spin).
2. **Fetch the assignment**, echoing the cached `assignment_version` as
   `known_version`. A `304` or a fetch failure keeps the cached
   assignment — the runner keeps executing the last assignment while the
   uplink is down.
3. **Execute** each work item through `execute_work_item`.
4. **Post** the result batch; on POST failure, write it to the spool.
   When step 1 left a saved batch unsent, the new batch goes into the
   spool behind it and is not posted this tick. MEHO keeps only the newest
   reading of a check, so it gets the results of a check in the order the
   runner made them.

A wire version refusal on any of these calls is different from a down
uplink: the runner logs `runner_wire_version_mismatch` with both versions,
drops the cached assignment, and ends the tick. So no cached work runs on
a later tick while central refuses this runner, even when that later fetch
fails for another reason. Results not yet sent stay in the spool: a refused
re-post leaves its file in place, and a refused fresh batch is spooled
before the tick ends.

`execute_work_item` is fail-closed defence in depth (the real
authorization boundary is central minting, #2500):

1. Refuse an item whose `package_set` differs from the runner's own
   connector package set digest (see "Connector package set check"
   below). The refusal names both digests.
2. Classify the item's `safety_level` against the shared satellite-mint
   tier ladder (see below). A `SAFE`-tier item goes on. An `EXCLUDED`
   (`dangerous`/`destructive`) item is refused outright. A `remote-write`
   (`caution`) item goes on only if the signature check and the allowlist
   re-check at the edge both pass, and is refused otherwise.
3. Refuse any `handler_ref` not lexically under
   `meho_backplane.connectors.` — checked **before** import (import has
   module-load side effects) and re-checked on the resolved callable's
   `__module__`.
4. Resolve the handler via `import_handler` (dotted-path import + getattr
   walk, no DB). Rebind a bound-method handler against its connector
   instance via `is_unbound_method` + `get_or_create_connector_instance`
   (the dispatcher's own rebinding steps, minus the DB descriptor lookup;
   the connector class comes from the in-memory registry keyed on the
   payload's `(product, version, impl_id)`). Module-level handlers such
   as `net.*` need no rebinding.
5. Reconstruct the acting `Operator` from the principal context with an
   empty `raw_jwt` (no bearer token for the acting principal exists on
   the runner; the op was authorized centrally). Build the duck-typed
   target from the descriptor (`None` for targetless ops).
6. Invoke `handler(operator, target, params)`. A handler exception
   becomes a structured `error` result — a failed check is a result,
   never a crashed tick.

## Satellite-mint tier ladder — the write path (#3188)

The read path refuses any non-`safe` op at three independent layers. The
write path (Initiative #2901, decision
`docs/decisions/satellite-write-path.md`) generalises that binary safe-wall
into a **tier ladder** without widening what `safe` means. The ladder is a
runtime classification of the existing `safe < caution < dangerous <
destructive` `safety_level` enum (#3196) — **not** a new `safety_level`
value, so it needs no migration:

| `safety_level` | Satellite tier | Mint outcome |
|---|---|---|
| `safe` | `SAFE` | mints on `AUTO_EXECUTE` — the read path; the command is signed like every command, so no signing key → `SIGNING_UNAVAILABLE` |
| `caution` | `REMOTE_WRITE` | mints **only** through the composed write-path gate: a committed approval, the central signing key and a matching allowlist entry must all be in place, or the mint is refused |
| `dangerous`, `destructive` (or unknown) | `EXCLUDED` | **never** minted to a satellite |

One exception: a `safe` operation that its connector marks as a safe write
(`declare_safe_writes` / `is_safe_write` in `meho_backplane.op_classes`, for example the GitHub
ticket writes that need no approval,
[`docs/decisions/2026-11-02-github-ticket-writes-are-safe.md`](../decisions/2026-11-02-github-ticket-writes-are-safe.md))
is `EXCLUDED`, never the read path. So `classify_satellite_tier` takes the
`op_id` as well as the `safety_level`. `meho_backplane.op_classes` imports
nothing from MEHO, and the runner imports every connector at start, so the
edge knows the declarations too.

The single source of truth is `runner/satellite_tier.py`
(`classify_satellite_tier` + the `evaluate_remote_write_gate` seam). It
lives beside `runner/wire.py` — the other central+edge shared contract — and
imports only the standard library and `meho_backplane.op_classes` (which
imports nothing from MEHO), so classifying a tier on the **DB-free**
runner never pulls the central stack.

**The three-layer mirror.** All three fail-closed layers classify against
that one ladder (defence in depth — no single layer alone can punch a write
through):

- **Central mint** — `mint_gateway_command`
  (`operations/gateway_commands.py`): `EXCLUDED` → `MintRefusalCode.OP_NOT_SAFE`
  (the code #3225's conformance test asserts for `vmware.composite.vm.destroy`);
  `REMOTE_WRITE` → the composed gate, refused with
  `MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED` until it is provisioned;
  `SAFE` → the unchanged policy gate. All checked **before** the policy gate,
  so a refused op is never parked.
- **Assignment materialiser** — `_is_runnable_safe` /
  `_validate_authored_item` (`gateway/assignment_service.py`): only `SAFE`-tier
  ops are authorable into (and materialised from) the recurring assignment;
  `remote-write` work rides the one-shot capability-mint path, not this
  document. An operator sets a runner's assignment with
  `PUT /api/v1/checks/assignment/{runner}` (`api/v1/checks.py`), which
  needs a person with the `tenant_admin` role (a service, agent or runner
  login gets 403 `human_principal_required`); a non-`safe` item gets 422
  `assignment_op_not_safe` and nothing is stored.
- **Edge executor** — `_screen_item` (`runner/executor.py`): re-screens the
  delivered item independently, refusing `EXCLUDED` outright and any item
  whose principal is in another tenant than its target, verifying the
  signature of every gateway command (mechanism 1, below), and re-checking a
  `REMOTE_WRITE` item
  through the per-runner allowlist gate against the runner's **own**
  provisioning config (mechanism 2's "checked at mint *and* re-checked at the
  edge", below).

### Mechanism 1 — signed work items + approval-bound minting (#3189)

The caution (`remote-write`) tier is authorised by a **composition** of
mechanisms; #3189 lands the first: a real Ed25519 signature over the canonical
work item, plus approval-bound minting.

- **Approval-bound minting.** `mint_gateway_command` routes a `REMOTE_WRITE`
  op to `_mint_remote_write`, which mints **only** against a committed,
  un-consumed `ApprovalRequest` for the identical `(op, target, params_hash)`
  (`find_remote_write_approval` / `consume_remote_write_approval` in
  `operations/approval_queue.py`). The human approval decision **is** the
  authorization, so the live policy gate is bypassed for this tier — the exact
  mould of `approve_request`'s `_approved=True` re-dispatch. The binding is
  **param-bound** (the `params_hash` predicate is the #1503 / #3197 swap
  defence) and **single-use** (the approval's one-way `resumed_at` latch,
  claimed in the mint session so it is consumed iff the mint commits). No
  approval → `MintRefusalCode.REMOTE_WRITE_GATE_UNSATISFIED`.
  The mint uses an approval only when the caller is the login that asked, the
  approval matches the connector, and it is not past its own `expires_at`
  (never later than the clean-up job's limit); it also refuses while the asker
  is blocked (`asker_blocked`) or the block list cannot be read
  (`asker_block_unreadable`). The mint audit row names the asker, the caller
  and the approval. Every refused mint of a remote-write operation (also for
  invalid params, a broken stored schema or a revoked runner) writes one
  audit row in the same tenant: event class `policy_decision`, path
  `gateway.command.mint`, status 403, the session id of the call, and in the
  payload the caller, the approval request id the caller sent, the runner,
  the operation and the refusal code, and no params. The mint commits this
  row itself, in its own session, so it stays stored when the caller rolls
  back, and `MintResult.refusal_audit_id` names a stored row. When that write
  fails, MEHO logs it and the mint still refuses with the same code, with no
  `refusal_audit_id`. The row of a successful mint stays in the caller's
  transaction. No command row is written and the approval stays unused.
  The refusals of other operations (unknown operation, an operation not
  allowed for a runner, a read refused by policy) write a log line only.
- **Signed capability.** On every mint the centre signs the canonical
  payload (`SignedWorkItem`, version 3: `op_id` + `params_hash` +
  `safety_level` + `handler_ref` + `target_scope` + `target_connection` +
  the principal's tenant, subject, role and kind + `command_id` +
  `runner_id` + `expires_at`) with its Ed25519 **signing (private) key** and stamps the base64 signature on the
  `gateway_command` row (`signature` column, migration `0092`). This
  reverses #2500 for gateway commands: it is the offline integrity +
  freshness + target-scope check against transit tampering (T2) and the
  non-repudiation anchor the effect audit references. A `safe` command is
  signed too. The runner cannot tell a read from a write by itself (it has
  no database, and generic operations are known only there), so it never
  trusts the item's own `safety_level`: a write relabelled `safe` fails the
  signature, and an unsigned command is refused. Asymmetric on
  purpose (`runner/work_item_signing.py`, stdlib + `cryptography` only, no DB
  import): the runner holds only the **verification (public) key**, provisioned
  at enrollment, so a compromised runner cannot forge a capability. No signing
  key → `MintRefusalCode.REMOTE_WRITE_SIGNING_UNAVAILABLE` for a write and
  `MintRefusalCode.SIGNING_UNAVAILABLE` for a `safe` command (fail-closed). The
  DB consume latch (`consume_command`) is **retained unchanged** for
  at-most-once acceptance — the signature does not replace central state.
  The signed `params_hash` is the work-item digest `params_digest`, a plain
  SHA-256 of the params: the runner computes it again and holds no server
  key. The approval lookup, the mint audit row and the effect audit rows use
  the keyed hashes instead (see the params hash section in
  `docs/codebase/approvals.md`).
- **Edge verification.** `_verify_signature` (`runner/executor.py`) runs for
  every item delivered with a command id, at every tier. It
  reconstructs the canonical payload from the delivered item, verifies the
  signature with the provisioned public key (integrity + target-scope), then
  refuses a stale item on the separate `expires_at` freshness check. An
  unsigned, tampered, out-of-scope, expired, or unverifiable-key item all fail
  closed **before** any handler import.
- **What the signature binds.** `handler_ref` is the descriptor's
  handler (empty when it has none; the runner refuses such an item anyway).
  `target_connection` is `target_connection_digest`: a SHA-256 over the target
  id, tenant, host, port, fqdn, `secret_ref`, `auth_model`, the TLS settings,
  `secret_field_map` and `extras`. Both ends read the descriptor through
  `ResolvedTargetDescriptor` first, so defaults and types agree. The mint
  refuses (`REMOTE_WRITE_SIGNING_UNAVAILABLE`, or `SIGNING_UNAVAILABLE` for a
  `safe` command) before the approval is used
  when the runner cannot read the descriptor, when its `id` is not the
  approved target, when its `tenant_id` is not the asker's tenant, or when
  only one of target and descriptor is given.
  The principal is the login that minted the command (for a write, the asker
  the approval names); the handler runs as it, so a changed tenant, subject,
  role or kind fails the signature. Every item whose principal is in another
  tenant than its target is refused, on both paths.
  `command_id` is the new `gateway_command` row id and `runner_id` the runner
  name the command is minted for. At the edge both come from outside the item:
  `execute_command_once(command_id, item, store, runner_id=...)` passes the id
  the item was delivered under and the runner's own name. A remote-write item
  without them (for example through the plain `execute_work_item(item)` path)
  is refused. Replay: the same command id a second time is answered from the
  record-before-run store and runs nothing; the same item under a new command
  id, or on another runner, fails the signature. Without a command id only a
  `safe` item runs: that is the recurring assignment, which the materialiser
  builds from `safe` operations only and the runner fetches over its own
  logged-in connection; it is not signed. The long-poll envelope
  (`GatewayCommandEnvelope`) does not carry `handler_ref`, the principal's
  role and kind, or the signature yet, because no runner loop reads `/next`
  yet; the loop that does must ship them.

### Mechanism 2 — per-runner capability allowlist (#3190)

The allowlist **is** the definition of a runner's write blast radius (design
§3, threats T1/T8): a `remote-write` op mints (and executes) **only** when its
op-class + target is on the runner's allowlist. Composed with #3189 so the tier
is satisfiable only when **both** halves pass — the approval binding **and** the
allowlist — and fail-closed when either is absent.

- **Storage — `runner_write_allowlist` (migration `0095`).** One row per
  granted `(op_pattern, target_scope)` capability, hung off the runner principal
  (`runner_principal_id` FK). `op_pattern` is an `fnmatch` glob over `op_id`
  (an exact op-class for a minimal Stage-1 allowlist, or a `*` prefix);
  `target_scope` is a cap — `*` (any target in the tenant) or a concrete
  `str(target.id)`. `created_by_sub` records the granting human.
- **Not at birth (T7).** Enrollment (`RunnerPrincipalService.register`) writes
  **no** rows here: programmatic enrollment can never grant write capability at
  birth. A capability requires the **separate human step**
  `RunnerWriteAllowlistService.grant`, reachable only over the operator-gated
  route `POST /api/v1/runner-principals/{name}/write-allowlist` (`tenant_admin`).
  Only a person may call it: a service or agent login gets 403
  `human_principal_required`, and with `APPROVAL_PRESENCE_TOUCH=required` the
  answer is 401 `touch_required`, as for a standing grant. Revoking a runner
  (`DELETE /api/v1/runner-principals/{name}/revoke`) is person-only too.
  A runner's own read-only, route-caged token cannot reach that path, so a
  runner cannot self-widen its allowlist. Read back with the `GET` sibling.
- **Shared matcher (single source of truth).**
  `evaluate_remote_write_gate(op_id, allowlist, target_scope)`
  (`runner/satellite_tier.py`, stdlib-only, DB-free) is the one matcher both
  layers run against a `RemoteWriteAllowEntry` sequence — the same
  defence-in-depth mould `classify_satellite_tier` uses.
- **At the mint** — `_mint_remote_write` reads the runner's rows
  (`load_runner_allowlist`) and ANDs the gate with the approval binding; an
  op-class/target off the allowlist (or no allowlist at all) →
  `MintRefusalCode.REMOTE_WRITE_NOT_ALLOWLISTED`, before the single-use latch
  (a refusal writes one audit row, no command row, and uses up no approval).
- **At the edge** — `_screen_item` re-runs the same matcher against the
  runner's **own** provisioning-config mirror (`satellite_write_allowlist`,
  parsed by `parse_runner_allowlist`), never the mint's and never a field on
  the work item. So an item allowlisted centrally is still refused if the edge
  config disagrees — defence in depth, fail-closed when unprovisioned.

The **assignment materialiser** needs no third mirror here: only `SAFE`-tier ops
are ever materialised into recurring assignments (`_is_runnable_safe`), and
`remote-write` work rides the one-shot capability-mint path exclusively, so it
never reaches that layer.

The central MEHO reads its signing key from `SATELLITE_WRITE_SIGNING_KEY`.
The runner reads the verification key from `SATELLITE_WRITE_VERIFY_KEY`
and its own allowlist from `SATELLITE_WRITE_ALLOWLIST` (`settings.py`).
When either is unset, every remote-write item is refused.

Credential brokering (#3191) and revocation hardening (#3192) are the remaining
sibling mechanisms.

**Composition with #3183.** The destructive tier is `EXCLUDED` by this ladder
everywhere, so delete-shaped work stays central-or-break-glass and never
rides a runner — the satellite write-path decision's "delete-shaped
operations never minted to a satellite," dovetailing with #3196's default
gate exclusions.

### Revocation hardening for write-capable runners (#3192, the Stage-3 gate)

The read path's revocation is deliberately **coarse**: `assert_runner_scope`
does **not** consult `revoked` (`auth/runner_guard.py`); a revoked runner is
stopped by Keycloak `enabled=false` (blocks new token grants) + a short
access-token TTL + the #2501 dead-man switch, so revocation latency ≈ token
TTL. Fine for a read (a stale read at a silent edge changes nothing). For an
already-minted **write**, that latency is the T8 gap: a revoked-but-not-yet-
expired runner could still execute the mutation (blast radius = allowlist ×
credential lifetime × **revocation latency**). The decision
(`docs/decisions/satellite-write-path.md`, recommendation 3) answers this
with **TTL + dead-man initially, and a per-mint revocation check as the
Stage-3 gate** — so the write tier does not reach steady state without it.

The revocation check is a **separate central gate** from the composed
`evaluate_remote_write_gate` (which composes the four mechanisms; #3189 wires
it): revocation is its own Stage-3 term, enforced live off the runner
principal's `revoked` column, **scoped to the `remote-write` tier only** so
the read path's coarse kill switch is untouched.

- **No new mint to a revoked runner** — `mint_gateway_command`
  (`operations/gateway_commands.py`): in the `REMOTE_WRITE` branch, a DB read
  of `runner_principal.revoked` (`_runner_is_revoked`) refuses with
  `MintRefusalCode.RUNNER_REVOKED` **before** the composed gate, so a revoked
  runner reads the specific refusal and no command row is written. A `safe`
  mint never reaches this branch.
- **No delivery of an already-minted write** (the materialisation half) —
  `claim_next_command` (`gateway/queue.py`): the poll route reads the live
  `revoked` flag off the scope-gate row (once per poll) and threads
  `runner_revoked` into the claim, which narrows to `safety_level NOT IN
  REMOTE_WRITE_SAFETY_LEVELS`. So a `remote-write` command minted *before*
  revocation is never handed to the runner post-revocation (it stays
  `pending` and expires under its capability TTL), while a queued `safe`
  command still delivers. This needs the op's `safety_level` denormalised
  onto the command row at mint (migration `0091`) — the same "bind at mint,
  check at delivery without a re-lookup" discipline as `params_hash` /
  `expires_at`.
- **At the edge** — `_screen_item` (`runner/executor.py`): the DB-free edge
  cannot itself read `revoked`, but it already fail-closes on **every**
  `remote-write` item through the unprovisioned composed gate
  (`test_remote_write_op_is_refused_without_invocation`), so an
  already-delivered write in a revoked runner's spool still refuses at
  execution today. The residual in-flight window composes with the #3191
  credential seam (`screen_remote_write_credential` +
  `WrappedCredentialBackend`): the wrapped vendor credential is meant to be
  brokered only at the authorised mint — which this task blocks for a revoked runner — and
  is **single-use and TTL-bounded ≤ the capability expiry**, so a
  delivered-but-not-yet-executed write carries a short-lived one-shot secret,
  never a standing credential. Tying the wrapped-credential unwrap directly
  to live revocation state, if ever needed, is #3191's concern; this task
  owns only the mint + delivery gate and the audit trail.
- **Observable / auditable** (mechanism 4) — `RunnerPrincipalService.revoke`
  (`auth/runner_principals.py`) writes an internal audit row
  (`method='INTERNAL'`, `path='runner.principal.revoked'`) on the central
  clock, the tamper-evident trail that a runner's write capability was
  withdrawn — distinct from the liveness `gateway.runner.stale` dead-man flip.

**Residual (bounded, not eliminated).** A command already flipped
`delivered` before revocation is off-net and cannot be recalled centrally;
that window is bounded by the capability TTL (default 5 min) plus the #3191
credential seam and the un-reported-mint security alarm (a sibling seam).

**Stage-3 promotion criterion.** A `remote-write` domain does **not** advance
to Stage 3 (standing capability within-allowlist) until this per-mint +
per-delivery revocation check is in force — the write tier does not reach
steady state on TTL + dead-man alone.

## Per-work-item wrapped-credential brokering — the write path (#3191)

A `remote-write` op mutates a vendor estate, so it needs a **vendor
credential** at the edge — but the read path's credential resolution stumbles
on the runner: `load_basic_credentials` resolves a target's `secret_ref`
through `vault_client_for_operator`, which needs `operator.raw_jwt`, and the
runner reconstructs its acting operator with an **empty** `raw_jwt` (the
empty-JWT gap, decision §1.4). Handing the runner a **standing broad** vendor
credential instead is the write path's worst case (threat T3): a compromised
fenced host would hold broad estate-mutation power for the credential's whole
life.

Mechanism 3 (`connectors/_shared/wrapped_creds.py`) resolves both without a
standing credential and without the operator JWT:

- **Centre broker** (`broker_wrapped_credential`) — at the authorised
  remote-write mint (where the operator *is* present with a real JWT), the
  centre reads **one** target's secret and Vault-**response-wraps** that single
  payload with a TTL bounded so the credential never outlives the capability
  (`credential TTL ≤ expires_at`). It returns only a `wrapped:<token>`
  reference; the credential value never leaves the centre. The brokered
  reference is meant to be set as the runner-bound target descriptor's
  `secret_ref` at mint. The remote-write mint does not call the broker yet
  (`operations/gateway_commands.py` does not import `wrapped_creds`), so a
  remote-write item with no `wrapped:` reference is refused at the edge
  (`screen_remote_write_credential`).
- **Runner unwrap backend** (`WrappedCredentialBackend`, registered under kind
  `wrapped` on the shared credential seam) — the disk-spooled item carries only
  the single-use token as `secret_ref = wrapped:<token>`, honouring the
  no-durable-artifact rule (`wire.py`). At execution a connector handler's
  unchanged `load_basic_credentials` call dispatches to this backend, which
  dials Vault **outbound** (push-only preserved, #2877) and presents the
  **wrapping token itself** to the unwrap endpoint — *not* the acting operator
  (its empty `raw_jwt` is ignored). Vault consumes the token on the first
  unwrap, so single-use is enforced by Vault: a replay or spool redelivery
  unwraps a second time and Vault refuses.
- **Seam, not a fork.** `wrapped_creds` registers alongside `vault` / `gsm`
  (`_shared/__init__.py`, mould: `gsm_creds`) and reuses `load_vault_secret_data`
  for the centre-side read. Resolving an explicit-scheme ref (the `wrapped:`
  token) no longer consults the chassis `Settings` (`credential_backend.py::parse_credential_scheme`
  + the lazy default in `vault_creds._resolve_and_load`), so the **DB-free
  runner** — which cannot build `Settings` — resolves a wrapped credential.

**Fail-closed at the edge.** `screen_remote_write_credential` (composed after
the remote-write gate in `executor._screen_item`) refuses a `remote-write`
item whose target carries a standing/broad `secret_ref` (schemeless, `vault:`,
`gsm:`, …) or no target at all — only a single-use `wrapped:` credential may
ride the write tier, so a config that would grant a standing runner credential
fails closed. An expired or already-consumed token fails closed at unwrap.

**Runner env for the outbound unwrap.** `MEHO_RUNNER_VAULT_ADDR` (required for
the write tier — the runner needs an outbound Vault to unwrap against; unset
fails closed), plus optional `MEHO_RUNNER_VAULT_NAMESPACE` (Enterprise) and
`MEHO_RUNNER_VAULT_TIMEOUT_SECONDS` (default 10). Wrapped brokering is a Vault
feature; a Vault-free (`gsm`) deployment has no wrapped-brokering path yet.

## Store-and-forward effect audit + un-reported-mint alarm — mechanism 4 (#3193)

Mechanism 4 of the composed write-tier gate (decision
`docs/decisions/satellite-write-path.md`, design
`docs/research/2901-satellite-write-path.md` §3, threat T4) is the two
compensating controls for a **consciously-recorded exception to v0.1-spec §6**.

**Relationship to the §6 invariant (stated explicitly).** v0.1-spec §6 requires
that an operation does not return success unless its audit row commits
synchronously at the centre. For a satellite **write** that invariant *cannot*
hold for the **effect**: the executing side (a runner) has no Postgres and the
mutation is off-net, so there is no central transaction to commit the effect row
in before the mutation happens. §6 **still holds for the mint** — the capability
is minted only inside a synchronous central audit transaction
(`gateway.command.mint`, `operations/gateway_commands.py`). What §6 cannot cover
— the remote effect — is replaced by a *store-and-forward* record plus a
*detector for its absence*, not by pretending the effect was synchronously
audited. This is the recorded exception; the two mechanisms below make the edge's
silence and tampering **observable**, they do not make a lying edge honest (that
residual is bounded by the composition: allowlist × credential TTL).

**Store-and-forward tamper-evident effect audit** (`runner/effect_audit.py`,
DB-free — stdlib, pydantic and structlog, imported verbatim by the centre). For a
`remote-write` item the runner appends a **hash-chained** record **before** the
mutation (`intent`) and **after** it (`outcome`), keyed by a strictly-monotonic
per-runner `seq`; each record's `record_hash = sha256(prev_hash + canonical_body)`
folds in its predecessor's hash, and every record references the signed work
item's Ed25519 `signature` (#3189) as the non-repudiation anchor. The chain head
(`last_seq` / `last_hash`) persists on disk (`ResultSpool` mould) so a runner
restart continues the chain rather than rewinding `seq` — a rewind would read as
a gap. The executor brackets the mutation at the one seam that performs it:
`execute_work_item` records `intent` after screening passes and `outcome` after
the handler returns, only for a `REMOTE_WRITE` item with a chain provided (a
`safe` read records nothing). Records forward with the result report on
`POST /gateway/{runner}/result` (`GatewayResultBody.effect_records`), preserving
the push-only boundary (#2877).

**Central ingest + chain verification** (`gateway/effect_ingest.py`). The centre
ingests each record into `audit_log` (`method='GATEWAY'`,
`path='gateway.command.effect'`, `payload.provenance='store-and-forward'`) with
`parent_audit_id = gateway_command.mint_audit_id`, so the effect joins the
mint/result subtree the split lineage (#2500) already forms — **the existing
`gateway.command.mint` / `gateway.command.result` lineage is preserved, not
replaced.** Before writing anything it **verifies the chain** against the
persisted per-runner head (`runner_effect_chain`, migration `0094`): a `seq` that
is not `last_seq + 1` (a **gap** — a dropped/suppressed record), a `prev_hash`
that misses the accepted head (a **broken link**), a `record_hash` that does not
re-derive (a **tampered body**), or a record whose `runner_id` is not the
authenticated runner (a **cross-runner forge**) each raises
`EffectChainTamperError`. On a tamper the runner-facing endpoint rolls the whole
result submission back — a tampered report is **not** accepted, so the capability
stays unconsumed and the alarm below can still fire — and writes a durable
`gateway.command.effect.quarantine` **security** audit row. The keying
(`record.runner_id` bound to the token-authenticated runner) is why one runner
cannot extend another's chain. These checks use the record's plain values. The
`audit_log` row then stores keyed hashes in `params_hash`, `record_hash` and
`signature`: `params_hash` is the same audit hash the mint row carries
(computed from the command's stored params), or the keyed hash of the
runner's digest when no command matches. The plain `record_hash` stays in the
chain head for the next batch's checks.

**Un-reported-mint security alarm** (`gateway/unreported_mint.py`, the
`gateway/deadman.py` mould). A central-clock, advisory-lock-elected,
conditional-`UPDATE`-idempotent sweeper flags a minted `remote-write` capability
past `expires_at` still `consumed_at IS NULL` (`safety_level IN` the remote-write
set) — its effect was never reported (threat T4). Because the mint is audited
synchronously, the centre always knows a write capability was granted and detects
within the expiry window that its effect never came back. Each flip sets the
one-way `gateway_command.unreported_alarm_at` latch (migration `0094`) under a
`rowcount` gate and writes exactly one internal **security** audit row
(`path='gateway.command.unreported_mint'`, `payload.event_class='security'`).
This is a **security** monitor, deliberately **distinct** from the #2501 dead-man
switch's **liveness** flip (`gateway.runner.stale`): a runner can be perfectly
live and still execute-but-not-report one write — the exact gap the liveness
monitor cannot see. Gated on `GATEWAY_UNREPORTED_MINT_ENABLED` (default on),
cadence `GATEWAY_UNREPORTED_MINT_TICK_INTERVAL_SECONDS` (default 60), registered
in `main.lifespan` alongside the dead-man sweeper.

**Residual (bounded, not eliminated).** A fully compromised runner holds its own
genesis and can fabricate a *self-consistent* alternate chain. Tamper evidence
catches transit tampering and dropped records (chain gaps), **not** a lying edge;
that residual is bounded only by the composition (allowlist × credential TTL) and
by the un-reported-mint alarm, never by the effect record alone.

## Wire version check (#5020)

The runner is updated on its own schedule, so it can run another MEHO
version than the central instance. The wire version makes such a gap
visible instead of letting one side misread the other's messages.

- **What is sent.** The runner sends `runner.wire.SCHEMA_VERSION` on every
  call in the `X-MEHO-Runner-Wire-Version` request header.
- **What central checks.** All four runner-plane routes read and check
  the header through the `auth/runner_guard.py::runner_wire_version`
  dependency. It runs after the runner token check and **before** FastAPI
  validates the request body. This order matters: when the other wire
  version changed a required result field, the body would otherwise fail
  as an HTTP 422 that names no version, and the runner would never learn
  why. A missing header counts as version `1` (every runner built before
  the header existed). A value that is not a short whole number gets
  HTTP 400 `runner_wire_version_invalid`.
- **On a mismatch.** The dependency stores the version on the row of the
  token's own `runner_id` (`runner_principal.wire_version`) and answers
  HTTP 409. The text names both versions and the side to update, for
  example `runner_wire_version_mismatch: runner wire version 1, central
  MEHO needs 2: update the runner`. It does **not** stamp `last_seen_at`,
  so a runner that cannot do its work does not look alive and the dead-man
  switch flips its checks to unknown. On a match, `assert_runner_scope`
  stores the version together with the heartbeat.
- **On the runner.** `RunnerClient` turns that 409 into
  `RunnerWireVersionMismatchError` on every call. The tick loop logs it,
  drops the cached assignment and runs no work, whichever call was refused
  (see "Each tick" above); results not yet sent stay in the spool.
- **Where an operator sees it.** `runner_principal.wire_version` (migration
  `0118`) is the version the runner sent last. `GET
  /api/v1/runner-principals`, `meho runner-principal list` (column `WIRE`)
  and the `/ui/runners` page show it; the page marks a version that differs
  from central's.
- **Limit.** The check compares only the version number. The models still
  drop unknown fields without a message (the pydantic default), so any
  change a runner must not silently ignore needs a `SCHEMA_VERSION` bump.

## Connector package set check (#5038)

A MEHO image can carry connector packages (see
[connector-packages.md](connector-packages.md)). A runner may run another
image than the central MEHO, so it may lack the code of an operation the
central MEHO assigns to it. Before this check the runner only failed with a
vague `handler_unresolved`. Now both sides compare the **package set
digest** and say which digests differ.

- **The digest.** `runner/package_set.py::package_set_digest` is
  `sha256:` and the SHA-256 hex digest over the sorted
  `(name, version, wheel digest)` entries of the allowlist file. Folder
  names are left out; the wheel digest covers the files. The plain image
  has no allowlist file, so its digest is `EMPTY_PACKAGE_SET_DIGEST` (the
  digest of an empty list). `local_package_set()` reads the file once per
  process; the start-up folder check has already checked the same file.
- **What the runner sends.** `RunnerClient` sends its digest on every call
  in the `X-MEHO-Runner-Package-Set` header, next to the wire version.
- **What central stores.** The `auth/runner_guard.py::runner_package_set`
  dependency reads the header on all four runner-plane routes. A missing
  header counts as `EMPTY_PACKAGE_SET_DIGEST`: every runner built before
  the header existed ran an image without connector packages. A value in
  another shape gets HTTP 400 `runner_package_set_invalid`.
  `assert_runner_scope` stores the digest in
  `runner_principal.package_set_digest` (migration `0124`). The header
  never refuses a call by itself.
- **What central assigns.** `materialize_assignment` sets
  `RunnerWorkItem.package_set` to central's own digest when the item's
  `handler_ref` lies in a connector folder that a listed package installed.
  When the runner sent another digest, the item is left out of that
  runner's assignment. Central logs `assignment_item_dropped` with
  `reason=connector_package_set_mismatch`, the package name,
  `runner_package_set` and `central_package_set`. An op built into MEHO
  has `package_set = None` and runs on any runner.
- **What the runner checks.** `execute_work_item` refuses an item whose
  `package_set` differs from the runner's own digest, before any import.
  The result is `refused` with the text of `package_set_mismatch_message`,
  for example `connector_package_set_mismatch: the work item needs
  connector package set sha256:..., the runner has sha256:...: run the
  runner on an image with the same connector packages as the central
  MEHO`. The runner logs it as `runner_item_refused`. The connector-tree
  check on `handler_ref` stays.
- **Where an operator sees it.** `GET /api/v1/runner-principals`,
  `meho runner-principal list` (column `PACKAGES`, the start of the
  digest; `-o json` has all of it) and the `/ui/runners` page ("Connector
  packages" column) show the digest each runner sent last. The page marks
  a digest that differs from central's.
- **No wire version bump.** `package_set` is a new field that a runner
  must act on, but central only sets it for a runner that sent the same
  digest. An older runner sends no digest, which counts as no packages, so
  it never gets an item with the field set.
- **Strict on purpose.** The digest covers the whole set. A runner whose
  set differs from central's in any package gets no package work at all,
  also for a package both sides have.
- **Scope.** The check is on the recurring assignment path, the path that
  hands work items to the runner. The long-poll command envelope
  (`GatewayCommandEnvelope`) carries no `handler_ref`, so it has nothing
  to check.

## Dead-man switch + mandatory heartbeat (#2501)

A runner that dies, wedges, or loses its network path must not leave its
workloads silently reporting last-known-good forever. Two halves make
runner liveness observable and enforced, both on the **central clock** —
a runner's own clock is never consulted.

**Heartbeat (piggybacked, never a dedicated endpoint).** Every
authenticated runner-plane request stamps `runner_principal.last_seen_at
= now()` on the central clock. The stamp lives in the single choke-point
all four runner-plane endpoints pass through —
`auth/runner_guard.py::assert_runner_scope` (#2498's `GET
/gateway/{runner}/next` + `POST /gateway/{runner}/result`, #2499's `GET
/checks/assignment` + `POST /checks/results` all call it, and nothing
else does). It is keyed by the token's unforgeable `runner_id` claim and
reads no request field, so `last_seen_at` is never client-controlled
(the same discipline `web_session.last_seen_at` follows). There is
deliberately **no** `POST /gateway/{runner}/heartbeat`: a healthy idle
runner still issues at least one authenticated request per tick (its tick
loop fetches the assignment every `tick_interval_seconds` — #2499's `GET
/checks/assignment`, default 60 s — even with no work), so the idle work
cycle *is* the heartbeat. This is the #1501 lesson — a
dedicated heartbeat loop can stay alive while the work loops are wedged,
which is exactly the zombie state to avoid; stamping the real work
requests measures the liveness that matters.

**Central sweeper (`gateway/deadman.py`).** An in-process interval-tick
loop the FastAPI lifespan owns (mould: `memory/expiry.py`, **not** the
DB-bound scheduler trigger loop). Each tick takes a fixed non-blocking
advisory lock (reaper mould; no-op on SQLite), selects the
`runner_assignments` rows whose runner's `last_seen_at` is behind the
cutoff and whose `stale_at IS NULL`, flips each with a conditional
`UPDATE ... WHERE stale_at IS NULL`, and writes one internal audit row
per flip (`method='INTERNAL'`, `path='gateway.runner.stale'`, payload
`{runner, lapse_seconds}`). The `stale_at IS NULL` predicate + the
`rowcount` gate keep "exactly one audit row per flip" true even when the
advisory lock is a no-op or two replicas race, and make an immediate
second tick a natural no-op.

**Threshold.** `threshold_seconds = gateway_runner_stale_after_multiplier
× GATEWAY_LONGPOLL_MAX_WAIT_SECONDS` — the multiplier (default 3) times the
gateway queue's exported `GATEWAY_LONGPOLL_MAX_WAIT_SECONDS` (30 s), i.e. a
default 90 s. The number is never re-hardcoded here; it is imported from the
gateway queue package. What 90 s must clear is the runner's real idle
cadence: the satellite runner is a sweep-then-sleep interval-tick loop
(`runner/loop.py`) that fetches its assignment every `tick_interval_seconds`
(#2499, default 60 s) — an authenticated request that re-stamps
`last_seen_at` — even when idle. There is no long-poll client on the runner,
so the 30 s unit is a convenient multiplicand, not the runner cadence.
**Invariant:** keep `multiplier × GATEWAY_LONGPOLL_MAX_WAIT_SECONDS ≥ runner
tick_interval_seconds` (90 s ≥ 60 s) or a healthy idle runner false-trips.

**Recovery is data-driven, never sweeper-driven.** The sweeper only ever
*sets* `stale_at`. An accepted result ingestion (`POST /checks/results`
or `POST /gateway/{runner}/result`) clears it via
`gateway/deadman.py::clear_runner_stale` — the only clear path.
Runner-level derived staleness clears the instant the runner's next
request re-stamps `last_seen_at`.

**Surfacing contract (#2416 / #2506).** `stale_at IS NOT NULL` maps to
the `UNKNOWN` state for every check assigned to that runner in the
five-state rollup #2506 defines (`UNKNOWN → degraded`). #2501 landed the
marker + audit trail only; the flip is observable on the
`runner_assignments` row and in the `gateway.runner.stale` audit path.

### Checks that run at a site (`RUNNER_CHECKS_ENABLED`)

Off by default. The switch changes the input of the MCP tool
`meho_sensor_create`, so `GET /version` lists it under `agent_switches`.
Off: `POST /api/v1/checks/results` only stores the rows, the
runner's list holds only the hand-written items, a dead runner flips only
`stale_at`, and `runner_name` is refused on a Sensor create.

On, a Sensor with `runner_name = <runner>` is a check of that runner:

- **List.** `gateway/assignment_service.py::materialize_assignment` adds one
  work item for each active Sensor of the runner, after the hand-written
  items. `check_ref` is the Sensor id. `runner_op_refusal` decides whether
  the runner may run the op: an enabled, safe, handler-backed descriptor
  whose *effective* policy (`lookup_descriptor`, operator overrides applied)
  needs no approval, that is not a safe write and not a call that waits for
  a person. Else the item is dropped with a warning; hand-written items use
  the same check. An op that needs approval by a rule set after the Sensor was
  created leaves the runner's list too. Create, edit and the Dashboard file
  import refuse such an op for a bound Sensor
  (`checks/runner_binding.py::require_runner_can_run`).
  The Dashboard file import lists every such Sensor in one answer, together
  with the other problems of the file.
- **Only to a runner that can schedule.** The runner names what it can do in
  the `X-MEHO-Runner-Features` header (`wire.FEATURES_HEADER`); a current
  runner sends `scheduled-checks`. `GET /api/v1/checks/assignment` adds the
  Sensor items only for a runner that names it. An older runner gets none and
  MEHO logs `assignment_sensor_items_withheld`; its checks turn `unknown`
  until it is updated. The word needs no wire version bump.
- **A bound check that is not on the list reads `unknown`.** The central
  check loop skips a Sensor with a `runner_name`, so MEHO records the state
  itself when the runner does not get the Sensor. On each
  `GET /api/v1/checks/assignment`, `materialize_assignment(left_off=...)`
  names every active bound Sensor it left off the list, with the reason:
  `runner_cannot_schedule` (the runner does not name `scheduled-checks`),
  `op_requires_approval`, `op_unresolved_or_unsafe`, `op_is_write`,
  `op_waits_for_person`, `target_unresolved`, `sensor_target_unreadable`,
  `connector_package_set_mismatch`.
  `runner_checks.mark_left_off_sensors` then locks the runner's row and
  records `unknown` (`reason` `not_on_runner_list`, `why` the reason above)
  through `_record` and `_claim`, once for each change of reason: a Sensor
  whose last reading already names the same reason is not written again. The
  Dashboard edge is claimed for each written Sensor, so the Dashboard mail
  and the investigator also start when every check of the Dashboard runs on
  that runner. A Sensor that is resumed while its runner is marked stale
  (`checks/sensor_pause.py`) reads `unknown` with the reason `runner_stale`.
  Every read of the check before the `unknown` reading filters by tenant,
  and the members of a Dashboard are read after the tenant of the Dashboard
  is checked. When that
  `unknown` reading fails, the resume still answers with the saved state and
  its audit values, and the warning `sensor_resume_stale_mark_failed` names
  the check.
  A reader sees the state in `meho sensor get`, REST, MCP and the Dashboard;
  the evidence holds the reason. With the switch off none of this runs.
- **Schedule.** A Sensor item carries `interval_seconds`, or `cron_expr` with
  `timezone`, and `next_due_at`: the Sensor's `next_fire_at` (or its
  `created_at` when it has none), always in UTC. The runner
  keeps the last run time per `check_ref`
  (`runner/loop.py::RunnerState.last_run`). It runs an item once
  `next_due_at` has come, when it has not run it since that time: also on
  its first poll and after a restart, so a new Sensor waits one interval
  and a nightly check never runs at noon. `meho sensor run` sets
  `next_fire_at` to now, and a waiting state change pulls it to
  `retry_backoff_seconds` after the reading; the new value reaches the
  runner with its next list. Until a new due time arrives, the runner
  repeats the item on its own interval or cron schedule, from a fresh or a
  cached assignment. A hand-written item has no schedule and runs on every
  tick.
- **Results.** `api/v1/checks.py::post_results` first locks the runner's
  assignment row (`gateway/repository.py::lock_assignment_row`), clears the
  stale marker and commits. It screens the batch
  (`gateway/runner_checks.py::screen_batch`), then `ingest_and_count` takes
  the results one at a time, in batch order, each in its own transaction:
  lock the row, take the time of the count, clean the result, store it
  (`ingest_new_results`), count it, claim its Dashboard edge
  (`checks/investigate.py::claim_transitions`) in the same transaction,
  commit, then `after_commit` (pause mail, `send_claimed_transitions`: mails
  and investigator). The edge is claimed before any other writer can see the
  reading, so a critical reading and a later recovery, in one batch or two,
  both reach the notifier. The claim reads the Dashboard and its members
  again after it takes the Dashboard lock, so two runners that change
  checks on one Dashboard each claim their own change. When a claim
  fails, the whole transaction rolls back (state, stored result, the
  claims of the other Dashboards) and the post fails, so the runner sends
  the result again. A
  result counts only when `check_ref` is the id of an **active Sensor of this
  runner in this tenant** and `op_id` is the Sensor's op. Else it is stored,
  logged (`runner_result_not_in_list`) and counted as `not_in_list`.
- **The rule runs at the centre.** The runner sends `result` only: an
  object, or a list for an op that answers with a list. Both sides clean it
  like a central answer (`runner/result_clean.py::clean_result`:
  `apply_connector_boundary_redaction`, then the default view
  `hide_secret_values`; the error text through `_sanitize_free_text`,
  redacted, then cut to 256 characters). The runner cleans the result of a
  Sensor item before it posts it or writes it to its retry file; MEHO cleans
  it again before it stores the row. MEHO reads the Sensor's assertion on
  the stored, cleaned answer. For a stored assertion that does not fit the
  rule format, the check result holds only an error code and the error
  class, for example `extra_forbidden: ValidationError`, as for a central
  check (`rule_error_text` in `checks/runner.py`). A runner status other than `ok` reads
  `unknown` (`runner_refused`, `runner_error`). Of the runner's error text,
  MEHO keeps only the leading error code or class name, in the stored row
  and in the check result (`gateway/runner_checks.py::error_class_only`).
  A name with more than 64 characters, or a text that does not start with a
  name and a colon, gives `error`. A hand-written item still sends only an
  object, since an older central MEHO accepts no list.
- **Refused logins.** The runner sets `RunnerResult.error_code =
  "connector_auth_failed"` by the dispatcher's rule: a handler raises
  `ConnectorAuthError`, or an `httpx.HTTPStatusError` with a status that
  `is_auth_failed_status` counts (`401`, `440`). The
  centre counts it with `checks/auth_park.py::count_auth_outcome`, like a
  central check, pauses the Sensor at `SENSOR_AUTH_FAILURE_PARK_THRESHOLD`
  and sends the pause mail. A paused Sensor leaves the runner's list.
- **Time.** The time of a counted result is the central clock, read after
  the runner's row lock is held, and always later than the Sensor's
  `last_evaluated_at`. So a batch that waited for the lock never counts a
  reading at a time before one another batch already counted. `RunnerResult.produced_at`
  (the runner clock) is compared only with `sensor.runner_produced_at`, the
  runner time of the last counted result. A `produced_at` more than
  `CLOCK_ALLOWANCE` (30 seconds) later than `received_at` is refused: not
  stored, outcome `future_time`, and named in the answer's `refused` list
  (`[{result_uid, reason}]`, left out when empty); the runner logs
  `runner_result_refused_by_central`. The allowance covers the small
  difference of two clocks that are set by network time. When every result of
  a batch is refused, the answer is a 422 with `detail.code`
  `results_refused` and the same list. The counter rises for a refused result
  after the rest of the batch is stored. MEHO counts a refused result once,
  whatever MEHO process takes its batch and however often the batch is sent:
  in one transaction it adds a row (tenant, runner, result id) to
  `runner_refused_results` (migration `0196`) and counts only the rows it
  added, after the commit. Only a result id of 1 to 64 lowercase letters,
  digits and underscores (the form the runner makes, the same form as in a
  set-aside notice) gets a row and is counted. A refused result with another
  id gets no row and is not counted; the answer is the same as for any
  refused result. The clean-up job of the runner results removes
  these rows after `RUNNER_CHECK_RESULTS_RETENTION_DAYS`, like the stored
  results. A result
  without `produced_at` is stored and not counted (`no_time`): without it
  MEHO cannot tell a new result from a replay. A result at or before
  `runner_produced_at` is dropped (`old`), also after the clean-up job
  removed its stored copy. The row lock makes the compare and the update
  one step across concurrent batches; the Sensor is read fresh
  (`populate_existing`) under the lock. A re-posted `result_uid` is a
  duplicate and is never counted.
- **Next due time.** Each counted result moves `next_fire_at` to the time of
  the count plus the interval (or the next cron match), and to at most
  `retry_backoff_seconds` after it while a state change waits, so the rollup derives `unknown` for a check whose
  runner stops reporting even before the sweeper flips it.
- **Size.** 256 KB for one answer (compact JSON), 4 MB for a batch. An
  answer over the cap is stored without payload (`error = "answer too
  large"`) and the Sensor reads `unknown` with that reason (`too_large`).
- **Stale runner.** `gateway/deadman.py::_flip_and_mark` handles each
  candidate runner in one transaction: lock the assignment row, read
  `last_seen_at` again (a runner that reported since the candidate query is
  left alone), flip `stale_at`, record `unknown` (`runner_stale`) on each
  active Sensor `retry_times + 1` times so the confirmation gate passes,
  claim each Sensor's Dashboard edge, commit, then send the claimed mails.
  The marking keeps each Sensor's `next_fire_at`, so a runner that comes
  back runs the check at its scheduled time. If the marking
  fails, the flip rolls back with it and the next sweep tries again. A
  Sensor bind creates an empty assignment row (`ensure_assignment_row`) so
  the sweeper watches a runner that has only Sensors. The next accepted
  result batch clears the marker and normal results follow.
- **A batch that MEHO refuses every time is set aside.** The runner keeps a
  failed batch in its retry folder and sends later results behind it. A
  failure that can pass (no connection, a time-out, a 5xx answer, a rate
  limit 429, a login to renew 401 or 403) leaves the batch in its place. A
  client error that is none of these counts as a refusal. After
  `SET_ASIDE_AFTER_TRIES` (3) refusals of the same batch that span at least
  `SET_ASIDE_MIN_SPAN` (5 minutes, so a short deploy that answers a client
  error for a few quick ticks sets nothing aside), the runner moves
  it to the `set-aside` folder inside its spool folder
  (`runner/spool.py::ResultSpool.set_aside`), together with the HTTP status,
  the short code of the answer, the time (never the free text of the
  answer) and the mark `notice_done` (false until MEHO saved the notice of
  the batch), and goes on with the next batch. Nothing sends a set-aside
  batch again. The `set-aside` folder keeps at most `spool_max_files` batches:
  before one more is set aside past the limit, the runner removes the oldest
  set-aside batch and logs `runner_set_aside_overflow_drop` with its file
  name, status and code. In the same tick, also while other batches wait in the retry folder,
  the runner posts a batch without results that carries
  `set_aside` (one `SetAsideNotice` for each result), `set_aside_total` and
  `set_aside_last_at`. One post holds at most 1,000 notices
  (`wire.SET_ASIDE_NOTICES_MAX`); the rest go out on the next tick. When that
  post fails, the next tick sends it again. When MEHO answers it
  `NOTICE_DROP_AFTER_TRIES` (3) times in a row with a client error that a
  retry does not change, and those refusals span at least
  `SET_ASIDE_MIN_SPAN` (5 minutes, the same minimum time as for a batch),
  the runner drops those notices and logs one
  `runner_set_aside_notices_dropped` warning with the status, the code and
  the number; the count still goes with the next notice. A 5xx answer (also
  the 503 `set_aside_not_saved`), no connection, a time-out, a rate limit and
  a login to renew keep the notices, and so does a refusal that comes before
  the minimum time. When new notices join the queue, the count of refusals
  starts again. When the last notice of a set-aside file is saved or
  dropped, the runner sets `notice_done` true in that file. When the runner cannot write
  that mark (a full disk, a folder that cannot be written), it logs one
  `runner_set_aside_mark_failed` warning with the file name and goes on
  with its tick: it fetches the assignment and runs its due checks. The
  notice may then go out again on a later tick; MEHO writes nothing twice
  for it. At the start of a tick without
  waiting notices, the runner reads the files without that mark
  (`ResultSpool.waiting_notices`), so it sends the notices of batches it set
  aside before a restart. When the runner restarts while part of a file
  waits, it sends every notice of that file again, and MEHO writes each
  notice once. After a
  start, the runner sends `set_aside_total` and `set_aside_last_at` in its
  first notice post, also without a notice. That post goes out in the first
  tick, after any saved batches of the spool. So the stored count is right
  again after a restart or after an operator emptied the folder.
  `runner_checks.record_set_aside` shows each such check
  as `unknown` with the reason `result_refused`, the status and the code,
  and stores the count and the time on the runner's assignment row
  (`set_aside_count`, `set_aside_last_at`). It keeps only short, fixed
  forms: a `result_uid` or `code` must be 1 to 64 lowercase letters, digits
  and underscores (the runner keeps a code in the same form), and a status
  must be 400 to 499. A notice with another `result_uid` is skipped, another
  code is stored as no code, another status as 0, and the post still answers
  200. MEHO reads the first 1,000 entries of `set_aside` and skips the rest
  before it checks any entry. Then it checks the entries one by one: an
  entry that is not a valid notice (not an object, a field missing, or a
  field of another type, also a `status` sent as text) is skipped, the other
  entries are recorded, and the post answers 200. One log line
  `runner_set_aside_notices_skipped` names the runner and the number of
  skipped entries of both kinds. It keeps `set_aside_total` only as a whole number from 0 to
  2147483647 and `set_aside_last_at` only as a date-time text with a time
  zone; another value (also `true` or a number) leaves the stored one as it
  is, and the post still answers 200. A notice without `produced_at` never replaces a
  counted result. The readings, the count and the time are saved in one
  transaction. When that save fails, MEHO keeps nothing of the notices and
  the post answers 503 with `detail.code` `set_aside_not_saved`; the results
  of the same post are stored before. The runner keeps its notices and sends
  them again on the next tick. With
  `RUNNER_CHECKS_ENABLED` on, the console page `/ui/runners` has a "Set
  aside" column with both, and the list and get answers of
  `/api/v1/runner-principals` hold `set_aside_count` for every runner and
  `set_aside_last_at` only for a runner that has set a batch aside. A runner
  that has never set a batch aside has the count `0` and no time key; no
  answer holds the time as `null`. `meho runner-principal list` and `show`
  print both (`-` for a missing time), and their `--json` output holds the
  same keys as the answer. With the switch off the page has no such column
  and the answers and the CLI output have neither field.
- **Measure.** `runner_check_results_total{outcome}` with `counted`,
  `not_in_list`, `too_large`, `future_time`, `no_time`, `old`. A stored
  result is added after its transaction commits, so a result that rolls
  back and is sent again counts once.
- **Clean-up.** While the switch is on, raw rows older than
  `RUNNER_CHECK_RESULTS_RETENTION_DAYS` (7) are deleted by the evidence prune
  tick (`checks/evidence_retention.py`). With the switch off it deletes none.

The hand-written list (`PUT /api/v1/checks/assignment/{runner}`) still works;
the docs call it the old way.

**Console fleet page (`/ui/runners`, #2589).** The read-only operator
console surface for the fleet: one row per registered runner principal
(`include_revoked=True` so a decommissioned runner still shows), with a
derived liveness badge — `revoked` (neutral), dead-man `unknown` (the
`runner_assignments.stale_at` marker, reusing #2506's five-state `unknown`
badge vocabulary), or `live` — plus a relative `last_seen_at`. It reads
the same in-process `RunnerPrincipalService.list_` the Bearer
`GET /api/v1/runner-principals` route uses, joined to the per-runner
`stale_at` via `gateway/repository.py::get_stale_markers`; liveness is
rendered from persisted state, never recomputed client-side. A "Wire
version" column shows the version each runner sent last and marks one
that differs from central's (#5020). A "Connector packages" column does
the same for the package set digest (#5038). To carry the
liveness signal off the row, `RunnerPrincipalRead` gained an additive
`last_seen_at` field (#2589) — every accessor already projects it from the
ORM row via `from_attributes`, so the CLI `runner-principal list` /
`GET /api/v1/runner-principals` responses carry it too. Read-only: register
/ revoke stay on `meho runner-principal` (#2502).

**Settings.** `GATEWAY_DEADMAN_ENABLED` (default `true` — that is what
"mandatory" means: a runner cannot opt out of heartbeating because the
stamp is a request side effect, and central enforcement is on by
default), `GATEWAY_DEADMAN_TICK_INTERVAL_SECONDS` (default 30),
`GATEWAY_RUNNER_STALE_AFTER_MULTIPLIER` (default 3).

## Runner login with a key pair made at the site

A runner logs in in one of two modes. Which one runs is decided at start by
`runner.login.open_signed_jwt_login`:

- A login record (`runner-login.json`) in `MEHO_RUNNER_KEY_DIR`: key mode.
- Else `MEHO_RUNNER_ENROLLMENT_CODE` set: enroll first, then key mode.
- Else `MEHO_RUNNER_TOKEN` set: the fixed token mode (no key, no renewal).
  It runs only when the key folder holds no login record and no code is set;
  a saved record wins over the token.
- Else a `RunnerConfigError` that names the variables.

In key mode `MEHO_RUNNER_CENTRAL_URL` and the token address (from central, or
`MEHO_RUNNER_TOKEN_URL`) must be https. Plain http works only for an address on
the same machine, and then no proxy from the environment is used
(`runner/login.py::check_https`). The check runs before the first request.

**Enrollment.**

- `RunnerPrincipalService.register` makes a one-time code
  `<runner id hex>.<secret>` (`auth/runner_enrollment.py::new_enrollment_code`)
  and returns it once in `RunnerPrincipalRegistered`. Only its SHA-256 and
  its expiry (30 minutes) are stored (`runner_principal.enrollment_code_hash`,
  `enrollment_code_expires_at`, migration `0188`).
- The runner makes an EC P-256 key (`runner/login.py::load_or_create_private_key`;
  the file `runner-key.pem` has mode `0600`) and posts the public key (a JWK)
  with the code to `POST /api/v1/runner-principals/enroll`
  (`api/v1/runner_enrollment.py`). That route has no login: the code is the
  proof.
- `enroll_runner_key` refuses a wrong, empty, used, expired or revoked code
  (all give 403 `enrollment_code_invalid`). An expired code with no key yet
  gets this 403 before the name and the key are checked. A used code gets it
  for any key other than its own, before the name is checked. With a good,
  unused code it refuses a private member in the key, a key that is not P-256
  and a value that is no JWK object or is missing (422
  `runner_public_key_invalid`, the list shape of every other validation error).
- The runner sends its `MEHO_RUNNER_ID` as `runner_name`. When the code
  belongs to a runner with another name, the route answers 409
  `enrollment_code_for_another_runner` before anything changes, so the code
  stays usable for its own runner.
- The code enrolls one key, in two steps. First MEHO commits which key the
  code accepted: `runner_principal.enrolled_key_id` (the RFC 7638 thumbprint,
  `runner/key_id.py`). A key is accepted only before the code's end. Then,
  under the lock again, MEHO puts the key on the Keycloak client and commits
  `key_enrolled_at`. From the first step on, another key is refused. The
  accepted key can finish the second step at any time, also after the code's
  end: when Keycloak failed, or stored the key and the answer was lost, the
  runner keeps its key, has no login record yet, and asks again at its next
  start. A repeat after `key_enrolled_at` gives the same answer and changes
  nothing.
- Enrollment and revocation of one runner take turns: both hold one advisory
  lock (`take_runner_lock`) from the read of the row until the commit.
- `KeycloakAdminClient.set_client_signed_jwt_key` sets the client to
  `client-jwt` and stores the key set in `jwks.string`. Its write leaves out
  `enabled`, and Keycloak keeps a field that a `PUT` leaves out, so this write
  never turns a disabled client on. When a call to Keycloak ends without an
  answer and Keycloak applies the write after a revoke, it finds no client:
  revoke deletes it.

**The saved login.** The runner uses the login record only when it is for
`MEHO_RUNNER_ID` and its key id is the one of the private key on disk. When the
record is damaged, or the key is missing or another one, the runner enrolls
with `MEHO_RUNNER_ENROLLMENT_CODE`. Without a code it stops with an error that
says how to recover: put the files back, or register a new runner under a new
name with a new, empty `MEHO_RUNNER_SPOOL_DIR` (the old spool's results carry
the old name, and central refuses them under the new one). It never makes a
new key for an old record without a code. The record is written in one step, so a stop leaves no half record.

The runner reads only `ES256` as its signing type. It stops with a
`RunnerLoginError` on another type in the enrollment answer or in the saved
login record. The error text names the signing type or the client id only
when the value is a short plain name; any other value is written as "an
unknown signing type" or "an unknown client id".

**Renewal.** `SignedJwtTokenProvider` signs a 60-second JWT (ES256, `kid`,
`iss`=`sub`=client id, `aud`=issuer, unique `jti`) and posts it to the token
endpoint with the `client_credentials` grant. It keeps the token and gets a new
one when less than a quarter of its life (at least 30 seconds) is left.
`RunnerClient` uses it through an `httpx.Auth` (`_ProviderAuth`): after a
`401` it gets a new token and sends the call once more. Nothing in the module
logs a key, a code, an assertion or a token.

**The standard and Keycloak's way.** The key login follows RFC 7523 (a JWT
as the proof of a client's login) and Keycloak's "Signed JWT" client
authenticator. The lines the code follows:

- RFC 7523
  [section 2.2](https://www.rfc-editor.org/rfc/rfc7523#section-2.2): "The
  value of the "client_assertion_type" is
  "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"." The runner sends
  this value with the `client_credentials` grant
  (`runner/login.py::_ASSERTION_TYPE`, `SignedJwtTokenProvider._fetch`).
- RFC 7523 [section 3](https://www.rfc-editor.org/rfc/rfc7523#section-3),
  the claims, all set in `SignedJwtTokenProvider._assertion`:
  - item 1: "The JWT MUST contain an "iss" (issuer) claim" and item 2.B:
    "For client authentication, the subject MUST be the "client_id" of the
    OAuth client." `iss` and `sub` are the client id `runner:<name>`.
  - item 3: "The JWT MUST contain an "aud" (audience) claim containing a value
    that identifies the authorization server". `aud` is the realm's issuer
    address that central returns at enrollment.
  - item 4: "The JWT MUST contain an "exp" (expiration time) claim that limits
    the time window during which the JWT can be used." `exp` is `iat` + 60
    seconds (`_ASSERTION_LIFETIME_SECONDS`).
  - item 6: "The JWT MAY contain an "iat" (issued at) claim". `iat` is the
    time of signing.
  - item 7: "The JWT MAY contain a "jti" (JWT ID) claim that provides a unique
    identifier for the token." `jti` is a new random id for each request.
  - item 9: "The JWT MUST be digitally signed". The runner signs with its
    P-256 key, `ES256`, and names the key in `kid`.
- Keycloak, [Confidential client credentials](https://www.keycloak.org/docs/latest/server_admin/index.html#_client-credentials):
  - "*Signed JWT* allows a client to authenticate with self-signed client
    assertions. This enables the client to authenticate without a shared
    secret." `KeycloakAdminClient.set_client_signed_jwt_key` sets the client's
    authenticator to `client-jwt`.
  - "In this authenticator you can enforce the *Signature algorithm* used by
    the client (any algorithm is valid by default) and the *Max expiration*
    allowed for the JWT token (... tokens should be issued right before the
    authentication, 60 seconds by default)." MEHO sets the signing type of the
    client to `ES256` (`token.endpoint.auth.signing.alg`). The runner signs
    each request right before it sends it, with a life of 60 seconds.
  - "The client uses the private key to sign the JWT, while Keycloak uses the
    certificate or public key to verify the signature. Keycloak does not need
    and does not store the client's private key." The runner keeps its
    private key in `MEHO_RUNNER_KEY_DIR`; MEHO stores only the public key on
    the client, as a key set in `jwks.string`.

Three facts of the key login:

- MEHO stores the runner's public key set on the Keycloak client, because
  central cannot reach the runner. (Keycloak's page recommends a JWKS URL.)
- The client's "Max expiration" setting is not set. The runner's signed
  request lives 60 seconds, which equals Keycloak's default.
- Replay protection of the request id (`jti`) is on Keycloak's side.

The system it is proven on: the live test
`backend/tests/integration/test_runner_key_login_keycloak.py` runs in CI
against the Keycloak image `keycloak/keycloak:26.0` (the value of
`MEHO_TEST_KEYCLOAK_IMAGE` in `.github/workflows/ci.yml`).

**The key file.** `runner/login.py::_read_key_file` checks the mode of the
open key file before it reads the key. Any right for the group or for
other users (any of the last six mode bits) stops the runner with a
`RunnerLoginError` that names the file and its mode, says to set mode `0600`
and names the docs page; no request is sent. Any other mode works (for example
`0600` and `0400`). In a Kubernetes pod with `fsGroup`, Kubernetes can add group rights to the key
file at each mount, and the runner then stops. Mount the key so that it keeps
mode `0600`: set no `fsGroup` for that pod, or use a volume driver that does
not change file rights. `fsGroupChangePolicy: OnRootMismatch` keeps the mode
only when the top folder of the volume already has the `fsGroup` group and the
rights Kubernetes expects. When it does not, Kubernetes changes the rights of
every file in the volume, and the runner stops (see
[Configure a Security Context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)).

**Register.** Only a person with `tenant_admin` can register a runner, because
the answer carries the enrollment code. A service login or an agent login
gets 403 `human_principal_required`, and a runner login gets 403
`runner_scope_violation`, before anything is made. Before the Keycloak
client is made, `RunnerPrincipalService.register` looks for a row with the
same Keycloak client id, also a revoked row and a row of another tenant; when
one exists it answers 409 `runner_principal_already_exists`, and no client and
no Vault secret is made.

**Refused enrollments.** When the code in a request matches a runner's stored
code and the enrollment is still refused, `enroll_runner_key` writes one audit
row in that runner's tenant (path `runner.principal.key_enrollment_refused`).
It holds the runner's name, the answer's status, a reason (`runner_name_mismatch`
409, `public_key_invalid` 422 for a key in any wrong form, `code_expired` 403,
`code_used_by_another_key` 403, `runner_revoked` 403 for a revoke that ran
while the enrollment waited) and the id of the offered key when the key can
be read. It holds no code and no key. A code that matches no runner writes no
audit row; the route writes a log line.

**Request limits of the open route.** The route counts requests per source
address on the shared Valkey, `meho:ratelimit:runner-enroll:<source>:<minute>`.
The source is `request.client.host`. Uvicorn sets it to the client address
when the connecting proxy is trusted (`FORWARDED_ALLOW_IPS`). Behind a proxy
that is not trusted, all callers share the proxy address and one limit. With
no client address the source is `unknown`. Over `RUNNER_ENROLL_RATE_PER_MINUTE`
(default 60, `0` turns it off and makes no Valkey call) the route answers 429
`enrollment_rate_limited` with `Retry-After`. When Valkey cannot be reached it
answers 503 `enrollment_limit_unavailable`, as event intake does; the runner's
login treats it as a failure and enrolls again at its next start. The limit
comes before the body check. A code over 256 characters gets 403 before any
database read. A code that is not valid UTF-8 (a lone surrogate sent as a
JSON escape) matches no stored code and is refused like any wrong code. A
runner gets at most one refusal row per reason and minute
(`auth/runner_enrollment_limits.py`). The state is the database table
`runner_enroll_refusal` (migration 0195): one row per runner and reason, with
the time of the newest refusal row (`last_row_at`) and the refusals since then
that got no row (`left_out`). A refusal less than a minute from `last_row_at`
adds one to `left_out`. Any other refusal writes its audit row with
`left_out_before` (the count, when it is not zero) and sets the count back to
zero. The change of the count and the audit row are one database transaction,
under an advisory lock per runner and reason on PostgreSQL, so a second
refusal waits for this commit. A commit that fails saves neither, and a commit
whose answer is lost has saved both, so each refusal is counted once: in the
count or in its own row. On PostgreSQL the time of a refusal is the database
clock (`clock_timestamp()`), read after the lock, so all workers use one clock;
SQLite uses the clock of the process. Refusal rows use no Valkey. A body that fails the body check gets 422 without `input`,
without the names of fields the sender added (an extra field is always
`extra_field` in `loc`, also when it is named `body`), and with only numbers in
`ctx`. When its code matches a runner that is not revoked, one refusal row
records it (status 422, reason `request_body_invalid`, or `code_expired` for an
ended code with no key). The route builds this 422 first and writes the row
after it has left the body check error, so an audit error does not carry the
sent body into the log. A Keycloak that cannot be reached or answers with an
error gives 502 `keycloak_admin_error`; a Keycloak admin client that is not
configured gives 503 `keycloak_admin_not_configured`. Keycloak is called only after an audit row
`runner.principal.key_enrollment_started` is committed: with the claim of the
key, and again in its own commit for each later attempt to store the key. When
the row cannot be written, Keycloak is not called, and the same code and key
work on a retry.

**Revoke.** Revoke works the same for every runner, with a key or with a fixed
token. `RunnerPrincipalService.revoke` turns the runner's Keycloak client off,
then deletes the client. With the client, its public key and its Keycloak
secret are gone. The runner row stays and is marked revoked, and its
enrollment code is cleared. `meho runner-principal list` shows it only with
revoked runners included; `show` shows it as revoked. The name stays taken: a
new register of the same name gets 409. A revoked runner cannot be brought
back: the deleted client cannot be turned on again. A new runner needs a new
name and a new enrollment code. A token the runner already has works until it
ends, plus the grace time of `KEYCLOAK_JWT_LEEWAY_SECONDS` (default 30 seconds),
which the token check adds to `exp`. The access token life of the realm MEHO
ships is 300 seconds, so with both defaults a token issued just before the
revoke works for about 330 seconds. Central does not read `revoked` on each
request.

## Dependencies

- `httpx` (already a direct backend dependency) for the poll/report
  client; `httpx.MockTransport` stands in for the central endpoints in
  the runner client tests.
- `pydantic` v2 for the wire models and settings.
- `structlog` for JSON-to-stdout logging (`configure_logging`).
- Reused DB-free chassis primitives: `logging.configure_logging`,
  `connectors.registry._eager_import_connectors` / `all_connectors_v2`,
  `operations._handler_resolve` (`import_handler`, `is_unbound_method`,
  `get_or_create_connector_instance`), `auth.operator.Operator`, and the
  `net.*` `safe` handlers + their env-read probe allowlist.

## Boundaries / out of scope for #2497

- The central `GET /api/v1/checks/assignment` + `POST /api/v1/checks/results`
  endpoints (#2499) — they reuse and widen `runner/wire.py`.
- The outbound long-poll command plane
  (`GET /gateway/{runner}/next` / `POST /gateway/{runner}/result`) — #2498.
- Single-use capability-command minting + request-id dedup — #2500. The
  runner's tier-ladder executor guard is defence in depth, not the mint
  rule. The central mint wall (`mint_gateway_command`) classifies each op
  against the satellite-mint tier ladder (#3188, see above) *before* the
  policy gate: `EXCLUDED` (`dangerous`/`destructive`) refuses with
  `MintRefusalCode.OP_NOT_SAFE`, so the `destructive` tier (#3183) is
  excluded from every satellite — **deletes are never minted to a
  satellite** — while the additive `remote-write` tier fails closed until
  its composed gate is provisioned (satellite write-path decision
  #2901 / #3187).
- Heartbeat + central stale/unknown flipping — #2501.
- The scoped per-runner service principal + credential scoping — #2502.
  `MEHO_RUNNER_TOKEN` is the fixed-token seam; this chassis treats it as an
  opaque bearer. The key mode above renews its own token.
- Change ops over the gateway, any inbound listener, arbitrary TCP
  proxying — out of scope by the initiative's design principles.

## References

- Initiative #2415 (design principles, grounding corrections); parent
  goal #221; first consumer #2416.
- `backend/src/meho_backplane/db/migrate.py` — module-run entrypoint
  mould; `backend/Dockerfile` — the execution-modes contract (Serve /
  Migrate / Runner).
- `backend/src/meho_backplane/topology/scheduler.py`,
  `backend/src/meho_backplane/memory/expiry.py` — the in-process
  interval-tick sweeper moulds; `backend/src/meho_backplane/scheduler/loop.py`
  — the DB-bound trigger loop the runner deliberately does **not** use.
- `backend/src/meho_backplane/operations/_handler_resolve.py`,
  `operations/dispatcher.py` (`_maybe_bind_method`) — DB-free handler
  resolution + the rebinding the executor mirrors.
- `backend/src/meho_backplane/connectors/net/ops.py`,
  `connectors/net/allowlist.py` — the `safe` targetless probe handlers
  the runner executes in v1.
