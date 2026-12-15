# agent-run — durable agent-invocation record + enforced lifecycle + in-flight reaper

## Overview

`agent_run` is the durable record of one LLM-agent invocation hosted in
MEHO's process (Initiative #802, G11.1 Agent runtime; Task #813, T6).
The runtime executes an agent's tool-use loop in-process (G11.1-T1);
each invocation is one `agent_run` row that ties the session's tool
calls together, makes a run inspectable + cancellable, and seeds the
audit/replay lineage. Initiative #804 (G11.3 Scheduler), Task #825 (T4)
adds the **lease/heartbeat + reaper** that guarantees a run killed
mid-flight (pod restart, OOM, network partition) ends in a terminal
audited state — never silently lost.

The row's `id` **is** the `agent_session_id` lineage key that G11.4/C2
binds into every per-tool-call audit row (mirroring the
`audit_log.agent_session_id` column added by migration `0014`). A caller
that creates a run threads `run.id` through the runtime so every audit
row written during that run shares it; `meho audit replay <session-id>`
then reconstructs the timeline.

Two pieces shipped in T6:

- The **ORM model** `AgentRun` + migration `0017` — storage only, no
  helper logic on the class (the discipline `AuditLog` / `WebSession`
  follow).
- The **lifecycle service**
  `backend/src/meho_backplane/operations/agent_run.py` — create /
  inspect / transition / cancel, with an explicit, enforced state
  machine.

T4 (#825) extends both with the in-flight-reclaim contract:

- **Three columns** added to `AgentRun` via migration `0026_add_agent_run_lease_reaper`:
  `lease_owner` (nullable Text — the worker holding the run),
  `lease_expires_at` (nullable `timestamptz` — the heartbeat deadline),
  `in_flight_policy` (NOT NULL Text with a `CHECK` constraint backed
  by `ScheduledTriggerInFlightPolicy` — the per-run snapshot of the
  firing trigger's `resume | fail_into_audit` policy).
- **Lease lifecycle helpers** in the service:
  `claim_lease` / `heartbeat` / `release_lease` / `snapshot_in_flight_policy`,
  plus a `LeaseLostError` the worker uses to abort on a stolen lease.
  `transition()` clears the lease as a terminal-state side effect so
  the partial index does not retain zombie entries.
- **The reaper** at `backend/src/meho_backplane/agent/reaper.py` — an
  `asyncio` lifespan-owned background task that scans for
  `status='running' AND lease_expires_at < now()` on a fixed cadence
  and applies the per-run policy: `fail_into_audit` transitions the
  row to `failed` with a stable interruption reason; `resume` clears
  the lease so the next dispatcher sweep re-claims and a fresh
  worker continues. Both outcomes write an audit row in the same
  transaction as the lifecycle change, so a crash between the two
  cannot leave a reaped run without an audit row.

What is **not** in T6 or T4 (other tasks own these):

- The invocation surface (sync + async handle/poll/SSE on REST + MCP +
  CLI) — G11.1-T4 (#811). T4 calls this service. The operator-facing
  cancel entry point (`POST /api/v1/agents/runs/{handle}/cancel` +
  `meho agent run-cancel`, #1828) also calls `cancel_run` here — it adds
  the tenant-scoping check (cross-tenant handle -> 404) on top of the
  service's role + state-machine checks.
- The Pydantic-AI loop seam that actually runs the agent — G11.1-T1
  (#808). The agent loop must call `heartbeat()` at ≈ `ttl_seconds/2`
  cadence so the reaper does not reclaim a healthy run; the loop must
  also honour `LeaseLostError` by aborting immediately (any further
  side effects would be at-least-twice).
- The `snapshot_in_flight_policy` call site that copies a *firing
  trigger's* `resume | fail_into_audit` onto the run at run-start —
  G11.3-T2 (#823, cron + one-off) and G11.3-T3 (#824, event
  subscription). Those tasks own the scheduled/event dispatch path that
  has a trigger row to snapshot. (The `claim_lease` half of the
  fire-path wiring is **no longer** future work — see below.)
- **`claim_lease` at run-start is now wired (#1501).** The run fire
  path (`agent/invocation.py`) stamps a lease in the **same committed
  transaction** as the `pending -> running` transition, so a committed
  run is never `running` without a lease and the reaper's claim query
  (`status='running' AND lease_expires_at < now()`) can actually match
  a real run. A heartbeat sidecar (`_heartbeat_loop`) bumps the lease
  forward at `ttl_seconds/2` while the run is alive and is cancelled on
  every exit path; if the worker task dies the sidecar dies with it,
  the lease lapses, and the reaper drives the row to `failed`. This
  ships across all three run shapes: the background run loop
  (`_run_loop_to_completion`), the inline SSE stream (`stream`), and
  child `invoke_agent` runs (`_record_child_run` returns
  `(run_id, lease_owner)` so the `invoke_agent` tool heartbeats the
  child for its loop's lifetime). Direct / scheduled / agent-invoked
  runs leave `in_flight_policy` at the row default (`fail_into_audit`)
  — they have no firing-trigger row to snapshot.
- Per-tool-call raw+redacted audit rows + replay — G11.4/C2 (this is the
  run-level record those rows link to via `agent_session_id`).
- Cost computation — G11.5/C3. The `cost` column is recorded here but
  stays NULL in v0.2; `succeed_run` already accepts a `cost` argument so
  C3 lands without a service-signature change.

## Token counts

Since #5853 (migration `0138`) a succeeded run stores its token counts, summed
over all its model requests, in four nullable `BIGINT` columns:

- `input_tokens` — input the model read and did not take from its prompt
  cache. The framework counts cached tokens inside its own input total; MEHO
  takes them out, so each token is counted once (`TokenUsage` in
  `operations/identity_budget.py`).
- `output_tokens` — tokens the model wrote.
- `cache_read_tokens`, `cache_write_tokens` — input read from or written to
  the prompt cache. `0` when the provider reports no cache.

The counts are written by `succeed_run`, in the same transaction as the cost
and the spend-limit increments. A run that did not succeed, and every row
written before `0138`, reads `NULL`. `GET /api/v1/agents/runs/{handle}` and
`meho agent run-status` show the four counts. The cost of a run on a model
MEHO has no price for can come from a price the tenant admin set: see
`identity-budget.md`, "Prices a tenant sets".

A child run (one agent starts another through `invoke_agent`) also stores
its counts when it succeeds. They hold only the child's own model requests,
read from the child's own model responses (`ChildRunResult.usage` in
`agent/invoke.py`). They are not the change in the shared usage total: the
parent can run two child runs at the same time, and both add to that total.
A grand-child's requests are on the grand-child's row. The child row has no
cost and adds nothing to the spend limits: the top-level run's counts and
cost already include every child run's tokens, so they count once.

## Key types

`meho_backplane.db.models`:

- `AgentRun` — the table. Columns: `id` (PK, doubles as the session
  lineage key), `agent_definition_id` (soft-FK to the
  `agent_definition` table), `tenant_id` (real FK to `tenant.id`),
  `identity_sub` / `identity_act` (the RFC 8693 delegation pair —
  `sub` = principal acted for, `act` = agent acting. A direct run
  records the person in `sub` and the definition's `identity_ref` in
  `act` (#4237); a scheduled run records the agent in `sub` and leaves
  `act` null; a child run copies the actor in force for its parent.
  The REST, MCP and CLI run views show both), `trigger`, `model_tier` (logical tier; the G11.5
  resolver maps it to a concrete pair), `provider` / `model` (resolved,
  nullable until `start`), `status`, `turns`, `cost`, the four token
  counts (see "Token counts" below), `output`, `error`, `parent_run_id` (self-referential soft-FK for
  agent-invoked child runs, G11.1-T5), `work_ref` (nullable Text — the
  external change-ticket reference the run works under, work_ref I3-T2
  #1662, migration `0041`; set at create time, distinct from `id`),
  `created_at`, `started_at`, `ended_at`.
- `AgentRunStatus` — closed `StrEnum`: `pending`, `running`,
  `awaiting_approval`, `succeeded`, `failed`, `cancelled`.
- `AgentRunTrigger` — closed `StrEnum`: `direct`, `scheduled`, `event`,
  `agent-invoked`.
- `lease_owner` / `lease_expires_at` (T4 #825) — the worker-identifier +
  heartbeat-deadline pair the scheduler writes when a worker begins
  executing a run. Both NULL when no worker holds it (`pending`,
  `awaiting_approval` after release, or any terminal state). The
  lifecycle service keeps the two columns in lock-step.
- `in_flight_policy` (T4 #825) — NOT NULL Text, server-default
  `'fail_into_audit'`, `CHECK` constraint binding to
  `ScheduledTriggerInFlightPolicy`. Per-run snapshot of the firing
  trigger's policy copied at run-start so a definition edit mid-flight
  cannot flip behaviour on a run already executing.

Both enums are backed by DB-layer `CHECK (col IN (...))` constraints
that move in lock-step with the enum (`ck_agent_run_status`,
`ck_agent_run_trigger`); the drift guards in `tests/test_db_agent_run.py`
assert the model enum, the model-side `_AGENT_RUN_STATUSES` /
`_AGENT_RUN_TRIGGERS` tuples, and the migration's frozen literal tuples
all agree. This is the same closed-enum + CHECK discipline `GraphEdgeKind`
/ `GraphHistoryChangeKind` follow.

`meho_backplane.operations.agent_run` (the lifecycle service):

- `ALLOWED_TRANSITIONS: dict[AgentRunStatus, frozenset[AgentRunStatus]]`
  — the single source of truth for legal `status` edges.
- `TERMINAL_STATUSES: frozenset[AgentRunStatus]` — `succeeded`,
  `failed`, `cancelled`.
- Exceptions: `AgentRunError` (base), `AgentRunNotFoundError` (404-class),
  `IllegalTransitionError` (409-class — carries the rejected
  `from`/`to` pair), `UnauthorizedCancellationError` (403-class).

## Control flow

The state machine:

```
pending ──> running ──> succeeded   (terminal)
   │           │  ▲         │
   │           │  │         └─ output recorded
   │           ▼  │
   │     awaiting_approval          (resumable: ──> running)
   │           │  │
   │           ▼  ▼
   ├────────> failed                (terminal)
   │
   └──┐
      ▼
   cancelled                        (terminal; from any
                                     non-terminal state, by an
                                     authorized operator, or by
                                     MEHO when the client of the
                                     run's event stream goes away)
```

Why an explicit state machine and not just the `CHECK`: a `CHECK`
enforces the legal *set* of status values, not the legal *transitions*.
Without a guard, a runtime bug could write `succeeded` -> `running` (a
finished run restarting) or `cancelled` -> `succeeded` (a cancelled run
reporting success), corrupting the lineage and any cost / replay view.
`transition()` consults `ALLOWED_TRANSITIONS` and raises
`IllegalTransitionError` **before** any DB write, so an illegal edge
never lands.

Service entry points (all async; all take an open `AsyncSession`, flush,
and leave the commit to the caller — the same transaction contract
`session_store` uses, so a transition can compose with other writes in
one transaction):

- `create_run(session, *, tenant_id, identity_sub, trigger, model_tier,
  identity_act=None, agent_definition_id=None, parent_run_id=None,
  work_ref=None) -> AgentRun` — inserts a `pending` row; `run.id` is the
  lineage key. `work_ref` (work_ref I3-T2 #1662) stamps the external
  change-ticket reference on the row at create time; the invoker passes
  it off the shared `work_ref_var` ContextVar so the REST `Meho-Work-Ref`
  header / MCP `work_ref` arg flows through to the row. Set-at-create-only.
- `get_run(session, run_id) -> AgentRun | None` — read side; returns
  `None` for a missing id (the caller shapes the 404).
- `list_runs(session, *, tenant_id, work_ref=None, status=None,
  agent_definition_id=None, limit=100, offset=0) -> list[AgentRun]` — the
  agent-run list read substrate (work_ref I3-T2 #1662), newest-first,
  tenant-isolated. `work_ref` narrows to one change ticket (whole id)
  (composite `(tenant_id, work_ref)` index); `status` narrows to one
  lifecycle state; `agent_definition_id` narrows to runs produced by one
  agent definition (the name→id resolution lives at the caller — #2472);
  the page size is clamped server-side to `[1, 500]`. Surfaced as
  `GET /api/v1/agents/runs`, the `meho_agents_list_runs` MCP tool, and
  `meho agent run-list --filter-work-ref` / `--agent-name`.
- `resolve_agent_definition_id(session, *, tenant_id, name) -> UUID | None`
  — resolves an agent definition name to its id within the tenant, backing
  the `agent_name` run-list filter (#2472). An unknown name returns `None`,
  so the caller yields an empty list rather than an error.
- `resolve_agent_names(session, *, tenant_id, definition_ids) ->
  dict[UUID, str]` — batch-resolves definition ids to names within the
  tenant. The read-time back-fill for the run projections' `agent_name`
  (a run row carries only the `agent_definition_id` soft-FK, no
  denormalized name); ids matching no live definition (a dangling soft-FK)
  are simply absent, so the projection renders `agent_name=None` (#2472).
- `transition(session, row, to_status) -> AgentRun` — the single
  status-mutation point. Stamps `started_at` on the first entry into
  `running` (the `awaiting_approval` -> `running` resume does not reset
  it) and `ended_at` on any terminal state.
- `start_run(session, row, *, provider, model)` — records the resolved
  provider+model, then `pending`/`awaiting_approval` -> `running`.
- `succeed_run(session, row, *, output, cost=None, turns=None, usage=None)` —
  records output, the cost, the token counts of `usage` (#5853) and the loop's model-request `turns` total
  (#2743; lifted from `AgentRunResult.request_count` and persisted at run
  finalize, written only on this succeed path so a run that failed before
  reaching the model — the #2644 model-init class — keeps `turns == 0`),
  -> `succeeded`. The turn *budget* is enforced by the loop
  (`UsageLimits.request_limit`, G11.1-T1), not this column.
- `fail_run(session, row, *, error)` — records the failure reason
  (kept distinct from `output` so diagnostics never masquerade as a
  result), -> `failed`.
- `cancel_run(session, run_id, *, operator) -> AgentRun` — the
  operator-authorized cancellation path. Requires at least
  `TenantRole.OPERATOR` (cancelling in-flight work is a control action,
  not a read); a `read_only` operator gets `UnauthorizedCancellationError`.
  The role is the one of the role helper,
  `Operator.effective_tenant_role`, so a Platform Admin whose group in
  the tenant is Readers passes this check. The stop of a background
  operation run (`operations/operation_run.py`) reads the same role.
  Only the run's owner (`identity_sub`) or a person who is an admin in the
  tenant (the `tenant_admin` role or a platform admin)
  may stop it (`auth.operator.may_stop_run`); anyone else gets
  `RunNotOwnedCancellationError` (403 with the rule in the detail), so an
  agent or service login stops only its own runs.
  Cancelling an already-terminal run surfaces as `IllegalTransitionError`
  (not a silent no-op). The function records the **durable intent**
  (`status='cancelled'` + `ended_at`). `AgentInvoker.cancel` then
  cancels the loop task on its own worker; a loop on another worker
  stops when its heartbeat gets `LeaseLostError` (the heartbeat calls
  back into the loop task). The calls the run made before it stopped
  are charged to the person's spend cap. Recording the cancel durably
  first is what makes it survive a process restart.
- `cancel_run_without_client(session, row, *, reason)` — move a run to
  `cancelled` because nobody reads its event stream any more, and store
  *reason* in `error`. MEHO itself calls it when the event stream of a
  run is closed before the run ended (see
  [agent-runtime.md](agent-runtime.md), "When the client of the event
  stream goes away"). It has no role check, because no person asks for
  it. A run that a person cancels has no `error`.
- `claim_lease(session, row, *, owner, ttl_seconds)` — stamp
  `lease_owner` + `lease_expires_at` on a run a worker is about to
  execute (T4 #825). Status untouched — composed by the caller with
  `start_run` inside one transaction so a partial commit cannot leave
  the row `running` without a lease.
- `heartbeat(session, *, run_id, owner, ttl_seconds) -> AgentRun` —
  extend the lease iff the conditional `UPDATE … WHERE lease_owner =
  owner AND status = 'running'` touches one row; zero rows raises
  `LeaseLostError` so a worker whose lease was stolen by the reaper
  (or whose run was cancelled out from under it) stops cleanly. The
  conditional UPDATE is atomic at the DB layer — a Python-side check
  would race the reaper.
- `release_lease(session, row)` — clear both lease columns without
  changing status. Used by the reaper's `resume` policy and by the
  terminal-state side effect in `transition()`.
- `snapshot_in_flight_policy(session, row, policy)` — copy the firing
  trigger's `ScheduledTriggerInFlightPolicy` onto the run row at
  run-start. T2/T3 call this inside the same transaction as the
  initial `create_run` so the run never executes without a snapshotted
  policy.

## Saved events

A run that MEHO starts saves each `turn`, `tool_call`, `tool_result` and
its `final` answer (or `error`) in the session store while it runs
(`docs/codebase/session-store.md`, "Hosted agent runs"):

- `_create_run_row` adds the run's session record in the same transaction
  as the run row.
- The background run passes `on_event` to `PydanticAgentRun.start`; the
  loop sends each node's events and the `final` event to it. The invoker
  saves the `error` event of a failed run. The inline stream
  (`stream_events`) saves each event before it yields it. A refused run
  (no input, a runbook it cannot run) saves its `error` event.
- `succeed_run`, `fail_run`, `cancel_run` and `cancel_run_without_client`
  end the session in the same transaction as the end status (`_end` in `operations/agent_run.py`). A
  session with no saved final event becomes `unfinished`.

## In-flight reaper (T4 #825)

`backend/src/meho_backplane/agent/reaper.py` owns the *reclaim* half of
the no-silently-lost contract. The run fire path (`agent/invocation.py`,
#1501) writes the lease at run-start in the same transaction as
`pending -> running`; the healthy worker bumps it forward via
`heartbeat` (a `_heartbeat_loop` sidecar); the reaper scans for expired
leases on a fixed cadence
(`AGENT_RUN_REAPER_TICK_INTERVAL_SECONDS`, default 30s) and applies the
per-run `in_flight_policy`:

- **`fail_into_audit`** — the conservative default. Transition the run
  to `failed` (through `fail_run`) with the stable
  `AGENT_RUN_REAPER_INTERRUPTION_REASON` string, plus an audit row at path
  `internal/agent-run/reaper/fail-into-audit`. The next trigger tick
  fires a fresh run. The run's saved events stay, and its session shows
  `unfinished` (see "Saved events" below).
- **`resume`** — `release_lease` so the next dispatcher sweep
  re-claims; status stays `running` (the row's current state IS the
  resume point), plus an audit row at path
  `internal/agent-run/reaper/clear-for-resume`. At-least-once
  semantics; the agent's tool calls should be idempotent-friendly
  (G11.1 design constraint).

Shape mirrors the chassis's other lifespan-owned sweepers
(`memory/expiry.py`, `topology/scheduler.py`):

- `asyncio.create_task` started in `_BackgroundTasks` and cancelled on
  lifespan shutdown. Strong-reference retention so the task isn't
  garbage-collected mid-flight ("Task was destroyed but it is
  pending!").
- Sleep-then-sweep so the first tick does not race startup work
  (eager engine init, embedding preload, typed-op registration).
- Per-tick try/except + per-row try/except so one bad row never
  stalls the batch and one transient DB blip never crashes the loop
  (a crashed loop silently stops the reclaim contract — which is
  exactly what we're protecting against).
- Postgres advisory lock (`pg_try_advisory_lock`) for single-flighting
  across replicas; SQLite (dev/test) treats it as no-op.
- LIMIT bound (`AGENT_RUN_REAPER_MAX_PER_TICK`, default 50) so a
  post-outage backlog drains across multiple ticks rather than
  pinning one Postgres backend.

The reaper writes its audit row via a private staging helper
(`_stage_audit_row`) rather than the chassis's shared writers because
the audit row + the lifecycle transition must commit in the **same
transaction** — the chassis's shared writers each open their own
session, which would split the reap across two commits and could
leave a reaped run without an audit row if the second commit failed.

Settings (all in `Settings`, all opt-out via env):

- `AGENT_RUN_REAPER_ENABLED` (default `true`) — disable the in-tree
  reaper when running an external lease-reclaim mechanism (DBOS
  Transact, a workflow engine).
- `AGENT_RUN_REAPER_TICK_INTERVAL_SECONDS` (default 30, range 5-3600).
- `AGENT_RUN_REAPER_MAX_PER_TICK` (default 50, range 1-1000).
- `AGENT_RUN_LEASE_TTL_SECONDS` (default 60, range 10-3600) — the
  initial lease window callers pass to `claim_lease`. With the
  default 30s tick + 60s TTL, a worker has two heartbeat windows of
  slack before reclaim — a transient 20s GC pause or network blip
  does not cost a run.

## Dependencies

- `meho_backplane.db.models` — the ORM model + enums.
- `meho_backplane.db.engine` — `get_sessionmaker` for the per-call
  session (callers usually pass their own).
- `meho_backplane.auth.operator` — `Operator` + `TenantRole` for the
  cancel authorization check. The service uses its own private linear
  role-ranking tuple (`_ROLE_RANK`) rather than importing
  `auth.rbac._ROLE_ORDER` (a private HTTP-RBAC constant) so the service
  layer does not depend on the HTTP module's internals.
- (Reaper only) `meho_backplane.db.models.AuditLog` — staged directly
  in the same transaction as the lifecycle transition.

## Known issues / notes

- The `agent_definition_id` and `parent_run_id` columns are **soft-FKs**
  (no FK clause). Run history therefore survives the delete of its agent
  definition (see [agent-definition.md](agent-definition.md)). This is
  the same soft-FK discipline `audit_log.target_id` /
  `audit_log.parent_audit_id` follow.
- `cost` (`Numeric(12, 6)`) is set on a succeeded run; it is `0` for a
  model with no price.
- SQLite (the dev/test driver) returns naive datetimes from
  `timestamptz` columns; the chassis-wide "naive means UTC" convention
  applies (`meho_backplane.db.timestamps.as_utc` attaches UTC to them).
  PG returns tz-aware values (covered by the testcontainers
  replay suite).
- The reaper's `resume` policy is **at-least-once** by construction:
  the original worker may still be alive (network-partitioned,
  long GC pause) when the reaper clears its lease. The first defence
  is `heartbeat`'s conditional `UPDATE` (raises `LeaseLostError` so a
  partitioned worker stops on its next heartbeat). The second defence
  is the agent runtime's idempotency-friendly tool calls (G11.1's
  design constraint) — T4 does not enforce idempotency at the
  substrate, it is the agent author's contract.

## References

- Initiative #802 (G11.1 Agent runtime), Task #813 (T6). Parent Goal
  #800 (G11 agentic ops runtime).
- Initiative #804 (G11.3 Scheduler), Task #825 (T4 — lease/heartbeat
  + reaper).
- #1501 — wires `claim_lease` + the `_heartbeat_loop` sidecar into the
  run fire path (`backend/src/meho_backplane/agent/invocation.py`,
  `agent/invoke.py`) across the background loop, the inline SSE stream,
  and child `invoke_agent` runs, so the T4 reaper can reclaim a hung
  run.
- Migration `0017_create_agent_run.py` (T6 — table) +
  `0026_add_agent_run_lease_reaper.py` (T4 — lease columns); model
  `AgentRun` in `backend/src/meho_backplane/db/models.py`; service
  `backend/src/meho_backplane/operations/agent_run.py`; reaper
  `backend/src/meho_backplane/agent/reaper.py`.
- Lineage-key sibling: `audit_log.agent_session_id` (migration `0014`,
  G8.2-T1 #1009) — the column `agent_run.id` is consumed as.
- Failure-isolation precedent: `memory/expiry.py` (per-tick try/except
  + lifespan-owned sweeper) and `topology/scheduler.py` (advisory-lock
  single-flighting).
- Consumer doc: `agent-runtime-for-ops-spec.md` §P2 (the explicitly
  accepted `fail_into_audit` default).
- Tests: `tests/test_db_agent_run.py`,
  `tests/migrations/test_migration_0017_agent_run.py`,
  `tests/test_agent_run_lifecycle.py`,
  `tests/migrations/test_migration_0026_agent_run_lease_reaper.py`,
  `tests/test_agent_run_reaper.py`.
