# async-governed-dispatch — durable run handle (202 + poll) for long operations

## Overview

Async governed dispatch (#3079) lets a caller submit a governed operation
without holding the HTTP connection for the operation's full duration.
`POST /api/v1/operations/call` with `async: true` (and
`POST /api/v1/approvals/{id}/approve` with `async: true`) creates a durable
`operation_run` row, launches the governed dispatch on a background
`asyncio` task, and returns **HTTP 202 + a run handle** immediately. The
caller polls / cancels via the handle; the completed
`OperationResult` envelope is persisted on the row, so it survives a dropped
response.

Motivating incident: an 83s vendor call (OVF library-item deploy) held the
dispatch connection open; the client's network path dropped the 200
response, and the successful result envelope was lost — the audit log
records lifecycle events but not the full composite result envelope, so a
dropped response meant a lost result. Async mode eliminates that class: the
envelope is durable and re-readable via the handle.

Sync mode remains the default and is byte-identical to the pre-#3079 path —
async is strictly opt-in per request.

This reuses the *shape* of the `agent_run` durable-execution substrate
(durable row + lease/heartbeat + reaper — see
[`agent-run.md`](agent-run.md)) applied to a single governed dispatch
instead of an LLM tool-use loop. Two differences from `agent_run` are
load-bearing:

- **No `resume` in-flight policy.** A governed op can wrap a non-idempotent
  vendor write. Re-dispatching a half-executed write on pod death would
  double-execute it, so an orphaned run is **never** re-dispatched — the
  reaper drives it to `uncertain` (an operation that may change something) or
  `failed` (a read), an audited terminal state. This is the safe
  half of the acceptance criterion "survives pod restart via lease/reaper
  semantics **or** terminates into an audited terminal state — never
  silently lost."
- **Raw params are not persisted — only a `params_hash`.** A persisted
  params blob would be a new secret surface (the same posture `audit_log`
  takes), and because the run never resumes, nothing needs them
  re-hydrated. The running task holds params in memory for the one dispatch.

## Key types

- `OperationRun` (`db/models/agents.py`) — one durable row per async governed
  dispatch. Columns: `id` (the handle), `tenant_id` (FK), `identity_sub` /
  `identity_act`, `origin` (`direct` | `approval_resume`), `connector_id`,
  `op_id`, `target_name`, `params_hash`, `approval_request_id` (soft-FK for
  resume runs), `status`, `result` (the persisted envelope JSON), `error`
  (run-crash / reaper reason), `lease_owner` / `lease_expires_at`, and the
  `created_at` / `started_at` / `ended_at` timestamps. Table created by
  migration `0080`.
- `OperationRunStatus` / `OperationRunOrigin` — closed enums backed by DB
  `CHECK` constraints; drift-guarded against the migration's frozen tuples in
  `tests/test_operation_run_lifecycle.py`.
- `operations/operation_run.py` — the lifecycle service (a trim of
  `operations/agent_run.py`): create / get / list, the enforced state
  machine (`transition`, `ALLOWED_TRANSITIONS`), lease (`claim_lease`,
  `heartbeat`, `release_lease`), and the terminal helpers `succeed_run`
  (persists the envelope) / `fail_run` (records the crash reason) /
  `cancel_run` (operator-authorized). Every mutator flushes; the caller owns
  the commit.
- `operations/operation_run_service.py` — `OperationRunService`, a
  process-wide singleton holding the in-process task store. `submit_call` /
  `submit_approval_resume` create the row + claim a lease + launch the
  background task; `poll` / `list` / `cancel` are the read/cancel surface.
- `api/v1/operation_runs.py` — the `GET /runs`, `GET /runs/{handle}`,
  `POST /runs/{handle}/cancel` routes. Registered **before** the operations
  router in `main.py` so the literal `/runs` list route is not shadowed by
  the operations router's `/{descriptor_id}` catch-all.
- `operations/operation_run_reaper.py` — the expired-lease reclaim sweep
  (single fail-into-audit policy).

## Control flow

Async submit (`POST /operations/call`, `async: true`):

1. `post_call` strips the transport-only `async_` control and calls
   `OperationRunService.submit_call(operator, arguments)`. A call with
   `reveal_secret: true` in its params is refused first (HTTP 422
   `reveal_secret_with_async`; on MCP, bad input with the same reason).
   The answer says that MEHO shows secret values only in the web
   console, to a signed-in person ([approvals.md](approvals.md)).
2. `submit_call` computes a `params_hash`, inserts a `pending` row, and
   claims a lease under this worker's `"<hostname>:<pid>"` owner (one
   committed transaction), then launches a background task and returns the
   run id. The route answers `202` + `{run_id, status: "pending", async: true}`.
3. The background task (`_run_to_completion`) starts a heartbeat sidecar,
   transitions the row `pending → running`, then awaits `call_operation` —
   the **same** governed-dispatch path a sync request runs (identical policy
   gate, identical synchronous audit write). On return it persists the
   envelope and transitions `running → succeeded` (`succeed_run`). An
   unexpected raise (defence-in-depth) transitions `running → failed`.
4. The caller reads the durable outcome via `GET /operations/runs/{handle}`.

Who may read a run's result: only the person who started the run
(`operation_run.identity_sub`; for an async approve, the person who
approved). `run_result_visible_to` in `operation_run_service.py` is the one
rule. A run result can hold data that only its caller should see. It never
holds a value asked for with `reveal_secret`: such a call does not run in
the background. So for anyone else in the tenant
`GET /operations/runs/{handle}` answers with `result: null`, and the MCP
run check answers `unknown_run`. `GET /operations/runs` lists no results
for anyone.

Three operations that made a credential keep it out of their answer:
`vault.auth.approle.generate_secret_id` and `harbor.robot.create` store it
in Vault and answer with the place, and `vault.token.create` refuses every
call and names `vault.token.create_and_store`. A row stored by an older release can hold the value in
the answer field `secret_id`, `secret` or `client_token`. At each start,
`main.py` runs `clear_stored_credential_values`
(`operations/stored_credential_values.py`) after the approval clean-up. It
cleans each store on its own (`operations/stored_credential_stores.py`):

- `operation_run.result` and `approval_request.resume_result`: only rows of
  the connector each operation belongs to (`vault-1.x`, `harbor-rest-2.x`);
  the field under `result` gets `[REDACTED:secret_value]`.
- `audit_log.raw_payload` of a `DISPATCH` row of the operations whose
  payload names the connector of the operation (`connector_impl_id`,
  `connector_version`) and that holds the field: set to SQL NULL, the one
  change the append-only trigger allows.
- `agent_session_event.data` of a `tool_result` event of a hosted agent run:
  the field in the answer under `content` (an object or JSON text) gets the
  placeholder. The event keeps its place.
- `runbook_run_step_states.verify_response` and `.attempts` of a step whose
  check in its runbook template calls one of the operations: the field in
  `actual` gets the placeholder.
- `gateway_command.result` of the operations: the field gets the
  placeholder.

Every other field stays. The batch engine (`operations/_credential_rows.py`)
reads 500 rows per transaction in key order. It writes a row only when the
database's `md5` of each stored column is the one it read, so no
statement carries the value. The counts of a batch are added after its
commit. A store that fails is logged with its name and
the error type only (`stored_credential_values_store_failed`), and the next
store is cleaned. The step logs the number of changed rows per store and op
id (`stored_credential_values_cleared`). When a row changed or a store
failed, it writes one `INTERNAL` audit row with the same counts
(`operations.stored_credentials.clear`). It is safe to
run twice. A failure of the whole step is logged with the error type only
(`stored_credential_values_clear_failed`), and the start goes on.

Once a day, `operations/stored_answer_retention.py` replaces a stored
answer in `operation_run.result` or `approval_request.resume_result` that
is older than `OPERATION_RESULT_RETENTION_DAYS` (default 30) with a stub.
The stub keeps the state fields (`status`, `extras.execution_outcome`,
`extras.error_code`, and the next request id of a step that waits again)
and, for an `uncertain` outcome, `extras.retry: false` and a fixed
`extras.remediation` advice. It adds `extras.result_removed_note`. So every state rule reads the stub
like the answer. Details: `docs/architecture/keep-times.md`.

Async approve (`POST /approvals/{id}/approve`, `async: true`): the decision
is recorded + audited synchronously (unchanged), then
`submit_approval_resume` launches `resume_dispatch_after_approval` on the
background substrate and the route returns 202 + the handle. The
exactly-one-resumer claim (#2293) still guards the single execution, now won
inside the background task.

State machine (`pending → running → succeeded | failed | uncertain`, plus
`→ cancelled` from any non-terminal state):

- `succeeded` means the **run** completed and its envelope is durable —
  even when the envelope's own `status` is `error` / `denied` /
  `needs-approval`. The dispatch outcome lives in the persisted envelope,
  not the run status.
- `failed` is reserved for a run that never produced an envelope (worker
  died / reaped, or the dispatch raised).
- `uncertain` (#5025, migration `0139`) is the reaper's end for a dead run of
  an operation that may change the target: MEHO does not know if the change
  happened, so it is not `failed`, and it never runs again. The advice is the
  same as in the approval views: do not run it again, check the target first.
  A dead run that resumes an approved request is always `uncertain`. Any
  other run is `uncertain` unless its operation has `safety_level` `safe`;
  an operation that cannot be found counts as a change.
- Only the run's owner (`identity_sub`) or a person who is an admin in the
  tenant (the `tenant_admin` role or a platform admin)
  may cancel a run (`auth.operator.may_stop_run`); anyone else gets 403
  `operation_run_cancel_forbidden` with the rule in the detail, and the run
  goes on. An agent or service login cancels only its own runs.
- `cancelled` is best-effort: the durable intent is recorded; an in-flight
  task loses its lease on the next heartbeat and its result is discarded
  when it finalises against the now-terminal row (the dispatch's own
  synchronous audit row remains the record of what executed).

## Reaper

`operation_run_reaper` scans `status='running' AND lease_expires_at < now()`
on a fixed cadence (advisory-lock leader election per tick, `FOR UPDATE SKIP
LOCKED` claim, per-row savepoint isolation, one commit per tick — the same
discipline as the agent-run reaper) and drives each orphaned run to
`uncertain` (a change) or `failed` (a read) with a stable interruption reason, writing an internal audit row
(`operator_sub='system:operation-run-reaper'`, `run_id` = the operation-run
id, migration-`0034` audit correlation) in the same transaction. It never
re-dispatches. Gated on `OPERATION_RUN_REAPER_ENABLED`; started/stopped in
the `main.py` lifespan alongside the other background sweeps.

## Dependencies

- `operations/meta_tools.call_operation` — the governed dispatch the direct
  async path runs in the background.
- `operations/approval_queue.resume_dispatch_after_approval` — the resume the
  async approve path runs in the background.
- `operations/agent_run.py` + `agent/reaper.py` — the pattern reference (the
  durable-row / lease / reaper shape this substrate mirrors).
- `db/advisory.advisory_lock`, `db/engine.get_sessionmaker`,
  `settings` (`operation_run_*` knobs), `main.py` lifespan wiring.

## MCP: `call_operation` async mode (#3695)

The MCP `call_operation` tool has the same async mode. `async: true` calls
`OperationRunService.submit_call` and answers at once with
`status="pending"` and `extras.run_id`. Calling `call_operation` again with
the same `connector_id` / `op_id` and `run_id` reads the run through
`OperationRunService.poll` (tenant-scoped, like the REST poll route): a
running call answers `pending` / `running` with `extras.started_at`, a
finished call answers with its stored envelope. This is the route for long
multi-step calls made by an agent over MCP. Details:
[`mcp.md`](mcp.md#long-calls-call_operation-async-mode-3695).

## Waiting for a run to end (#5264)

A run check can wait for the run to end. `GET /operations/runs/{handle}`
takes `?wait_seconds=N` and the MCP check takes `wait_seconds`. Both call
`OperationRunService.wait_until_done` after the first read (the MCP check
first makes sure the run matches its `connector_id` / `op_id`). The answer
comes as soon as the run ends, or after N seconds with the run still
`pending` / `running`. `0` (the default) answers at once, as before.

- **Limit.** `MAX_RUN_WAIT_SECONDS` = 50, below the usual 60-second read
  limit of HTTP proxies. REST answers `422` above it; MCP answers `-32602`.
- **No connection or lock while waiting.** Each read opens and closes its
  own short session (`poll`). Between reads the wait only sleeps.
- **Fast wake on the same replica.** When this process runs the task, the
  wait uses `asyncio.wait({task}, timeout=...)`, so it wakes the moment the
  task ends. `asyncio.wait` never cancels the task, also not when the
  waiting request is cancelled, so a check that gives up never stops the
  run.
- **Other replicas.** When another process runs the task, the wait reads
  the row again every `wait_recheck_seconds` (2 seconds).

## Approvals that answer at once (#5110)

Three approve paths use `submit_approval_resume`:

- REST `POST /api/v1/approvals/{id}/approve` with `"async": true` (#3079):
  202 + `{run_id, status, async}`.
- REST `POST /api/v1/approvals/{id}/decide` with `"async": true`: 202 +
  `DecideAcceptedBody` (the decision fields of `DecideResponseBody` plus
  `run_id`, `status: "pending"`, `async: true`). A rejection ignores the
  switch. Without it, both routes run the operation before they answer,
  as before. `meho approvals approve` sends it (`--wait` waits by reading
  the request every few seconds).
- The console approve always starts the run in the background, waits at
  most one second, and the page then follows the run
  ([`approvals.md`](approvals.md), "Operator console").

The run row carries `approval_request_id`; the console finds the latest
run of a request through it (index `operation_run_approval_request_id_idx`).
`identity_sub` is the approver, so the "the run has ended" notice goes to
the approver.

## The console Run button answers at once (#5111)

The Run button on the operations page (`POST /ui/operations/call`) starts
the call with `OperationRunService.submit_call` (origin `direct`) and waits
at most one second (`wait_until_done`). It then answers with the run view
(`operations/_run_state.html`): the result when the run already ended, else
"The operation is running." The dialog asks `GET /ui/operations/runs/{run_id}`
every 3 seconds, which reads the stored run with `poll`, and stops at a final
state. The console cannot use `POST /api/v1/operations/call` with
`"async": true`: that route takes tokens, not the console's login cookie.

- **Same result view.** A stored result envelope (ok, error, denied, or
  awaiting approval) uses `operations/_result.html`, as the inline call
  did. A target that did not resolve (`target_required`, `no_target`, ...)
  is still the inline form error (HTTP 400), also when it shows up in a
  later ask. Bad `params` JSON is a form error before any run starts.
- **Final states.** A run that ended as `failed`, `cancelled` or
  `uncertain`, or as `succeeded` with no stored result, shows its own
  text and stops the asking. A run whose server died is driven to `failed`
  by the reaper, so the view never shows "running" forever.
- **Who reads it.** Only the person who started the run, and only a run
  with origin `direct`. Any other run id is 404.
- **One click, one run.** While the view has `data-run-lock`,
  `operation-run-lock.js` keeps the Run button disabled, and stops a
  second request from the Run form. It enables the button again when a
  final view arrives.
- **Form errors show.** htmx does not swap an error answer by default.
  `operation-run-lock.js` turns the swap on for an HTML answer with
  status 400 into the result region, from the Run form or from the asking
  view. The error view has no `hx-get`, so the asking stops and Run is
  enabled again.
- **Notice.** The running view carries `data-meho-watch-run`, so the
  "the run has ended" notice (`run-notices.js`, see
  [`approvals.md`](approvals.md)) tells the person when it ends, also after
  the dialog is closed. The dashboard's recent operations show the finished
  call.
- **Exception: `reveal_secret: true`.** Such a call runs inline in the
  route, as before. The REST and MCP routes refuse it with `async`, because
  the answer would be stored on the run.

## Synchronous path: caller gone (#3696)

Without `async: true`, the REST `/call` route and the MCP `POST /mcp` route
run the operation inside the request. If the client disconnects, the ASGI
server does not cancel the request, so the operation runs to the end. That is
on purpose: stopping a vendor call half way could leave a half-applied change.

Both routes wrap the work in `watch_caller(request.receive)`
(`operations/caller_gone.py`). It waits for the ASGI `http.disconnect`
message and stores the time. The dispatcher audit writer
(`_apply_contextvar_lineage_mirrors` in `operations/_audit.py`) copies it into
`payload["caller_gone_at"]` (ISO-8601, UTC) on every audit row written after
the disconnect. The key is absent when the caller stayed. The async path
does not need this: its outcome is stored on the run row.

## Known issues / notes

- **CLI verbs.** `meho operation call --async` sends `async: true`, accepts
  the HTTP 202 answer and prints the run id and the command to check it.
  `meho operation run-status <run id>` reads the run with
  `GET /operations/runs/{handle}`. It prints the state while the run waits
  or runs, the stored result when the run ended (the same render as
  `meho operation call`), and the reason for a `failed`, `cancelled` or
  `uncertain` run. The run state `succeeded` only says a result was stored:
  the stored `status` decides the output and the exit code. `--wait` checks
  again and again, each time with `wait_seconds=20`, until the run ends.
  Listing and cancelling runs have no CLI verb yet.
- **Pending rows are not reaped.** The reaper only reclaims `running` rows
  (a `pending` row has no lease window that matters). The task transitions
  `pending → running` within milliseconds of the row insert, so the window
  is negligible; mirrors the agent-run reaper's posture.
- **In-process task store is per-replica.** The durable row is the source of
  truth, so `poll` works from any replica, but the launching replica holds
  the live task. If that replica dies, the reaper (any replica) reclaims the
  row into `uncertain` or `failed`.

## References

- Issue #3079 (async governed dispatch).
- v0.1-spec §6 (audit is synchronous + append-only — preserved
  per-operation: a run is `succeeded` only after the dispatch's audit row
  commits).
- [`agent-run.md`](agent-run.md) — the substrate this mirrors.
- Migration `0080` — the `operation_run` table.
