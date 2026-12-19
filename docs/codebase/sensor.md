# Sensor entity + registry (deterministic check layer)

## Overview

A **Sensor** is the first persisted entity of the deterministic check
layer (Initiative #2416, Task #2503). One `sensor` row pins an
`(op + args + assertion + cadence + severity)` tuple that a runner (#2505)
evaluates on a schedule and a Dashboard (#2506) rolls up. The entity is
modelled on `ScheduledTrigger` (`db/models/scheduler.py`) — the durable-row mould —
but is a deliberately separate table: `ScheduledTrigger.agent_definition_id`
is `NOT NULL` with a real FK, so a trigger row structurally cannot carry an
op-based check.

The layer is deliberately minimal: a Sensor stores a **bounded** assertion
(one select stage feeding one typed comparator, validated by #2504's
`AssertionSpec`), never a free-form assertion language. Storage-only — the
model carries no transition logic; the admin service owns create/list/get/
delete, the runner (#2505) owns claim/advance/park and the result write.

Op-specific probe recipes live with their ops. One worth naming here:
health-checking a **strict-vhost appliance** (a service that vhost-routes
and 404s unless the request's `Host:` matches — e.g. VCFA behind a
NAT-alias IP before DNS exists). Pin a `net.http_probe` Sensor with the
`host_header` param so the probe dials the IP (what the allowlist gates)
yet sends the virtual host as the `Host:` header and TLS SNI; otherwise a
by-IP probe reads a misleading 404 / `tls_error` whether the service is
healthy or wedged. See `docs/codebase/connectors-net-diagnostics.md`
§ *Vhost-routed probes by IP*.

The built-in `net.*` checks are `safe` and need no approval: the probe
allowlist guards them. A connector operation with a parameter that holds
an address MEHO connects to (marked `x-meho-caller-address: true`, for
example `pfsense.diag.ping`) is at least `caution` and waits for
approval, so no Sensor can use it: a new Sensor on one is refused, and
the runner reports an existing one as `unknown` with the reason
`op_not_safe_at_dispatch`. See `docs/codebase/spec-ingestion.md`,
"Caller-address floor".

A second one watches MEHO itself: **loose audit rows** (#4670). The
`safe`, targetless op `audit.loose_rows` on `audit-integrity-1.x` lists
audit records whose parent row does not exist, and
`connectors/audit/sensor_template.py` holds the ready Sensor body (once
an hour; `$.recent_count` `gt` 0 → `degraded`, `gt` 10 → `critical`).
See `docs/codebase/audit_query.md` § *Loose rows: the standing check*.

## Key types

- `meho_backplane.db.models.Sensor` — the ORM row. 30 columns: identity
  (`connector_id` + `op_id`), `params`/`target`, `assertion` (JSON), the
  cadence union, `severity`/`for_seconds`, the confirmation knobs
  `retry_times`/`retry_backoff_seconds` (#2799, set at create; the edit
  path does not change them), the latest-result projection (including the
  soft-state window `pending_state`/`pending_count`), and
  `status`/`status_reason`. `pending_state`'s CHECK admits `CheckState`
  minus `skip` (`skip` is a rollup-side derivation, never an evaluation
  outcome); `_SENSOR_PENDING_STATES` derives from `CheckState` and is
  drift-guarded in `tests/test_db_sensor.py` against migration `0070`'s
  frozen literal.
- `SensorCadenceKind` (`interval` | `cron`), `SensorStatus`
  (`active` | `paused`), `SensorSeverity` (`degraded` | `critical`) —
  closed StrEnums with DB `CHECK`s. The five-state `last_state` vocabulary
  is **not** re-declared here — it is #2504's
  `meho_backplane.checks.assertions.CheckState`
  (`ok`/`degraded`/`critical`/`unknown`/`skip`); `ck_sensor_last_state` is
  populated from `CheckState`'s members and drift-guarded against them in
  `tests/test_db_sensor.py`.
- `meho_backplane.db.models.SensorResult` — the append-only per-tick evidence
  row (`sensor_results`, #2756); see **Per-tick evidence history**.
- `meho_backplane.checks.schemas` — `SensorCreate` (frozen, `extra="forbid"`;
  the `assertion` field is typed with `AssertionSpec`, so a bad select path
  or comparator is a 422 at the wire), `SensorRead`, `SensorListResponse`,
  plus the trend-query trio `SensorResultRead` / `SensorResultListResponse`
  (`{items, next_cursor}`) / `SensorResultsQuery` (frozen, `extra="forbid"`).
- `meho_backplane.checks.repository` — `create_sensor` (materialises
  `next_fire_at`), `record_sensor_result` (the one named projection write
  path, which also appends the history row when `record_history=True`), and
  `list_sensor_results` (the keyset trend read).
- `meho_backplane.checks.service.SensorAdminService` — tenant-scoped CRUD +
  `list_results` (the trend query) + the guard exceptions
  (`SensorIdentitySubForbiddenError`, `SensorOperationNotFoundError`,
  `SensorRequiresSafeOperationError`, `SensorNameConflictError`,
  `SensorConnectorMismatchError`, `SensorResultsCursorError`), each carrying an `error_code` the transports
  surface verbatim.
- `meho_backplane.checks.evidence_retention` — the lifespan-owned retention
  prune sweeper for `sensor_results` (#2756).

## Control flow

**Create** (`POST /api/v1/sensors` → `SensorAdminService.create`):

1. The wire schema validates the cadence union (`interval_seconds`
   5..86400 XOR `cron_expr` + timezone), parses the `assertion` into
   `AssertionSpec`, and caps its serialized size (≤ 8 KiB). It also
   refuses `reveal_secret` in `params` (`SensorParams` in
   `checks/schemas.py`; the edit body and the dashboard file use the same
   type). A Sensor runs with no person at the call and stores what it
   reads where operators, agents and service logins see it, so it always
   reads the default view, with secret values hidden. The runner takes the
   flag off the params of a stored row before each run, and
   `meho dashboard export` leaves it out of the file.
2. **Identity-attribution guard (#2699)**: `identity_sub` is the `sub` the
   runner dispatches — and audit-attributes (`AuditLog.operator_sub` /
   broadcast `principal_sub`) — every evaluation under. The service accepts
   only the `"__sensor__"` sentinel or the creating operator's own
   `created_by_sub`; any other value ⇒ 422 `sensor_identity_sub_forbidden`.
   The check runs first (a pure in-memory ownership check, no DB read) and at
   the **service** choke point — `SensorCreate` (Pydantic) cannot see the
   authenticated operator, so one place covers REST + MCP + CLI. This is
   attribution-only: `identity_sub` selects no credentials (the runner's
   downstream principal token is a separate axis, #2642).
3. The service parses `connector_id` into `(product, version, impl_id)`
   (`operations/_lookup.parse_connector_id`) and resolves the
   `EndpointDescriptor` via `lookup_descriptor` (the tenant's own
   connector row when it has one, otherwise the built-in row). No descriptor ⇒ 422 `sensor_operation_not_found`.
4. **Safe-only guard**: `descriptor.safety_level != "safe"` ⇒ 422
   `sensor_requires_safe_operation`. This is the create-time half of a
   two-point enforcement. The runner dispatches as a synthetic `USER`
   operator with no web session, so the policy gate
   (`operations/_validate.policy_gate`) follows the token rule: only a
   `safe` op runs at once, anything else would wait for approval. The
   runner does not leave it to that gate. It checks the safe floor
   itself before it dispatches (`checks/runner.py` `_safe_tier_floor`,
   "Dispatch identity"): a descriptor re-ingested above `safe` after
   create records `unknown` (`reason: op_not_safe_at_dispatch`) and the
   op does not run. A `safe` operation that its connector marks as a safe write
   (`declare_safe_writes` / `is_safe_write` in `meho_backplane.op_classes`, for example the
   GitHub ticket writes, which need no approval) is refused the same way:
   422 `sensor_requires_safe_operation` at create
   (`SensorRequiresReadOperationError`) and `unknown`
   (`reason: op_is_write_at_dispatch`) at dispatch. A Sensor runs only
   reads. The platform-level reporting/triage mitigation is #2702: a
   connector re-ingest
   that overwrites a pinned op's `safety_level` surfaces the diff — with
   each affected sensor's id/name/tenant_id, scoped to the ingest's
   tenant for tenant-scoped ingests — on the ingest result's
   `safety_changes` field (REST / job report / MCP) and emits an
   `ingest_safety_class_changed` warning per change, so the operator
   knows which sensors to re-audit (see
   `docs/codebase/spec-ingestion.md`, `IngestionResult`).
   A `safe` read whose call waits for a person on every call
   (`call_always_waits` in `meho_backplane.op_classes`, for example a
   `proxmox.api.get` of a file inside a guest) is refused too: 422
   `sensor_requires_safe_operation` at create and edit
   (`SensorRequiresNoPersonError`) and `unknown`
   (`reason: op_waits_for_person`) at dispatch, so a tick never adds an
   approval request.
5. **Connector fit check (#5858)**: when the body names a target, the
   service looks it up in the Sensor's tenant and checks the connector
   against the target's product and version (see **Connector fit** below).
   A connector that does not fit ⇒ 422 `sensor_connector_mismatch` (the
   validation-error list shape, `msg` is the plain warning), unless the
   body sets `force: true`. A target that is not found does not block the
   create; the runner reports it, as before.
   A target that has never answered ⇒ 422
   `sensor_target_never_answered`, unless the body sets `force: true`. A
   target has never answered when its stored probe result says
   `reachable: false` and no call that MEHO sent to it came back with
   success (`meho_backplane.targets.never_answered`, see
   `docs/codebase/targets.md`). When the connector does not fit either, the
   one `sensor_connector_mismatch` refusal names both warnings, so a retry
   with `force` does not skip one. The Targets page and the target's own
   page show the same warning.
6. `create_sensor` inserts the row, materialising `next_fire_at`
   (`now + interval_seconds` for interval; `next_fire_after(cron_expr, …)`
   for cron) so #2505's claim query (`status='active' AND next_fire_at <= now`)
   is uniform across kinds. A duplicate `(tenant_id, name)` ⇒ 409
   `sensor_name_conflict`.

**Result recording** (`record_sensor_result`, called by #2505/#2507/#2415-T3):
updates `last_value`/`last_evidence`/`last_evaluated_at` on every
accepted call, and commits `last_state`/`state_since` through the
**confirmation gate** (#2799, Nagios soft/hard states):

- `retry_times = 0` (default): every differing reading commits
  immediately — the pre-#2799 behaviour, bit for bit.
- `retry_times > 0`: a reading differing from the committed
  `last_state` opens (or advances) the soft-state window —
  `pending_state`/`pending_count` on the row. Same candidate again →
  count increments; `pending_count > retry_times` → commit
  (`last_state` flips, `state_since` = the commit-time `evaluated_at`)
  and the window clears. A different candidate mid-window (escalation)
  restarts the count; a reading equal to the committed state clears the
  window without committing. Symmetric in both directions (recovery to
  `ok` is confirmed too — deliberately unlike Nagios' immediate hard
  recovery, because the observed flap's second nuisance mail was a
  flapping all-clear); `unknown` participates like any state.
- A new Sensor starts as `unknown` with no `state_since`. When its first
  result is `unknown` too, the state does not change, but `state_since` is
  set to the Sensor's `created_at`: the `unknown` has held since then. So
  a Sensor that has a `state_since` always has a confirmed state. A
  `for_seconds` hold also counts from `created_at`. Such a Sensor alerts
  as `degraded` once `created_at` plus `for_seconds` has passed, so an
  old Sensor alerts at once and is not held again after an upgrade.

The gate lives in the repository function — not the runner task. Only
the central check loop calls it today; results from a remote runner are
stored apart and are not counted (not built yet). Returns `True` iff the *committed* state changed. A
monotonicity guard ignores a result whose `evaluated_at` is not strictly
newer than the row's last (a stale / reordered / duplicate persist),
leaving the projection untouched. Downstream, `state_since` marks the
*confirmed* transition instant, so a `for_seconds` hold measures confirmed
time on top of confirmation — count-based commit gate first, duration-based
hold second, two independent layers.

The projection (now including the soft-state window) is the current-state
fast path — but it is **no longer the only** record. Task #2503 originally
shipped it as "not a results table" (Decision D: a history table would
demand retention/pruning, speculative until asked for; #2799 annotated that
the consecutive-confirmation counter is carried as projection columns, the
#2327 `skip_count` precedent, not derived from history). Task #2756
(Initiative #2780) supersedes the "no history table" half: a post-incident
review needed "when did this first flap / how fast is it filling", and every
tick overwriting the projection had discarded exactly the history the runner
already computed. So `record_sensor_result` now **also** appends a per-tick
`sensor_results` row (see **Per-tick evidence history** below) **in the same
transaction** as the projection update, gated on retention being enabled —
history and projection can never diverge. The row records the *observed*
outcome of each evaluation (committed, soft/pending, or re-confirmed), so a
flapping reading that never commits still lands in history.

### A check that runs at a site (`runner_name`)

`sensor.runner_name` (nullable) names a runner of the same tenant. A Sensor
with a `runner_name` runs on that runner, never in the central check loop
while `RUNNER_CHECKS_ENABLED` is on (`claim_due_sensors` then leaves it out;
with the switch off the central loop runs it). Create accepts `runner_name` only when
`RUNNER_CHECKS_ENABLED` is on and the runner exists, is not revoked and
belongs to the tenant, and the op is one the runner can run unattended
(`checks/runner_binding.py`, 422 `sensor_runner_checks_disabled`,
`sensor_runner_unknown` or `sensor_runner_op_unsupported`). An edit, and a
Dashboard file import, of a bound Sensor refuse such an op too. The REST
body field is not nullable in the schema, so a typed client leaves it out
when unset. `meho sensor create --runner` and the MCP tool (input shown only
while the switch is on) set it. The runner's
results set the state through `record_sensor_result`, the same write path as
the central loop: see `docs/codebase/satellite-runner.md`, "Checks that run
at a site". The dashboard member view carries `runner_name`, and the console
row says "runs at: runner <name>". Every answer (REST, MCP, CLI JSON, the
dashboard member view) leaves `runner_name` out unless it is set and the
switch is on, so with the switch off the answers keep their old shape and
the console names no runner.

### Topology node binding (`graph_node_id`)

`sensor.graph_node_id` (nullable FK to `graph_node.id`, `ON DELETE SET NULL`)
pins a Sensor onto one tracked topology node instead of falling back to the
target's root node. At create time, REST (`POST /api/v1/sensors`) and
MCP (`meho_sensor_create`, only while `TOPOLOGY_ESTATE_GRAPH=true`) accept
either `graph_node_id` (UUID) or `graph_node` (live node name, UUID, or
canonical IP/FQDN/MAC/BIOS UUID), mutually exclusive. Blank, ambiguous,
unknown, stale, or cross-tenant references fail closed with 422
`sensor_graph_node_not_found`. Editing or clearing an existing binding is
REST-only (`PATCH /api/v1/sensors/{id}`): pass `graph_node_id` or
`graph_node` to rebind, or `clear_graph_node: true` to unbind; explicit
`null` values on pause/resume/rename keep the existing binding untouched.
`meho sensor create` has no flag for either field. Sensor answers on REST,
in `meho sensor list --json` and on MCP leave `graph_node_id` out while
`TOPOLOGY_ESTATE_GRAPH` is off. The CLI sends no binding field that the user
did not set.

A sensor without a binding counts in the health of its target's root node.
Its stored target name resolves by the target's name or alias, the same way
the sensor service resolves it.

### Connector fit (#5858)

`checks/connector_fit.py` answers one question: does the Sensor's
connector work with its target's product and version? The answer is
`SensorRead.connector_fit` (`SensorConnectorFit`: `target_product`,
`target_version`, `warning`, `matching_connector_id`). It is not a column.
`SensorAdminService.list_` and `create` fill it on every read, so a new
probe that changes the target's version shows in the next list.

- The target version is `resolve_target_version` (the probed version, else
  the version an operator set), the same value the dispatcher reads.
- The match is `connectors.resolver.connector_serves_target`: the
  resolver's own candidate filter (product equal, version inside the
  connector's `supported_version_range`). No second version check exists.
- The connector also fits when the resolver picks a subclass of its class
  for the target. The subclass runs the same operations, as the dispatcher
  does (for example a Sensor on `vault-1.x` and an OpenBao 2.x target,
  served by `OpenBaoConnector`).
- The connector named in the warning is the one `resolve_connector_or_label`
  picks for the target, when it is another connector. The resolver returns
  a class, and a class can also be registered as a fallback that accepts
  every version. So the id built from the class is checked with
  `connector_serves_target` first. When it does not fit, the warning says
  no connector fits.
- No warning when MEHO cannot tell: no target, a target not found, no
  product, an unknown version, or a `connector_id` with no registered
  class.

Targets are looked up once per name, in the Sensor's tenant, with
`targets.resolver.resolve_target` (name, then alias). The lookup runs
inside `structlog.contextvars.bound_contextvars`, so it does not leave a
`target_id` on the audit row of the list call.

Surfaces: the `connector_fit` field on REST and MCP, the `CONNECTOR` and
`TARGET` columns plus a warning line in `meho sensor list`, and the
`Target` column plus a warning under the operation on `/ui/sensors`.

### The rule runs over the full result (#4117)

MEHO shortens an operation answer that is over 50 rows or over 4 KB. The
caller gets a short summary and a handle to the stored full result (see
[`result-spill.md`](result-spill.md)). A long list keeps only counts
(`row_count`, `total`, ...). A big object with no top-level list keeps
only its small top-level values; nested objects such as a Prometheus
answer's `data` are gone (#4119).

The runner does not check its rule against that summary. Around its own
dispatch it sets `full_result_capture_var`
(`operations/reducer.py`), and the dispatcher fills the capture with the
full redacted payload just before the reduce. So the runner has two
views of one call: the normal shortened result, and the full payload
every other caller would read back through `result_query`. The
redaction and the credential scrub have already run on both, so the
check never sees a secret value. The store is not read: a sensor on a
deployment without a reachable result store evaluates the same way.

`_evaluate_result` (`checks/runner.py`) then decides:

- Not shortened (no handle): the result is the whole payload. Checked as
  before.
- Shortened: the rule runs over the full payload. A rule on the rows
  (`$.hosts[*].connected`, `all`) or on a nested list
  (`$.data.result[*].value_num`, `max`) reads `ok` / `degraded` /
  `critical` as it would on a small answer.
- The full payload cannot answer the rule (for example `missing key
  'row_count'`) but the summary can: the summary's outcome wins and the
  evidence carries `checked: "summary"`. This keeps a rule that reads the
  summary on purpose working. When neither view can answer, the evidence
  reason is the full payload's (the vendor data), not the summary's.
- The reducer refused the payload under its admission work limit
  (`RESULT_REDUCTION_MAX_*`; the handle's drill-in reason is
  `admission_limit_exceeded`): the answer is too big to check and the
  sensor reads `unknown` with `reason: result_too_large` plus the handle
  id and `total_rows`.

The evidence stays small: a breaching aggregate samples at most 5 rows,
as before (next section). The runner never evaluates the stored rows
through the handle, so the spill caps (`RESULT_HANDLE_MAX_SPILL_ROWS`,
`RESULT_HANDLE_MAX_RECORD_BYTES`) do not bound the check: the capture is
the payload as the handler returned it.

Tests: `tests/test_sensor_runner_full_result.py` drives the real
dispatcher with the production reducer and an in-memory store.

### Aggregate offender sample (#2976)

An aggregate assertion (`count` / `sum` / `max` / `min` / `any` / `all`)
collapses the selected rows to one number, so the evidence records only
`observed` — e.g. `{"aggregate":"count","observed":2,...}` says *two* series
breached but not *which* two. Once the condition clears that identity is
unrecoverable from the retained per-tick rows (the raw payload survives in
`audit_log.raw_payload`, but no operator/agent read surface exposes it). On a
**breaching** tick (`degraded` / `critical`) of an aggregate assertion the
evaluator (`checks.evaluate._with_offender_sample`) now attaches a bounded
`sample` of the selected rows to the evidence — at most
`_EVIDENCE_SAMPLE_LIMIT` (5) rows verbatim (prometheus series labels+value, or
the selected objects/keys for a JSON select), plus `sample_truncated: true`
when more were dropped. `observed` still carries the true aggregate. For
`gt` / `gte` the sample *is* the offending set; for `lt` / `lte` it is the rows
present (the breach being what is missing). `ok` / `unknown` ticks, scalar
(non-aggregate) assertions, and empty selections are untouched, so the common
healthy tick's evidence is byte-for-byte unchanged. The sample rides the same
evidence dict every surface already renders — the latest-result projection, the
per-tick `sensor_results` rows, the sensor detail view, notification mails
(clipped), and the investigator briefing — so no consumer needed a change.

### Count only the matching rows (`where`)

`select.where` (`checks.assertions.WhereSpec`) filters the selected rows
before a `count`: `{"field": "connection_state", "op": "ne", "value":
"CONNECTED"}` counts the hosts that are not connected. Rules:

- `where` needs `aggregate: "count"`; any other aggregate is a 422.
- `field` is one key name (no dots). `op` is `eq` or `ne`. The match is
  strict, like the `equals` comparator (`true` never equals `1`).
- Each selected row must be an object, or the outcome is `unknown`. A
  row without the field counts as `null`.
- The evidence gains `where` and `rows_checked` (rows before the
  filter). `observed` is the count after the filter. On a breaching
  tick the offender sample (previous section) holds the matching rows, so
  it names the hosts.
- A rule without `where` evaluates as before; its evidence
  has no new keys. Its stored form, export file and API replies have no
  `where` key either, so the file still imports on an older release.
- `value` is required; `null` is a valid value (it matches rows without
  the field). The CLI refuses a `where` without `value`, and an edit
  keeps a `value` of `null`.

Tests: `tests/test_checks_assertion_where.py`.

### A failed call names its status or phase

With the switch `CHECKS_FAILED_CALL_DETAILS` on (default off), when the
call of a check fails, the evidence of the run (`reason: dispatch_not_ok`)
also says what went wrong in the call. With the switch off, the evidence
is as before.

- An HTTP answer: `http_status` (for example `404`).
- No HTTP answer: `phase`. It is `connect`, `connect timeout`,
  `read timeout`, `write timeout`, `pool timeout` or `transport`. A failed
  certificate check stores `phase: connect`. So does a Kubernetes call that
  cannot connect (the client's `aiohttp.ClientConnectorError`).

The evidence never holds the path of the call. A path can hold a value
that must not be shown. The check already names its operation, and the
operation's id holds the path pattern.

How it works: the runner sets `failed_call_capture_var`
(`operations/failed_call.py`) around its dispatch. The error builders in
`operations/_errors.py` (`result_connector_error`, `result_connector_timeout`)
and the HTTP status mapper of the dispatcher call `note_failed_call` with the
error. So does the dispatcher when the repeat after a fresh sign-in gets the
"session ended" answer once more. The last noted call wins. The caller's result and the audit row stay
as they are.

The dashboard page (`/ui/checks/<id>`) and the check list (`/ui/sensors`)
show one line under the state, for example `Call failed: HTTP 404` or
`Call failed with no answer, at: connect`.

A connector that turns the HTTP answer into its own error type gives no
status. The line does not show for such a call. A check that runs on a
remote runner stores `reason: runner_error`. The line does not show for it.

Tests: `tests/test_sensor_runner.py` (the real dispatcher),
`tests/test_ui_checks.py` and `tests/test_ui_sensors.py`.

### Changes as events (#6180)

With `CHECKS_AGENT_EVENTS` on, `_persist_outcome` writes one
`check.sensor.changed` event in the same transaction as `last_state` when the
confirmed state changed. A reading held by the re-check window writes none.
With the switch off nothing is written. Payload: `docs/codebase/events.md`,
"Check events".

### Per-tick evidence history (#2756)

`meho_backplane.db.models.SensorResult` (`sensor_results` table, migration
`0071`) is an append-only `(sensor_id, evaluated_at, state, value, evidence,
reason)` row per non-stale evaluation. `sensor_id` is a real FK with
**`ON DELETE CASCADE`** — deleting a Sensor drops its history. Because the
monotonicity guard makes `evaluated_at` strictly increasing per sensor, it is
a total order the trend query's keyset cursor rides with no tiebreaker.

- **Retention is deploy-level**: `CHECKS_EVIDENCE_RETENTION_DAYS` (default 7,
  conservative single-digit) bounds row age; a lifespan-owned sweeper
  (`meho_backplane.checks.evidence_retention`, the #2547 announcement-sweeper
  mould) deletes rows past the window on `CHECKS_EVIDENCE_PRUNE_INTERVAL_SECONDS`
  cadence, gated by `CHECKS_EVIDENCE_PRUNE_ENABLED`. **`0` disables the feature
  entirely** — no rows are written (`record_sensor_result` skips the append,
  gated by the runner on the same setting), restoring the pre-#2756 latest-only
  behaviour. This deliberately diverges from the announcement/topology sweepers'
  `0`=keep-forever, because an evidence history that grows forever is the
  surprise #2756 exists to prevent.
- **When the evidence prune runs**: the interval counts from the **last
  recorded run**, not from pod start, so a pod restart does not start it
  again. One minute after a pod starts, the sweeper reads its newest
  `checks.evidence.prune` audit row within the last interval
  (`operator_sub='system:checks-evidence-retention'`, `method='INTERNAL'`,
  the system tenant id). Every run writes this row, also when it deleted
  0 rows. No such row: it runs at once. Otherwise it waits only for the
  rest of the interval, then runs once per interval. A future last-run
  time counts as due; a failed read logs
  `checks_evidence_retention_last_run_read_failed` and runs at once. Each
  start logs `checks_evidence_retention_scheduled` with `last_run_at` and
  `next_run_in_seconds`. The shared steps live in
  `backend/src/meho_backplane/loop_schedule.py`.
- **The trend query** (`SensorAdminService.list_results` →
  `repository.list_sensor_results`) answers the forensic question with binary
  filters only — `sensor_id` (exact), `from`/`to` (inclusive window), optional
  `state`, bounded `limit` — deterministic `evaluated_at ASC` ordering, and an
  opaque keyset `cursor`. Raw rows in a `{items, next_cursor}` envelope (#2742);
  the client aggregates. **No** server-side smoothing / downsampling / scoring
  — the `SensorResultsQuery` wire model is `extra="forbid"`, so an unknown
  filter param is a 422 (REST) / schema refusal (MCP), pinning that bound.
- **Tenant scoping**: `list_results` resolves the sensor within the caller's
  tenant first, so a cross-tenant sensor id returns `None` → 404
  `sensor_not_found` (never a 403, and never another tenant's history). The
  trend surface is own-tenant-only on all three transports (no platform-admin
  `tenant_filter`).

**Delete** is a hard `DELETE` (no tombstone) — a sensor carries no
fire-history the audit trail needs post-delete.

Surfaces: REST (`api/v1/sensors.py`, registered in `main.py`), MCP
(`mcp/tools/sensors.py`, auto-loaded), Go CLI (`cli/internal/cmd/sensor/`).
Each surface carries the four verbs — `list` / `create` / `delete` plus the
`results` trend query (#2756): `GET /api/v1/sensors/{id}/results`, the
`meho_sensor_results` MCP tool, and `meho sensor results <id>`. On MCP,
`meho_sensor_list` and `meho_sensor_results` wrap every string the target
sent back (`last_value` / `last_evidence`; `value` / `evidence` / `reason`)
in the untrusted-text envelope and carry `data_notice`. Both stay under
`RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES`: a page that does not fit loses
its last rows, says `delivery: partial`, and gives `next_offset` (list) or
`next_cursor` (results) to read on. A list page full at `limit` while more
sensors remain is also `partial` with `next_offset`, and a results page
with more rows after it is `partial` with `next_cursor`. One row too large on its own is refused
with `output_too_large`; the CLI and REST still read it. REST and
the CLI also carry **edit** (`PATCH /api/v1/sensors/{id}`,
`meho sensor edit <id>`; see **Edit** below). **Pause and resume** are on
all three surfaces (see **Pause and resume** below). A client cannot supply
`status` at create (a body carrying it is a 422).

**Pause and resume** (`PATCH /api/v1/sensors/{id}` with `{"status":
"paused"}` or `{"status": "active"}`, `meho sensor pause <id>` /
`meho sensor resume <id>`, MCP `meho_sensor_pause` / `meho_sensor_resume`,
all `tenant_admin`; code in `checks/sensor_pause.py`). A paused Sensor is
not claimed by the runner, so it makes no call to its target. The row, its
`sensor_results` history and its Dashboard memberships stay.

- `status` is sent alone. Mixed with other fields, it is a 422.
- Pause sets `status_reason='paused_by_operator'`. Resume sets
  `status='active'`, clears the reason, sets `auth_failure_count` to 0 and
  makes the Sensor due at once.
- Both are safe to send twice: a Sensor already in the asked status is not
  written again.
- The audit row (`op_id=sensor.edit` for REST, `sensor.pause` /
  `sensor.resume` for MCP) carries the status before and after.
- An edit that does not name `status` keeps a paused Sensor paused. Only a
  Sensor the runner parked for a broken cadence (`invalid_cadence:*`)
  becomes `active` again. A Dashboard file import that changes the Sensor
  follows the same rule.

**Run once now** (`POST /api/v1/sensors/{id}/run`, `meho sensor run <id>`,
`tenant_admin`, op id `sensor.run`; code in `checks/sensor_run.py`). The
route does not run the operation. It calls `accelerate_sensor_next_fire`
with `not_later_than=now`, so the runner claims the Sensor at its next tick
and runs it as on its schedule. It answers 202 with the Sensor id and its
`next_fire_at`. A paused Sensor is 409 `sensor_paused`; an unknown id or
the id of another tenant is 404. A Sensor that is already due keeps its due
time, so the call is safe to send twice. There is no MCP tool for it.

**Pause after refused logins** (`checks/auth_park.py`). When the credential
of a target is no longer valid, every run starts a new login that fails.
So the runner counts
the runs in a row where the dispatcher answered `connector_auth_failed`
(the run's evidence then carries `error_code`). The count is the column
`sensor.auth_failure_count` (migration `0164`). It reaches
`SENSOR_AUTH_FAILURE_PARK_THRESHOLD` (default 3): the runner sets
`status='paused'` with `status_reason='auth_failed:ConnectorAuthError'` and
stops calling the target. Only a run whose call to the target succeeded
sets the count back to 0; a timeout, another failed call or a run that
waits for a person (`op_waits_for_person`, no call is made) leaves it as it
is. The count,
the pause and the result commit in one transaction. After the commit, the
runner mails a warning (reason `target_credential_stale`,
`checks/park_notify.py`) to the `notify_email` of every Dashboard that holds
the Sensor. The mail uses the checks mail path: the recipient allowlist, the
`last_mail_*` columns of the Dashboard and the alert-mail audit row (see
`checks-notifications.md`). It does not depend on `CHECKS_AGENT_EVENTS`.
With `CHECKS_AGENT_EVENTS` on, the pause also writes a `check.sensor.parked`
event (same reason, `checks/events.py`) that an event trigger can match. A
resume re-arms the Sensor: if the credential is still stale, it is paused
again after the same number of refused logins.

A claimed evaluation can wait for a free slot (at most 16 run at once). Right
before it calls the target, it reads the Sensor's status again. A Sensor that
was paused or deleted in the meantime is not run, and no result is written
(log event `sensor_evaluation_skipped_not_active`).

**Edit** (`PATCH /api/v1/sensors/{id}` → `checks/sensor_edit.edit_sensor`)
changes a Sensor in place, so its id, its `sensor_results` history and its
Dashboard memberships stay:

1. The body (`SensorUpdate`, `extra="forbid"`) can change `name`,
   `connector_id`, `op_id`, `params`, `assertion`, the cadence
   (`cadence_kind`, `interval_seconds`, `cron_expr`, `timezone`) and
   `severity`. A field left out or sent as `null` keeps its value; an
   empty body is a 422. Sending `cadence_kind` clears the field of the
   other kind.
2. In one transaction: the shared connector-usage lock, then the row with
   `SELECT ... FOR UPDATE`, so two edits cannot overwrite each other.
3. The row merged with the body must be a valid `SensorCreate` (else 422
   `sensor_edit_invalid`), and its operation must exist and be a safe read
   — the same checks as create (422 `sensor_operation_not_found` /
   `sensor_requires_safe_operation`). A taken name is 409.
4. When a value really changes: the row is updated, `next_fire_at` is set
   to now (the runner checks it on its next tick), the soft-state window
   (`pending_state` / `pending_count`) is cleared because it was measured
   with the old settings, and a Sensor the runner had parked is `active`
   again (its new cadence passed the create check). `last_state` stays
   until that run. When nothing changes, the row is not written.
5. The route binds `audit_before` / `audit_after` with only the changed
   fields, after `scrub_secret_fields` hides secret-named values, so the
   audit row of the request (`op_id=sensor.edit`) carries the old and new
   values.

`identity_sub`, `target`, `for_seconds` and the retry knobs are not
editable. When an edit changes `connector_id`, `op_id`, `params` or
`assertion`, and `identity_sub` is another person (not the editor, not
`__sensor__`), MEHO sets `identity_sub` to `__sensor__` and adds the change
to `before` / `after`. So a Sensor never runs as a person who did not choose
its operation. The rule is one function,
`checks/sensor_edit.identity_after_change`; the Dashboard file import uses it
too (see "Export and import as a file").

A Dashboard has the same edit (`PATCH /api/v1/checks/dashboards/{id}` →
`checks/dashboard_edit.edit_dashboard`, `meho dashboard edit <id>`):
`add_sensor_ids` / `remove_sensor_ids`, `name`, `notify_email` (an empty
string turns mail off) and `notify_min_state`. The id stays. Adding a
member that is already there, or removing one that is not, changes
nothing, so the same edit is safe to send twice. An added Sensor that is
not in the tenant is 422 `sensor_not_found`; more than 200 members is 422
`dashboard_edit_invalid`. The audit row (`op_id=dashboard.edit`) carries
`before` / `after`, with `sensor_ids` as sorted lists when the members
change.

### Acknowledged findings (#4128)

A person can acknowledge a Sensor that is not green: until when, why
and who. Code: `checks/acknowledgement.py`, table
`sensor_acknowledgements` (migration `0144`), model
`SensorAcknowledgement`.

- **Create.** `POST /api/v1/sensors/{id}/acknowledgement`
  (`api/v1/sensor_acknowledgements.py`), `meho sensor ack`. Body
  `SensorAcknowledgementCreate`: `expires_at` (required, with a time
  zone), `reason` (`accepted_risk` / `fix_planned` / `false_alarm`),
  `note` (1..500 characters). Gate `require_approvals_access` (role
  `operator` or higher, or the `approver` flag, which MEHO keeps in the
  code and no role gives today) and `require_human_principal`: agent,
  service and runner tokens get 403, also with the `approver` flag.
  No MCP tool. Refusals: no or naive `expires_at` (422 at the body), an
  end time in the past or more than 90 days away (422
  `sensor_ack_invalid_end_time`), a green or never-checked Sensor (422
  `sensor_ack_not_failing`), an active acknowledgement already there
  (409 `sensor_ack_already_open`; a partial unique index on
  `sensor_id WHERE ended_at IS NULL` also stops a race), another
  tenant (404). The request's audit row (`op_id=sensor.acknowledge`)
  carries the new row under `after`.
- **Active** means `ended_at IS NULL` and `expires_at` in the future. Every
  reader checks the time itself, so an acknowledgement stops counting at
  its end time.
- **End.** `settle_acknowledgement` runs inside `record_sensor_result`,
  after the confirmation gate, in the same transaction. Past its end time
  it ends as `expired` (`ended_at = expires_at`); when the committed state
  ranks worse than `acked_state` (`ok`/`skip` < `unknown`/`degraded` <
  `critical`) it ends as `state_worse`. Each end adds an `INTERNAL` audit
  row (`operator_sub=system:checks-acknowledgement`, path
  `sensor.acknowledgement.expire` or `sensor.acknowledgement.end`) to the
  same transaction. So the expiry row is written at the Sensor's next
  result after the end time, not at the end time itself; a paused Sensor
  gets it only when it runs again. `record_sensor_result` returns a
  `RecordedResult` that says how the acknowledgement ended; the runner
  passes an `expired` end to `investigate_on_transition`, which mails
  that the acknowledgement ended when the Sensor still fails
  (`checks-notifications.md`).
- **Effects.** The advisory (`checks-advisory.md`) says `acknowledged`
  for a Dashboard whose every non-green member is acknowledged, and its
  warning comes back at once when the acknowledgement ends. The
  warning mail (`checks-notifications.md`) is skipped when every Sensor
  it is about is acknowledged, and comes back as an "acknowledgement
  ended" mail when the time is up and the Sensor still fails. The Dashboard detail
  (`DashboardMemberView.acknowledgement`, REST and `/ui/checks/{id}`)
  shows who, until when and why next to the real states. The rollup, the
  states and the investigator do not change.

### Export and import as a file

A Dashboard and its Sensors can move to another site as one JSON file
(`checks/dashboard_file.py`, `checks/dashboard_file_schemas.py`, routes in
`api/v1/checks_dashboard_files.py`).

- **Export** (`GET /api/v1/checks/dashboard-files/export?name=<name>`,
  `meho dashboard export <name> [--output <file>]`, role `operator`): the
  file (`format: meho-dashboard/1`) holds the Dashboard's description,
  `notify_min_state` and `investigator_prompt`, and for each member Sensor
  the fields of a create: operation, params, rule, cadence, severity,
  `for_seconds` and the retry settings. It holds no ids, no state and no
  mail address. Each Sensor's target is a placeholder: its target name at
  this site. Other keys of a stored target are left out.
- **Import** (`POST /api/v1/checks/dashboard-files/import`,
  `meho dashboard import <file> --map-target <placeholder>=<target>`, role
  `tenant_admin`): MEHO checks the whole file first and refuses it, with
  422 and one entry per problem, when a placeholder has no entry in
  `target_map` (`dashboard_import_unmapped_target`), a mapped target is not
  found (`dashboard_import_target_not_found`), an operation is not found or
  is not a safe read (`dashboard_import_unknown_operation` /
  `dashboard_import_unsafe_operation`), a connector does not fit its
  target (`dashboard_import_connector_mismatch`, unless `force`), or a new
  Sensor, or a Sensor the file moves to another target, is on a target that
  has never answered (`dashboard_import_target_never_answered`, unless
  `force`; a dry run says the same). Nothing is written then.
- Then, in one transaction with the shared connector-usage lock, Sensors and
  the Dashboard are matched by name in the tenant. A missing one is created,
  a different one is updated (like an edit: due at once, the soft-state
  window cleared; a Sensor paused by an operator or after refused logins
  stays paused, only one paused for a broken cadence becomes `active`), an
  equal one is not written. An update that changes the Sensor's
  `connector_id`, `op_id`, `target`, `params` or `assertion` follows the
  identity rule of an edit: when the Sensor runs as another person (not the
  importer, not `__sensor__`), its `identity_sub` becomes `__sensor__`. The
  Sensor's entry in the result then has `identity_sub_before` and
  `identity_sub_after`. The Dashboard's members
  become the Sensors of the file; a member that is not in the file leaves
  the Dashboard but is not deleted. The Dashboard's mail address stays. So
  the same file imported twice changes nothing the second time
  (`changed: false`). A name taken by a parallel write is 409
  `dashboard_import_conflict`; running the import again is safe.
- `dry_run` answers with the same result (what would be created, updated or
  left) and writes nothing; the request counts as a preview for the audit.
- The audit row (`op_id=dashboard.import`) carries the Dashboard name and
  id, `dry_run`, the `target_map` and what happened to each Sensor and to
  the members, and under `identity_sub` the before and after value of each
  Sensor whose identity the import set to `__sensor__`. It carries no
  params.

### Writes are for people

Sensor create / edit / delete / pause / resume / run now, Dashboard create /
edit / delete, the Dashboard import and a runner's check assignment
(`PUT /api/v1/checks/assignment/{runner}`) need a person with the
`tenant_admin` role, on REST and on MCP. The person check runs first: a
service, agent or runner login gets 403 `human_principal_required` whatever
its role, also with an empty body, and a person below `tenant_admin` then
gets `insufficient_role`. A body that is not JSON at all is a 422 from
FastAPI before any check, and writes nothing. The REST gate is
`require_admin_person` in `api/v1/_person_writes.py`. The MCP tools
(`meho_sensor_create` / `_delete` / `_pause` / `_resume`) declare
`person_only_check` and call `ensure_human_mcp_caller` in the handler. The
runbook template writes and the run reassign follow the same rule on REST,
MCP and the console (`require_ui_admin_person`). Reads are unchanged. The
tests are `tests/test_api_v1_authoring_person_only_writes.py`,
`tests/test_mcp_authoring_tools_need_a_person.py` and
`tests/test_ui_runbook_authoring_needs_a_person.py`.

## Dependencies

- **#2504** `meho_backplane.checks.assertions` — `AssertionSpec` (embedded
  at the wire) and `CheckState` (the five-state vocabulary). Hard
  dependency, already landed.
- `meho_backplane.scheduler.cron` — `is_valid_cron_expr`, `resolve_timezone`,
  `next_fire_after` (shared with the scheduler).
- `meho_backplane.operations._lookup` — descriptor resolution for the guard.
- Migrations `0064_create_sensor.py` (`down_revision="0063"`),
  `0070_add_sensor_confirmation_retries.py` (#2799 soft-state columns), and
  `0071_create_sensor_results.py` (`down_revision="0070"`, #2756 history table).
- **#2756** (Initiative #2780) — per-tick evidence retention + trend query;
  the retention sweeper reuses the #2547 announcement-sweeper mould.
- `meho_backplane.operations.reducer` — `FullResultCapture` /
  `full_result_capture_var`, the seam the runner uses to read the full
  result of its own dispatch (#4117).
- `meho_backplane.operations.failed_call` — `FailedCallCapture` /
  `failed_call_capture_var`, the seam the runner uses to read the status,
  or the phase, of a failed call.

## Known issues / boundaries

- **A Sensor's dispatch identity is not the row's `identity_sub`.** The
  runner attributes the evaluation to `identity_sub` (audit, tenant scope)
  but presents the check-runner *service principal*'s token downstream when
  `CHECK_RUNNER_CLIENT_ID` / `CHECK_RUNNER_CLIENT_SECRET` are configured
  (#2642, `auth/runner_identity.py`). The two are deliberately different:
  MEHO attributes to the Sensor, the credential store authenticates the
  principal. **Unconfigured, the runner presents no token at all** — so a
  Sensor whose target's credentials need an operator-context read evaluates
  `unknown` forever. That is the expected shape on a Vault deploy; on a
  `credentialBackend=gsm` deploy using per-operator WIF it is the failure
  mode `checkRunner.*` exists to fix (see `docs/deploying.md` § GSM).
- **A Sensor with no login on an SSH `about` read says "no login".** With
  no check-runner login, the call has no token and cannot read the
  target's secret. The `about` read of each SSH connector (`linux`,
  `bind9`, `hyperv`, `msad`, `pfsense`, `rke2`, `windows_dns`, `winsrv`,
  `wsfc`) then fails with `ConnectorLoginRequiredError`, and the Sensor
  reads `unknown` / `reason: dispatch_not_ok` with
  `dispatch_error: connector_error: ConnectorLoginRequiredError`. A real
  network failure or a failed sign-in is still
  `ConnectorUnreachableError`. The probe route is unchanged: it answers
  `reachable=false` either way. The fix for the Sensor is to give the
  check runner a login (see above).
- **What a check result keeps of a failed call.** When the call of a
  Sensor does not end `ok`, the result reads `unknown` /
  `reason: dispatch_not_ok`. Its `dispatch_error` holds the error code and
  the error class, for example `connector_timeout: ConnectTimeout`. When
  the error names no class, it holds the error code alone, for example
  `connector_http_403` or `unqualified_target_version`. A result with no
  usable error code gives `error`. The check result holds no error text
  (`_check_error_text` in `checks/runner.py`).

  MEHO keeps an error code or an error class name only when it is one word
  of ASCII letters, digits and `_`, with at most 64 characters, that does
  not start with a digit (`is_error_name` in `checks/runner.py`). A code
  that breaks this rule gives `error`. A class name that breaks it is left
  out of `dispatch_error`, and the code stays. Such a class name reads
  `error` only for a step of the run that raises and for the rule step.

  When a step of the run raises, the evidence holds `reason: dispatch_error`
  and the key `error` holds the error class. The log line
  `sensor_evaluation_raised` holds the Sensor id and the error class.

  When the rule step raises, the evidence holds
  `reason: assertion_evaluation_error`. For a stored rule that does not
  fit the rule format, the key `error` holds an error code and the error
  class, for example `extra_forbidden: ValidationError`. The code is the
  kind of the first error. The text holds no path, no key and no message.
  For any other error, it holds the error class (`rule_error_text` in
  `checks/runner.py`). A check on a remote runner uses the same helper and
  stores the same text.

  For a check on a remote runner, MEHO keeps only the leading error code
  or class name of the runner's error text, at the one place where the runner's results come
  in (`error_class_only` in `gateway/runner_checks.py`). The stored runner
  result and the key `runner_error` of the evidence hold this name. A text
  that does not start with an error name and a colon gives `error`.

  A target that is not found keeps MEHO's text (`reason: no_target`). The
  console pages, the mail and the investigator's briefing show the stored
  text.

  To see the full error, run the operation by hand:
  `meho operation call <connector_id> <op_id> --target <name>`. There is
  no setting for this.
- **A connector that refuses to execute must fail the dispatch, not
  return a reading.** The runner synthesizes only `unknown`, so a
  connector that answers `status="ok"` with a plausible-looking payload
  for work it never did makes the sensor state a lie. `net.*` shipped
  exactly that shape: a probe outside `MEHO_NETDIAG_PROBE_ALLOWLIST`
  returned `{"connected": false, "reason": "not_in_probe_allowlist"}`
  with `status="ok"`, so `$.connected` read `false` and the sensor
  flipped `critical` — indistinguishable from a genuine outage, with the
  `reason` dropped at the assertion select. Fixed connector-side in
  #2784 (the refusal is now the `connector_probe_refused` dispatch
  error, which lands here as `unknown` / `reason: dispatch_not_ok`), but
  the general hazard is a **connector contract** the checks layer cannot
  detect: a scalar assertion's evidence is `{path, aggregate, comparator,
  expect, observed}` and carries no sibling fields from the payload (only a
  breaching *aggregate* pulls a bounded `sample` in, #2976), so a
  reading-shaped refusal on a scalar probe has no in-band way to announce
  itself. See
  `docs/codebase/connectors-net-diagnostics.md` § *Refusal is a dispatch
  error, not a reading*.
- **An evaluation that is already running when an edit commits** still
  records its result, measured with the old settings. The run the edit
  makes due is not lost: the runner leaves a row due while its previous
  evaluation is running (it does not advance `next_fire_at`), so the new
  settings run on the first tick after that evaluation ends.
- The safe-only guard's descriptor read and the insert are in separate
  sessions (a TOCTOU window); acceptable because the runner re-asserts the
  safe-tier floor at dispatch, so a race that lands a non-safe
  descriptor records `unknown` rather than executing.
- **The `identity_sub` ownership guard (#2699) is create-time only.** No
  route sets `identity_sub` to a person: a create takes only `__sensor__`
  or the creator, a Dashboard file import creates with `__sensor__`, and
  an edit or an import that changes what a Sensor runs sets another
  person's identity to `__sensor__` (`identity_after_change`). So it covers
  every new row and every changed row, but any `sensor` row
  persisted *before* the guard landed with a spoofed `identity_sub` keeps
  dispatching (and audit-attributing) under it — no data migration
  normalises historical rows. Deployments that ran the pre-guard build
  should re-audit existing sensors' `identity_sub`. Dropping the per-row
  knob entirely (always dispatch as `__sensor__`) is the stronger fix but a
  breaking wire+schema change, deferred as a human decision.
- OpenAPI note: `AssertionSpec`'s `Field(gt=0)` bounds (e.g. the freshness
  comparator) are the first numeric `exclusiveMinimum` exposed through the
  API; `cli/api/snapshot-openapi.py` downgrades them to the OpenAPI 3.0
  boolean idiom so oapi-codegen can consume the snapshot.

## References

- Initiative #2416 (binding design), Task #2503, dependency #2504, parent
  goal #221. Runner #2505 (see `docs/codebase/checks-runner.md`, which
  also covers the #2763 evaluation-loop watchdog), dashboard/rollup
  #2506, investigator #2507 build on this storage shape.
- Mould: `ScheduledTrigger` (`db/models/scheduler.py`), `scheduler/` service/repo/
  schemas, `docs/codebase/scheduler.md`.
