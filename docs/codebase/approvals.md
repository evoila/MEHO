# Approvals (G11.2-T4 + T5; G11.7-T1 policy hardening; G0.20-T3 direct-op execute)

**Initiative:** #803 — G11.2 Agent identity + RBAC + approval;
#1397 — G11.7 Approval-policy hardening; #1500 — G0.20 v0.10.1 dogfood
hardening
**Tasks:** #817 (T4 — durable approval queue) + #818 (T5 — operator
surfacing channel) + #1401 (G11.7-T1 — queue humans, self-approval
guard, resume-target fix, write-op secret redaction) + #1503 (G0.20-T3
— execute a parked direct operator op on approve via every surface)

## Overview

Which calls wait for approval depends on the op's safety level and on who
calls it (an agent, a person, or a service account). The table in
[agent-permission-model.md](agent-permission-model.md#safety-levels-at-a-glance)
shows each case. In short (#3325):

- **A person in the web interface:** `safe` and `caution` run at once.
  `dangerous`, `destructive` and ops marked `requires_approval` wait.
- **Every call made with a token, and every agent:** MCP, the `meho`
  command line and REST, also with a person's own token. Only `safe` runs
  at once. `caution`, `dangerous` and `destructive` wait.
- **Service principals** (fixed automation): a standing grant can let
  `caution` and `dangerous` calls run; without one they wait. A person
  can also approve the operation list of one automation run once
  ([run-approvals.md](run-approvals.md)). `destructive` always waits for
  a person. MEHO makes no delete grant.

Since release 0.50 the level in force decides, by the policy model
(`decide_call`, see [policy.md](policy.md), "The decision of a call"). The
list above is the default policy; an admin's agent rules may let agents
run `caution` or `dangerous` at once.

A person approves or rejects a waiting request on **REST, the `meho`
command line and the web interface** only. Approve and reject have no
MCP path. Who may approve which request follows the approval groups (see
[The approval groups and how a person approves](#the-approval-groups-and-how-a-person-approves-3325)).
Two layers, one source of truth:

- **T4 owns the queue lifecycle** (`backend/src/meho_backplane/operations/approval_queue.py`):
  `create_pending_request`, `approve_request`, `reject_request`,
  `expire_stale_requests`, `withdraw_request`. Every mutation writes a
  synchronous audit row in the same transaction (the "request" row on
  create; the "decision" row on approve/reject/expire; the
  `approval.withdraw` row when the sender takes the request back).
  The queue is being split into parts under `operations/_approval_queue/`
  one part at a time. Its errors and their fixed texts are in
  `_approval_queue/errors.py`. Import them from `approval_queue`, as before.
- **T5 wires the operator surfaces on top:** `GET /api/v1/approvals/{id}`
  (inspect), the two read MCP tools `meho_approvals_list` and
  `meho_approvals_get` (see [MCP](#mcp-backendsrcmeho_backplanemcptoolsapprovalspy)), and
  `meho approvals {list,show,result,approve,reject,withdraw}` CLI verbs. Since #3758 no
  approval step is published to Broadcast. `record_approval_step_event`
  records `approval.{pending,approved,rejected,expired,withdrawn}` only for the
  paired add-on that asked (#3027); the audit log records every step; the
  agent waiter, the bell badge and the console read the stored row.
- **Who reads the `env` values of `linux.script.run`.** The REST list and
  detail (`GET /api/v1/approvals`, `GET /api/v1/approvals/{id}`) give a
  person's login the whole stored `proposed_effect` of a `linux.script.run`
  request. An agent, service or runner login gets it through
  `proposed_effect_for_agent`, the same as the MCP read tools: with the `env`
  names, without the `env` values (`_PERSON_ONLY_REST_CARD_OPS` in
  `api/v1/approvals.py`).
- **What the REST answer shows for the other ops**
  (`_proposed_effect_for` in `api/v1/approvals.py`). A person's login reads
  the stored `proposed_effect`, without the internal keys. An agent, service
  or runner login reads:
  - for `k8s.apply` and for each op that registered a text of what the call
    does (`has_effect_sentence` in `operations/effect_sentence.py`): what the
    MCP read tools return (`proposed_effect_for_agent`). For an op with a
    text this is the generic params echo while `PREVIEW_TYPED_WRITES` is
    off, and the card with the text (`what_it_does`) while it is on;
  - for every other op: the stored `proposed_effect` without the
    person-only keys (for example `credential_wait`), the internal keys
    and each key whose switch is off (`without_person_only_effect_keys`).

  These rules run first. After them, an operation can hide more details
  for the reader (`card_for_reader` in `operations/platform_admin_card.py`).
  The code has one such operation: the card of a `policy.apply` import for
  the whole install hides the details of other tenants. Only a platform
  admin who is a person, in a call of their own, reads them. Every other
  reader gets the same keys without these details.

The durable state is one `approval_request` row (table created by
`backend/alembic/versions/0023_create_approval_request.py`, T4 #817).

## Approval-TTL lifecycle (#2322)

Parked approvals expire on a TTL so a pending queue cannot grow without
bound. The lifecycle has two halves, both wired end-to-end by #2322 (the
`expired` status, the `expires_at` column, and `expire_stale_requests`
all pre-existed but had **zero production callers** and no park path ever
stamped a deadline — the machinery was shipped but inert):

1. **Stamp at park.** `create_pending_request` now stamps every parked
   row with `expires_at = created_at + APPROVAL_DEFAULT_TTL` (setting
   `approval_default_ttl_seconds`, default 14 days) so no row is ever
   parked with a null deadline. This covers **every** transport
   uniformly — REST, MCP, and run-bound dispatches all park through the
   dispatcher's `_handle_needs_approval` → `create_pending_request`, and
   the composite park path calls the same function. An explicit caller
   `expires_at` is honoured but **capped** at that same ceiling
   (`_bounded_expires_at`): the single configured TTL doubles as the
   upper bound, so a surface can ask for a *shorter* deadline (e.g. a
   preflight probe) but not an unbounded-lived one. There is deliberately
   no per-op TTL policy — one global default is the whole knob (substrate
   minimalism, #1177).

2. **Sweep periodically.** `operations/approval_expiry.py` runs a
   dedicated background sweeper (mirroring the sibling
   `agents/grant_expiry.py` and `memory/expiry.py` sweepers): a
   lifespan-owned `asyncio` task on a fixed cadence
   (`approval_expiry_tick_interval_seconds`, default 300s), gated on
   `APPROVAL_EXPIRY_ENABLED` so an operator running an external sweep does
   not double-expire. Each tick enumerates tenants and calls
   `expire_stale_requests` under a per-tenant **system operator**
   (`system:approval-expiry`, `OPERATOR` role) — the same per-tenant
   system-operator shape `topology/scheduler.py` uses, required because
   `expire_stale_requests` is tenant-scoped on `operator.tenant_id`. It
   is a *separate* loop from the cron/one-off agent scheduler
   (`scheduler/loop.py`), independent of `SCHEDULER_ENABLED`, because the
   established convention for a governance-surface expiry sweeper is its
   own opt-out + cadence.

**Legacy null-expiry rows.** Rows parked before #2322 carry
`expires_at IS NULL`. `expire_stale_requests` takes an optional
`default_ttl`; when the sweeper passes it, a null-expiry row is coalesced
against `created_at + default_ttl` (expressed as
`created_at <= now - default_ttl` so the predicate binds two plain
datetimes and stays dialect-portable, the same discipline the
grant-expiry sweeper uses) and, when that coalesced deadline has passed,
the row is expired and its `expires_at` is backfilled to the coalesced
value so the decision audit row and the persisted row agree. No schema
change or migration is needed — the coalesce lives entirely in the query
predicate.

Expired rows leave the default `?status=pending` view (the status filter
already excludes non-pending rows) and are visible under `?status=expired`
on every read surface (REST, MCP, UI queue). An `expired` row is
terminal, so it cannot be approved (the pending guard raises
`ApprovalRequestAlreadyDecidedError`) — an expired run-bound request can
never be claimed or re-dispatched (#2293).

**An approved request that nobody starts ends too.** The same sweep ends
an `approved` request whose run nobody claimed (`resumed_at` is empty)
within `APPROVAL_DEFAULT_TTL` after its decision
(`expire_unclaimed_approved_requests` in
`operations/approval_stored_values.py`). It moves to `expired` with the
same decision audit row, and its `expires_at` becomes the end of the time
it had to start (`decided_at + APPROVAL_DEFAULT_TTL`), so every surface
shows the usual expired reason. `end_run_input` runs on it: the encrypted
handoff row is deleted, each secret-named value of the stored params
is replaced by the marker, and the parent of a step of a multi-step
operation keeps only its op id (`resume_parent_without_inputs`). A claim of its run after that finds no
`approved` row and is refused; an agent that still waits for it reads the
usual expired answer (`approval_expired`). So a stored request keeps the
values of its call at most `APPROVAL_DEFAULT_TTL` after the decision.

**The start-up clean-up.** At every start, right after the release check
below, `hide_values_of_requests_that_cannot_run` reads every request that
is not `pending`, was never started (`resumed_at` is empty) and cannot
run: a rejected, expired or withdrawn request, and an approved
request of another release (an approval covers one exact release; without
a release identity no approved request counts). Each one gets the
`end_run_input` clean-up: its secret-named values and the param a
connector hides become the marker, the parent of a step keeps only its
op id, and its handoff row is deleted. This covers rows stored by an
older release, for example a `k8s.apply` of a Secret whose manifest is
still in `params`, or in the params of its parent. An approved request of
another release also ends as `expired` in the same transaction, with one
decision audit row and an `approval.expired` step event after the commit.
The audit row and the request read the same reason: `release_changed`
while its time to start had not run out, else `deadline_passed` (the audit
row then has no `reason`). So during a rolling update a MEHO that still
runs the older release cannot start a request whose inputs are gone: its
claim finds no `approved` row, and the database refuses any write that
sets `resumed_at` on a `rejected`, `expired` or `withdrawn` request (the
CHECK `ck_approval_request_ended_not_started`, migration `0184`). A claim
of an older release that read the row before the clean-up and writes after
it fails there. It reads 500 rows per
transaction, in the order of their id, writes only rows that change, and
logs the counts (`approval_stored_values_cleaned`). A failure is logged and
the start goes on.

## An approval covers one exact release (#5030)

A person approves one exact release of MEHO. When MEHO is updated, every
request that still waits from an older release ends, and the requester
asks again under the new release. MEHO is updated about every week, and a
request can wait up to 14 days, so an update often ends waiting requests.
This costs one more approval for a request that waits across an update.
It is the simple and strict choice.

**What MEHO records.** `create_pending_request` stores the running
release on the new column `approval_request.release_id` (migration
`0126`). The value comes from `version.running_release_id()`: the full
commit hash (`GIT_SHA`), plus the chart version (`CHART_VERSION`) when it
is set, plus a short digest of the installed connector packages (name,
version and wheel digest of each) when the image carries any. These are
the same values `GET /version` shows. So an image with the same commit but
a new chart, or a new, updated or removed connector package, is another
release, and the waiting requests end at its start.

**At start-up.** `main._run_lifespan_startup` calls
`approval_expiry.expire_approvals_from_older_release()`. For each tenant
it calls `approval_queue.expire_older_release_requests()`, which moves
every `pending` request whose `release_id` is not the running release to
`expired`. A request with no `release_id` (saved before this change)
counts as an older release, so the first start with this change ends it
too. The expiry reuses the TTL path (`_expire_request`): one
`approval.decision` audit row each, under `system:approval-expiry`, with
`reason: "release_changed"`, `request_release` and `running_release` in
the payload. A request already past its deadline expires as the TTL sweep
would expire it, with no extra reason. This runs whether or not
`APPROVAL_EXPIRY_ENABLED` is set: it is part of the approval rule, not the
TTL clean-up. A failure is logged and the start goes on; the check below
still stops any old approval from running. Right after it, the start-up
clean-up above ends every approved request of another release that was
never started, with the same reason.

**Before an approved run.** Both resume paths call
`approval_queue.refuse_resume_if_release_changed()` before they run
anything: the operator surfaces (`resume_dispatch_after_approval`) and the
in-process agent waiter (`agent/approval_wait.py`). When the request's
`release_id` is not the running release, the operation does not run and
the vendor gets no call:

1. The one-resumer claim (`claim_resume`) is taken, so the request can
   never run later. If another resumer took it first, the usual
   `already_resumed` result comes back. The claim winner then deletes the
   request's stored run input (`approval_handoff.discard`), the same as
   every other way a request ends. The claim itself already replaced the
   secret fields of the stored params with a marker (see "The params hash
   on requests and audit rows").
2. One audit row records the refusal: `path = "approval.resume"`,
   `status_code = 409`, `result_status = "release_changed_while_waiting"`,
   both releases in the payload.
3. The caller gets a `denied` result with
   `error_code = "release_changed_while_waiting"`, and the refusal is
   stored as the request's run result. So every read surface shows
   `result_state = "failed"` with that error code.

The same three steps (`approval_queue._refuse_resume`) record a run
refused because its target changed or no longer resolves
(`refuse_resume_if_target_changed`, see
[An approval covers one target and one preview](#an-approval-covers-one-target-and-one-preview)).
The audit row then carries `result_status = "target_changed_since_approval"`
or `"target_gone_since_approval"` and the `target_id`.

This covers a request that was approved just before an update and had
not run yet. A remote-write mint for a satellite runner checks the same
rule: an approval from an older release mints nothing
(`REMOTE_WRITE_GATE_UNSATISFIED`). Like the other refused remote-write
mints, the refusal writes one audit row, and the approval stays unused.

**No release identity.** A build with no `GIT_SHA` (or `GIT_SHA=unknown`)
has no release identity. Only local development runs like this; every
published image sets `GIT_SHA`. Then MEHO stores no `release_id`, ends no
request at start-up, and refuses no run. The start-up check logs one
`approval_release_binding_off` warning so this is visible. A request made in such a run has
no `release_id`, so the first start of a real release ends it.

**What the requester sees.** The read views (REST
`ApprovalRequestView`, the MCP approvals tools, the console) carry three
added fields: `release_id`, `expired_reason` (`deadline_passed` or
`release_changed`, only for an `expired` request) and `expired_message`,
a plain sentence with the advice to ask again. `meho approvals show`
prints `Release:` and `Expired:` lines. The reason is read off the row and
not stored: only the start-up expiry ends a request before its deadline,
so an `expired` row with `decided_at < expires_at` expired because the
release changed. The console modal shows such a request with the time
the update ended it (`decided_at`), not the deadline it never reached.
An expired request that was approved first keeps its reviewer. The
console names that person as the one who approved it: the modal reads
"Expired · approved by X" and the list row reads "approved by X".
For a run MEHO refused before it ran, the console says why (MEHO was
updated, the target changed, the target is gone, or the preview changed),
that the operation did not run, and that the requester must ask again; it
does not say the operation ran and failed. The sentences are in
`ui/routes/approvals/render.py` (`RESUME_REFUSAL_MESSAGES`), keyed by the
error code of the stored result.

**During a rolling update.** The chart's default update strategy is
`Recreate` (#5024): the old pod stops before the new pod starts, so this
does not happen. With `updateStrategy.type: RollingUpdate`, for a short
time old and new pods run side by side. A new pod ends the waiting requests it finds when it starts. A
request that an old pod saves after that point still waits; if it is
approved, a new pod refuses to run it. Once both releases have this
check, an old pod also refuses to run a request made by a new pod. In both cases nothing from the wrong release
runs; the requester asks again.

**Later, not built yet: a finer binding.** Each operation could get an
execution version: a checksum of its handler code, the shared code it
uses, its schemas, its risk level, its approval flag and its steps. Then
an update would end only the requests whose operation changed. That needs
its own design.

## An approval covers one target and one preview

A person approves one call against one target, as it is set up when the
request is made. Every approved run checks this right before it runs: the
operator surfaces (`resume_dispatch_after_approval`), the in-process agent
waiter (`agent/approval_wait.py`) and the re-run after a failure
(`approval_rerun.py`). The checks live in
`operations/approval_resume_checks.py`.

**Target settings.** `create_pending_request` stores
`approval_request.target_hash`: a SHA-256 over the target's connection
fields (`TARGET_HASH_FIELDS`). When the call named a per-call host
(`fqdn`), that host is in the hash (`park_time_target_hash`). The one
reader of this record is `recorded_target` in
`operations/approval_resume_checks.py`. It answers "no target" (no id, no
hash, `call_target` of `{"fqdn": null}`), "a recorded target" (an id, a
hash, `call_target` of exactly `{"fqdn": host or null}`), or "broken". A
broken record, also a target with no recorded hash, does not run: it is
refused with `target_not_recorded`. A hash that differs gives
`target_changed_since_approval`; a target that no longer resolves gives
`target_gone_since_approval`. Nothing is sent, and the requester asks
again. A rename, new aliases, notes or a new detected version do not
change the hash. The full rule is in "Per-call `fqdn`" further down.

**The view of the one who asked.** An MCP session with a connector list
(a profile of `MCP_CONNECTOR_PROFILES`) sees only the targets of those
connectors. The request records the profile of the session that asked, in
its record of who asked (`mcp_profile` in `requester_subject`,
`operations/secondary_target_policy.py`; `null` for a session with no
profile). `rehydrate_resume_target` loads the target with the view the
request saved (`asker_view` in `targets/caller_view.py`: the recorded
profile and the connector list a hosted agent's request stored), whoever
runs the request: a person in the web console, the agent's own wait or
the re-run. A target whose connector is outside that view (for example
its preferred connector changed while the request waited) is answered
like a target that does not resolve (`target_gone_since_approval`), and
nothing is sent. A request with no
readable record of who asked, or whose record has no `mcp_profile` (a
request made before v0.50.0), does not run: the answer has
`reason_code = "requester_record_missing"` and asks for a new request. So
does a request whose stored `mcp_profile` cannot be the name of a profile,
for example an empty text (`is_profile_name` in `mcp_profile_config.py`).
A name that can be a profile, but that the install does not have any
more, sees no target: the answer is the one of a missing target. This
holds for a request with no target too, because its steps and its handler
look at targets the same way: a step and a child call are judged as the
rebuilt login with its profile (`run_step_caller`), and an operation that
finds its target from its params looks it up with that profile
(`seen_by_caller`, which asks `target_viewer`). Five operations of the
target registry do that: `targets.update` and `targets.remove` (the
handler, the preview and the card warnings), `targets.probe` (the dispatcher, which finds the target its `name`
param names, and the handler, `_row_of` in
`connectors/targets/probe.py`), and `targets.mark_high_risk` and
`targets.unmark_high_risk` (`_find` in
`connectors/targets/high_risk_ops.py`). A target outside the profile gets
the answer of a missing target there. The row is not changed, no probe is
sent and no probe result is stored. `targets.update` and `targets.remove`
read the row with a lock (`for_update=True`), so the row that is changed
is the row that was checked.
One function rebuilds the login for every reader of the record
(`_rebuilt_asker`): the run, the step checks, the re-run and the check of
the one who asked on a second target. It gives the login the kind of
session the request records, and the Platform Admin flag of a person's
record; an agent or service record and a record with no flag give no
Platform Admin. So a step or a child call of a Platform Admin's approved
run is judged as a call of an Admin of the tenant. The record of who asked
is MEHO's own record, the one record (`requester_of`): `requester_record`
for a person or a service login, `agent_requester_record` for an agent. A
`requester` block that an operation puts on the card is never read as it.
A step of the run that the profile of the one who asked refuses gets a
refusal text that names no profile (`text_for_others`).

`seen_by_caller` applies the whole view of the caller. Next to the
profile, that is the connector list of a hosted agent
(`targets_within_limit` in `operations/_target_connector_limit.py`; the run
of an approved request binds the list its request stored). A hosted agent
that may use only the target registry gets, for the id or name of a target
of another connector, the preview and the answer of a missing target, with
no name and no host of that target.

Every lookup of a target uses the bound view of the caller; see "The view
of the targets that every lookup uses" in `docs/codebase/targets.md`. A
test reads the source and keeps this true
(`tests/cross/test_target_lookups_use_the_caller_view.py`).

The saved record counts whoever runs the request. An operation that
checks the policy of the one who asked on a second target
(`secondary_target_refusal`, for example `targets.probe` on its named
target) reads the saved record also when the person who asked approves
the own request: that person has another view in the web console than
their MCP session had.

The checks that run right before the run build the preview and the card
again (`refuse_resume_if_preview_changed`, and the same checks of the
re-run). They run with the one who asked bound (`checks_as_the_asker`), so
they find a target the same way the run does. A target outside the
profile and a deleted target give the same answer, in the checks and in
the handler.

The profile is part of the stored record only. No approvals read shows
it: `card_for_reader` (`operations/platform_admin_card.py`), the one place
that shapes a stored card for the REST routes, the MCP approval tools and
the web console, takes `mcp_profile` out of each record of who asked
(`card_without_asker_profile`). No text that another login reads names
the profile either. When the profile of the one who asked refuses a
second target, the reason on the card
(`permission_preflight.requester_reason`) and the answer of the approved
run to the one who approved say "the MCP profile of the session that asked
does not allow it" (`_refusal` with `for_others` in
`operations/secondary_target_policy.py`).
Tests: `tests/test_approved_run_asker_mcp_profile.py`, and for the
operations of the target registry `tests/test_targets_high_risk_ops.py`
and `tests/test_targets_probe_caller_view.py`.

Both resume paths call the check through
`refuse_resume_if_target_changed`, which records a refusal the same way as
the release refusal (see "Before an approved run" above): the one-resumer
claim is taken, so the request never runs later; the stored run input is
deleted and the secret-named params are hidden; one `approval.resume`
audit row carries the error code as `result_status`; and the refusal is
stored as the request's run result, so REST, MCP and the console show
`result_state = "failed"` with that error code. The re-run after a failed
run calls `rehydrate_resume_target` directly and records its own refusal
(`approval.rerun`).

**Preview.** A request with a `preview_hash` (every `destructive` request)
builds the preview again with the target and params of the run
(`preview_changed_since_request`). When the hash differs, or the preview no
longer builds, the run is refused with
`error_code = "preview_changed_since_approval"`. The one-resumer claim is
already taken at that point, so the refusal is stored as the request's run
result and the request never runs later.

**Object.** The preview hash of a typed or multi-step op covers the call's
parameters, not the object they name. So, for the same requests (a
`preview_hash` is stored), MEHO also builds the approval card again right
before the run, against the live system, and compares the object the card
names (`proposed_effect.blast_radius.object`) with the live one
(`operations/approval_object_check.py`, `object_changed_since_request`):

- The card has an `id` or `key`: the live object must have the same value.
  Keycloak user, group and client deletes by name, Harbor robot deletes.
- The card has no id or key: the live object must have the same fields,
  without counts and yes/no flags. pfSense alias, gateway and static-route
  deletes, DNS record deletes, a Vault secret path, a Kubernetes Secret.
- The card lists the record values the call removes (children of kind
  `record_value`: the BIND9 and Windows DNS delete and remove cards): the
  live card must list the same values, in any order. `card_object` adds
  them, sorted, to the object as `record_values`. So a delete approved for
  value X is refused when the live value is Y. A BIND9 delete with a pinned
  `rdata` removes only that value, so its other values do not count.
- The card says the object is absent (`present: false`, an empty id, or a
  `match_count` of zero; the approver saw "nothing to delete"): the live
  card must say so too. An object that appeared under that name since the
  request refuses the run (`REASON_APPEARED`). The DNS cards (BIND9 and
  Windows DNS) name the record set, so their object stays the same with or
  without records; `match_count` says how many values the call removes,
  and `card_object` keeps a zero as `present: false` on the object. For a
  BIND9 delete with a pinned `rdata`, the count is the values equal to it,
  not the sibling values the children list.
- The live card says the object is gone: the run goes ahead and the
  handler answers "already absent" or "not found" itself.
- A card says the object is there (`present: true`), but its id or key
  has no value: the run is refused (`REASON_UNREADABLE`). MEHO cannot
  compare the object, so it is not read as absent.
- The card does not build now (the op does not resolve, the builder
  declines, or it fails while reading, for example a user is found but
  the read of their groups fails): the run is refused
  (`REASON_UNREADABLE`). MEHO cannot tell which object the handler would
  find, so an unreadable object is never treated as the approved one, and
  not as a gone one either. A builder that declines for an absent object
  (pfSense) refuses the run too; a new request is then refused at park
  time with `blast_radius_required`, which tells the requester the object
  is not there.

A changed, appeared or unreadable object refuses the run with
`error_code = "object_changed_since_approval"`; `extras.reason` says
which. The refusal is stored as the run result like the preview refusal.
A request without a card object (no blast radius) is not checked. The
re-run path reports the three checks as `target_changed`,
`preview_changed` and `object_changed`.

**State on the card.** Some approval cards show the object as it is now,
next to what the call changes (for example the roles a user has now). A
connector registers such an operation with `register_state_pin(op_id,
card_key)` (`operations/approval_state_pin.py`). The card holds the state
under `card_key` and says `<card_key>_available: true`. Right before every
approved run, with or without a preview hash,
`state_changed_since_request` builds the card again and compares the
state:

- the same state: the run goes ahead;
- another state: the run is refused (`REASON_STATE_CHANGED`: "The object
  changed since the approval; send the request again.");
- the approved card did not show the state (MEHO could not read it when the
  request waited, or the request is older than the card), or MEHO cannot
  read it now: the run is refused (`REASON_STATE_UNREADABLE`).

A connector can name the part of the state that the run compares with
`register_state_pin(..., compared=<function>)`. Keycloak's
`group.member.add` compares only the group id and its roles, not the
member list. A re-run after a first run that failed part way is refused
when the first run already changed the object.

The refusal has the `object_changed_since_approval` error code, in the
shared resume check and in the re-run (`object_changed`). The Keycloak
writes that use it are listed in
[connectors-keycloak.md](connectors-keycloak.md#writes-that-are-changes-of-rights).

## Making or changing a target always waits for a person

`targets.register` and `targets.update` both need approval
(`requires_approval`), and their `host` and `fqdn` carry the address
marker (`x-meho-caller-address: true`). So every call of them waits until
a person with `tenant_admin` approves it, whoever makes it: an agent (also
with an agent grant), a service login (also with a standing grant, or in a
run with a run approval) and a person with a token. Only a person in
the web console writes a target at once. A settings file that adds or
changes a target is applied only in the web console
([settings.md](settings.md)). The approval card shows the
values the person must see: for a new target every sent field, also each
`extras` key and value; for a change the old and the new value of each
sent field. Values under a secret-like name are hidden. Details:
[targets.md](targets.md).

## The params hash on requests and audit rows

Two kinds of rows carry a keyed hash of a call's params:

- **The approval request** (`approval_request.params_hash`) binds the exact
  call. It is HMAC-SHA256 with a server key over every value
  (`compute_params_hash` in `operations/_validate.py`). Before an approved
  call runs, MEHO checks the params against it (`params_hash_matches`), so a
  call that changed any value, a password too, does not match.
  The request also keeps the params themselves, because MEHO runs the
  approved call with them:
  - These calls keep the params, and the params of a parent multi-step
    call, only in the encrypted one-time handoff (`approval_handoff`):
    - a call of class `credential_write` or `credential_use`;
    - a waiting plain step of a multi-step operation of one of these
      classes;
    - a `k8s.apply` whose manifest holds a Secret or a secret-looking
      value (the param a connector declares with
      `declare_hidden_stored_param`);
    - a call whose params, or whose parent's params, hold a value under a
      secret name, at any depth (`holds_secret_named_value` in
      `operations/approval_queue.py`). The name rule is the one of the
      broadcast scrub (`password`, `licenseKey`, `client_secret`, ...). A
      string (also an empty one), an object or a list under such a name
      counts. A number counts only when the name names the secret
      itself (`number_name_is_secret` in `broadcast/events.py`): its
      last word names the secret (`password` yes,
      `password_max_age_days` no), also after a last word that only
      marks another copy (`password_confirm`, `password_new`,
      `password_1`), or it is a bare `community` in an SNMP place or the
      name of a name/value pair. `true`, `false` and `null` never count.
      The card of the waiting call uses the same rule, so a number that
      keeps the params in the store is hidden on the card too. A text
      param counts too when the text step of the answers changes it
      (`hide_secret_text_leaves` in `redaction/secret_text.py`): a JSON,
      YAML or XML text with a secret-named field, such as a ConfigMap
      entry of a `k8s.apply` manifest. The text step also hides a name of
      a Secret under a secret-named key, so four everyday shapes are kept
      in the store too, although they hold no secret value: the `secrets`
      list of a ServiceAccount, `imagePullSecrets`, a volume with
      `secret: {secretName: ...}`, and a Helm values text with
      `existingSecret`. A key that is no secret name stays on the row:
      `envFrom.secretRef`, `valueFrom.secretKeyRef`, the `tls.secretName`
      of an Ingress and the `secretName` of a cert-manager Certificate. A
      text with a character the YAML reader cannot encode (a lone
      surrogate) is hidden whole, so it is kept in the store too. The
      card of the waiting call runs the same text step after the
      value-shape engine (`_redact_echoed_params` in
      `operations/_preview.py`), over the card a connector's preview
      builder makes, and over the error text of a preview that failed, so
      the card and the warning log show the text with the value of a
      secret-named field hidden. The check and the card read a text in a
      worker thread, as the answer path does, so a large text does not
      hold up other requests.
    - a call whose params, or whose parent (its params, saved state and
      saved steps), hold a secret part of an address, in a value or in a
      key at any depth (`holds_address_secret` in
      `redaction/address_secret.py`). The secret parts are: the user
      part before the host of an address with a scheme or that starts
      with two slashes; a user name and a password before the host, also
      in an address that has no scheme; and the value of a query parameter
      with a secret name (`token`, `sig`, `signature`, `password`,
      `api_key`, ...), with `&` or `;` between the parameters. A text
      with a list of addresses (`,`, `;` or `|` between them) is read
      address by address. An operation that takes a secret in any other
      part of an address declares that param with
      `declare_hidden_stored_param`. This check also runs in a worker
      thread.

    The row keeps no params (`params` is NULL), and the parent of a step
    keeps only `op_id` and `request_sent`, also when the request is
    approved and never runs. The stored card (`proposed_effect`) shows
    no such input either (`card_without_secret_inputs` in
    `operations/approval_card_inputs.py`): its params echo shows each
    secret part of an address as `[REDACTED:url_secret]` and a declared
    param as `[REDACTED:param_name]`, and a card text that repeats an
    input text with such a part, or only the address inside it, shows it
    with the secret part replaced. Every other card text is read for a
    secret part of an address too, so an address that the preview parsed
    out of quotes or escapes (YAML in single quotes, JSON with `\/`) shows
    it replaced. This holds for every form in the list
    above. Two map keys that read the same after the replacement stay
    two entries: the later one gets ` (2)` at its end. What MEHO itself
    writes on the card keeps its value: who asked and through which
    tool, and the `grant` block of the preview.
    When this changes the `preview` of the card, the stored card says so
    (`stored_preview_differs: true`), and the handoff also keeps the
    `preview` as it was built. The approved run reads that one
    (`approved_card`), on the operator's run and on the agent's own run,
    so it acts on the values of the call as the caller sent them. A run
    that does not find it does not start.
    The approve checks still decide on the call as it was sent. When the
    row keeps no params, the card holds what the checks of a change of
    rights read from them (`call_facts`: whether the operation's params
    check passed, and the login and the group the params name;
    `call_facts` in `operations/grant_approval.py`). The check of whether
    the call can still run (`register_nobody_approves`, the policy
    import) reads the params and the built preview from the handoff and
    leaves them there (`stored_call_cannot_run` in
    `operations/approval_stored_call.py`). When it cannot read them, or
    when the card shows another preview and the built one is not in the
    handoff, it answers that the call cannot run, on its own, before the
    check runs: no one may approve it, and a new request is needed. It
    reads the handoff for an operation with no such check too. The REST and MCP approval tools leave the two
    card keys `stored_preview_differs` and `call_facts` out.
    The approved run reads the params from the
    handoff once and checks them against `params_hash`. When MEHO cannot
    read them (no stored row, a key that does not open it, or params that
    do not match), nothing runs: the run ends as a failed run with
    `approval_resume_params_unavailable` (`failed_start_without_input`),
    its audit row holds no input, and the stored input is deleted. A re-run of a
    failed run needs the params sent again, and a request with
    `stored_preview_differs` needs a new approval
    (`approved_preview_used`). Without a valid
    `APPROVAL_HANDOFF_ENCRYPTION_KEY` MEHO refuses such a call instead of
    letting it wait, with the text "MEHO cannot keep this call while it
    waits: the encrypted one-time store has no valid key
    (APPROVAL_HANDOFF_ENCRYPTION_KEY)." (`HANDOFF_KEY_MISSING_REASON` in
    `operations/dispatcher.py`). A `k8s.apply` kept in the handoff, by any
    of these rules, gets its own refusal text, which says what to set in
    the Helm chart (`declare_hidden_stored_param(..., refusal=...)`).
  - For every other call they are stored in `approval_request.params`,
    in plain form only while the request waits. As soon as the run claim
    is won (`claim_resume`), or the request is rejected, withdrawn or
    expires (`end_run_input`, also an approved request that nobody
    started in time), each secret-named value in that column (a
    password or a licence key inside a deployment spec; the name rule of
    the broadcast scrub) is replaced by the marker `[REDACTED:param_name]`.
    Each secret part of an address in that column is replaced by
    `[REDACTED:url_secret]` in the same step. The stored card gets the
    same replacement then (`stored_card_cleaned`), so a request made by
    an older release ends with no such part on its row. The clean-up at
    start-up of requests that cannot run does both too.
    The other fields keep their value. A row without such a field is not
    rewritten. Migration `0132` did the same, once, for every row that was
    already decided. A re-run of a failed run
    (`POST /api/v1/approvals/{id}/rerun`) then needs the params sent
    again, as for a credential write; the stored copy with markers never
    runs (`_stored_call` treats it as not stored).
    Before an approved run uses the stored params, MEHO checks them
    against `params_hash` every time (`_stored_params_can_run`). Only
    params that match run. This holds with no marker, with any other
    text and with MEHO's own marker. Params that do not match never run:
    the resume ends with `approval_resume_params_unavailable`, and a
    re-run asks for the params. A row with no `params_hash` never runs
    its stored params. A marker the requester sent as a value matches,
    because the hash covers it. Example: an object read from MEHO and
    passed back unchanged, like the `expected_before` of a FortiGate
    interface update. Such params run as sent.
  - A step of a multi-step operation also keeps its parent
    (`resume_parent`): the parent's `op_id` and `params`, and when they
    exist the saved `state`, the `after_main_effect` mark, the saved
    `steps` and the `request_sent` mark. All of it is on the row, or only
    `op_id` and `request_sent` are on the row and the rest is in the
    one-time handoff for the calls listed above. When the step's request
    is stored, MEHO keeps one keyed check value over the whole parent in
    `approval_request.resume_parent_params_hash` (migration `0197`,
    `operations/approval_parent_check.py`). The value is made from the
    parent in the form a JSON column gives it back: a whole-number float
    such as `1e20`, which PostgreSQL JSONB gives back as an int, gives the
    same value. Before the step runs after approval, MEHO checks the parent
    it is about to re-enter against that value, on both resume paths,
    after the run claim (`refuse_resume_if_parent_changed`). When the
    parent comes from the handoff, the `op_id` and `request_sent` on the
    row must also be the ones of the parent from the handoff. Only the
    keyed value counts; a plain SHA-256 in this column does not match, and
    a value over the parent's params only (made by the version that added
    the column) does not match either. A parent with any field changed,
    added or removed, a request that has the value but no parent, and a
    step request with no value (a request stored before migration `0197`)
    never run: the resume ends with `approval_resume_params_unavailable`,
    one audit row records the refusal, and nothing reaches the vendor. The
    log line `approval_parent_does_not_match` holds the request id, the op
    ids, whether the row has a value and whether the parent came from the
    handoff, no values. The value uses the params hash key, so a step that
    waits while `PARAMS_HASH_KEY` is set or changed does not run and must
    be asked again.
    The direct call of the in-process agent waiter runs the agent's own
    call arguments from memory; they are not read from a stored copy.
  - For a `credential_write` operation they are not on the request row.
    They are encrypted in `approval_execution_payload` instead (see
    "Credential-write execution custody" below).
  - When the requester asked for the hidden values of the answer
    (`reveal_secret: true`), the choice is stored in its own column,
    `approval_request.reveal_secret` (migration `0131`). It is not a
    parameter of the operation: it is not in the params, not in the
    encrypted payload and not part of the hash. The run reads it from the
    row and honours it. Such a request runs only once, when the person who
    asked fetches the value, and never runs again (see "An approved secret
    reveal runs when the person who asked fetches it" below). A flag sent
    again with the params of a run comes off before the hash check and
    does not change the stored choice (see
    [redaction.md](redaction.md#secret-named-fields-in-every-answer-reveal_secret-for-people-and-service-principals)).
  - Every approval surface shows the choice, so the approver knows that
    approving lets the requester see the secret values once. REST
    (`ApprovalRequestView.reveal_secret`) and MCP (`meho_approvals_list` /
    `meho_approvals_get`) carry the field (`false` when not asked). The
    console request window names it in the detail list on every status
    (`data-approval-reveal-secret`) and in the warning above Approve of a
    pending request (`data-approval-gate-reveal-secret`). That warning says
    that approving runs nothing: the operation runs once, when the person
    who asked presses "Show value" (the words of `SHOW_VALUE_STEP`). The in-order
    window marks the step (`data-approval-in-order-reveal-secret`). The
    CLI prints the line "Hidden values: ..." in `meho approvals show` and
    in the prompt of `approve` for several requests or in order
    (`cli/internal/cmd/approvals/reveal.go`). Tests:
    `tests/test_approval_surfaces_reveal_secret.py`,
    `cli/internal/cmd/approvals/reveal_test.go`.
  - Only a call from a value page of the web console can make a request
    with `reveal_secret: true`. Every other such call is refused before
    the policy gate and makes no request
    (`operations/reveal_console_only.py`). The approved request runs only
    from the console's value page. MEHO has no REST route that fetches
    its value. On MCP, `call_operation` with `approval_request_id` is
    refused for it in every state (`reveal_console_only`, with the fixed
    sentence and the console address) and uses up nothing. A call with
    `run_approved_request` that also sends `reveal_secret: true` is
    refused the same way, and so is a re-run of a failed request whose
    params send it. Each of these two refusals answers only after its
    audit row is saved; when the row cannot be saved, the answer is
    `audit_commit_failed` with `execution_outcome: "not_started"` and
    `retry: true`. The REST re-run sends that answer with HTTP 503, as
    the whole `detail`.
- **Audit rows** (`payload.params_hash` on dispatch, MCP and hosted-agent
  tool rows, and `operation_run.params_hash`) store the hash, not the params.
  They use the same keyed hash, but each secret-named value (`password`,
  `client_secret`, `api_key` and similar, the names the broadcast scrub
  uses) is replaced by a fixed marker first (`compute_audit_params_hash`).
  Two calls with the same other values get the same hash. For a call without
  secret-named values, both hashes are equal.

The server key is HMAC-SHA256 of `PARAMS_HASH_KEY` under a fixed label.
`PARAMS_HASH_KEY` is a secret of its own. The same key also makes the audit
digest hashes and the value fingerprints (`compute_audit_digest_hash`,
`compute_value_fingerprint`). The key itself is never stored. What follows:

- **A new database password keeps every hash.** The key does not come from
  `DATABASE_URL`, so a password rotation changes no hash and no
  fingerprint, and a request that waits for approval stays valid.
- **Where the key comes from.** With a built-in core part on, the install
  makes it once in the Secret `<release>-core-params-hash` (key
  `params_hash_key`, 32 random characters) and keeps it on every upgrade
  ([core-secrets.md](core-secrets.md)). Your own Secret:
  `paramsHashKey.secretName` (and `paramsHashKey.secretKey`), with at least
  32 random characters.
- **Without the key.** When `PARAMS_HASH_KEY` is empty (no built-in part and
  no `paramsHashKey.secretName`), MEHO makes the key from `DATABASE_URL`
  under the same label. Then a new database password changes the key: new
  hashes do not match older ones, and a request that waits for approval at
  that moment must be asked for again. MEHO logs `params_hash_key_missing`
  at start, and the first-start destination check does not run
  ([first-start.md](first-start.md)).
- **Requests made before the key was set.** With `PARAMS_HASH_KEY` set, the
  approval check also accepts the hash under the key made from
  `DATABASE_URL`, for the request's own params only. So a request made
  before the key was set (for example by an older pod during a rolling
  update) can still be approved. This works while `DATABASE_URL` is the
  same as when the request was made. Audit rows written before the key was
  set keep their hashes. They do not match new hashes of the same params.
- **Rows with a plain SHA-256.** Rows written before the keyed hash hold a
  plain SHA-256: they stay readable, but they do not match new hashes. A
  request that was already waiting for approval then holds the plain hash,
  and the approval check accepts it for the request's own params. The
  column format (64 hex characters) is the same for all of them, so there
  is no migration.
- **Rotating `PARAMS_HASH_KEY`.** Change the key only when you must, for
  example when it was exposed. Steps: decide or withdraw every request that
  waits for approval; put a new value of 32 random characters into the
  Secret; restart the backplane pods. With the built-in core:

  ```bash
  kubectl -n <namespace> patch secret <release>-core-params-hash --type merge \
    -p "{\"stringData\":{\"params_hash_key\":\"$(openssl rand -hex 16)\"}}"
  kubectl -n <namespace> rollout restart deployment/<release>-meho
  ```

  After that, requests made under the old key must be asked for again, and
  audit hashes and fingerprints from before and after do not match.
- A client cannot compute these hashes itself, because they need the server
  key. To match a request to a call, use the `approval_request_id` the call
  returns, or the `preview_hash` of a destructive call.

The satellite work item is the exception: `gateway_command.params_hash` is a
plain SHA-256 (`params_digest`), because the runner checks it again and holds
no server key. That row stores the params themselves anyway.

The effect rows a satellite forwards (`gateway.command.effect`) are audit rows
like the others:

- `params_hash` is the same audit hash, computed from the command's stored
  params. When no command matches the record's digest, it is the keyed hash
  of the runner's digest (`compute_audit_digest_hash`).
- `record_hash` and `signature` hold keyed hashes too.
- The plain values stay where they are checked: with the runner, in the chain
  head (`runner_effect_chain`) and on the `gateway_command` row.

## Credential-write execution custody (#3537)

For every operation classified as `credential_write`, the parked
`approval_request` stores no raw dispatch params and no raw composite-parent
params. It retains the existing `params_hash` swap defence plus an opaque
`execution_handle`. The original execution input is encrypted with the
dedicated `APPROVAL_HANDOFF_ENCRYPTION_KEY` in the one-to-one,
tenant-bound `approval_execution_payload` table. Approval read surfaces only
read the request row, so the ciphertext and plaintext stay out of REST, MCP,
CLI, UI, audit, and broadcast views.

Parking fails closed before its transaction commits if the key is missing or
not a valid Fernet key. The key is deliberately independent of
`UI_SESSION_ENCRYPTION_KEY`: console enablement must never decide credential
custody.

### Required: set the custody key (#3712)

**`APPROVAL_HANDOFF_ENCRYPTION_KEY` is REQUIRED** on every deployment where a
credential-write operation (for example a Vault KV write) may wait for
approval. This holds for human and service callers alike. Without a valid key,
MEHO denies the operation instead of letting it wait, with the message
`MEHO cannot keep this call while it waits: the encrypted one-time store has
no valid key (APPROVAL_HANDOFF_ENCRYPTION_KEY).` The same holds for every
other call that keeps its params only in the one-time store (see "The params
hash on requests and audit rows" above), for example a call whose params hold
a password. In the Helm
chart, `approvalHandoff.enabled` is unset by default. Unset means on when a
built-in core part is on, and off when none is. `corePostgres.enabled` is
`true` by default, so an install with unchanged values has the key. An
install with every built-in core part off and no key of its own denies these
operations (since v0.35.2).

Not affected: a credential-write that runs at once under a standing grant (it
never waits, so it needs no key), and approvals that were already waiting
before the v0.35.2 upgrade.

Check the state before the first denial: `GET /ready` shows
`features.approval_custody` with `custody` set to `configured`, `missing` or
`malformed`. The key value never appears there. `helm install` and
`helm upgrade` also print a warning while `approvalHandoff.enabled` is false.

Set it up in three steps:

1. Create a Fernet key:

   ```bash
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

2. Store it in a Kubernetes Secret. Pipe it in, so the key stays out of shell
   history and the process list:

   ```bash
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode(), end='')" \
     | kubectl -n <namespace> create secret generic meho-approval-handoff \
         --from-file=approval_handoff_encryption_key=/dev/stdin
   ```

   Or sync the Secret through your usual secret manager (for example an
   ExternalSecret).

3. Point the chart at the Secret and run `helm upgrade`:

   ```yaml
   approvalHandoff:
     enabled: true
     secretName: meho-approval-handoff
     secretKey: approval_handoff_encryption_key
   ```

With a built-in part of the core on (`corePostgres.enabled`,
`coreKeycloak.enabled` or `coreVault.enabled`), the install makes this key
itself, in the Secret `<release>-core-approval-handoff` (key
`approval_handoff_encryption_key`). Skip all three steps: with
`approvalHandoff.secretName` empty, the chart uses that Secret. See
[core-secrets.md](core-secrets.md).

The chart uses `secretKeyRef`; never place the key in `values.yaml`. Rotate by
creating a new Fernet key in the referenced Secret and restarting all
backplane pods together. Existing unexecuted credential-write approvals were
encrypted with the old key, so reject or let them expire before rotation; they
cannot be magically backfilled or decrypted by a new key. Rows parked before
this migration remain historical rows and use their existing compatibility
path; the migration deliberately does not copy legacy plaintext into the new
custody table.

Only the winner of the durable `resumed_at` claim can decrypt and delete the
payload. A loser never reads it. Reject and expiry delete the custody row in
the same transaction as the terminal state; successful claimed execution
deletes it in the claim winner's transaction. A dispatch failure after a
claim is intentionally not retried, preserving the existing exactly-once
write rule.

## Transactional decision transitions + decision-time deadline (F12 / #274)

The TTL sweep above is a *background* safety net; it is not the only
guard. Two hardening properties make the decision paths correct
independently of the sweep and under concurrency (security review finding
F12):

1. **Decision-time deadline gate.** `approve_request` re-checks the
   deadline on the row it is about to approve (`_load_pending_for_approval`
   → `_deadline_has_passed`, the Python mirror of the sweep's
   `_deadline_passed_clause`, same legacy null-expiry coalesce). An overdue
   pending row is refused with `ApprovalRequestExpiredError` (mapped to HTTP
   409 `approval_request_expired` on REST and the console) **even if the
   sweeper is delayed or failing** — the sweep's default cadence is 300s and
   its per-tick failures are swallowed to keep the loop alive, so trusting it
   alone would leave an overdue intent approvable for a whole tick. The gate
   only *refuses* the approval; the row stays `pending` for the sweep to
   transition to `expired` with its decision audit row. `reject_request`
   does **not** apply the gate — rejecting an overdue request is harmless
   (both are non-executing terminal states).

2. **Row-locked transitions — exactly one winner.** `approve_request` and
   `reject_request` load the row `SELECT ... FOR UPDATE`
   (`_load_for_tenant(..., for_update=True)`), and the sweep selects
   `FOR UPDATE SKIP LOCKED`. A competing approve / reject / expiry on one
   row therefore serialises on the row lock: the winner commits its
   transition and its single decision audit row in one transaction; the
   loser blocks on the lock, re-reads the committed terminal state, and hits
   the pending guard (`ApprovalRequestAlreadyDecidedError`) or, for the
   sweep, skips the locked row. The result is one winning transition, one
   consistent decision record, and no conflicting overwrite. The
   notification publishes only **after** commit (unchanged), so a phantom
   event cannot outlive a rolled-back decision.

The **execution claim** carries the same discipline: `claim_resume`'s
conditional `UPDATE ... WHERE resumed_at IS NULL AND status = 'approved'`
now requires the `approved` state in the same statement as the
single-resumer latch (previously it checked only `resumed_at IS NULL`). So
no execution can follow a losing / rejected / expired transition — a
request another decision won cannot be claimed for dispatch — while the
exactly-one-resumer latch (#2293) is preserved. Every resume surface already
reaches the claim only after the decision committed `approved`, so this
tightens the invariant without changing the live control flow; it fails
closed if a resume is ever attempted against a non-approved row.

On SQLite (the unit-test driver) `FOR UPDATE` / `SKIP LOCKED` are silent
no-ops, so the concurrency guarantee is proven against real Postgres in
`tests/integration/test_approval_transactional_transitions_e2e.py`
(concurrent approve/reject and reject/expiry races, one-winner + one
decision-row + no-execution-for-the-loser), alongside the sibling
exactly-one-resumer suite.

## Subject + actor attribution on the request row (#1481)

The `approval_request` row carries the RFC 8693 two-claim attribution
shape:

- `principal_sub` = the subject — `operator.sub`, the party on whose
  behalf the parked op runs (a human, or an autonomous agent acting as
  itself).
- `principal_act` = the actor — the agent principal currently wielding
  the subject's authority on a *delegated* run, or `NULL` when there is
  no separate actor.

`create_pending_request` sources `principal_act` from
`resolve_actor_sub()` (`backend/src/meho_backplane/auth/delegation.py`)
— the same `actor_sub` contextvar the synchronous audit log reads. A
human-initiated agent run binds the acting agent via `actor_delegation()`
(`backend/src/meho_backplane/agent/invocation.py`) for the lifetime of
the run task, so the parked row records `principal_sub=<human>` +
`principal_act=agent:<name>`, keeping the approval row's lineage
in lock-step with the audit log. A direct human call (no delegation
bound) and an autonomous agent run both resolve to `principal_act=NULL`.
(Before #1481 the field read a nonexistent `Operator.identity_act`
attribute and was always `NULL`.)

### The session of a CLI call, and the origin columns

Every request and audit row can say which session made it, also when
several sessions share one login. `meho login` makes a random session id
(a version-4 UUID) and saves it with the token. The CLI sends it in the
`Meho-Session-Id` header on every call. A token refresh keeps the id. The
next `meho login` makes a new one.

The audit middleware (`backend/src/meho_backplane/audit.py`) reads the
header and binds it to `client_session_id_var`
(`backend/src/meho_backplane/operations/_audit.py`). A header that is not
a UUID is ignored. `resolve_audit_session_id()` returns it last, after an
agent run and an MCP session. So the operation rows of a CLI call, the
HTTP row of the call and a parked approval request all carry it in
`agent_session_id`. Only the writers of these rows use it. The coordination
hints for agents (`resolve_agent_session_id()`) never see it, and the
console does not treat such a row as an agent row. The id is a label the
client sends. It tells sessions apart; it does not say who the caller is. A CLI that has no saved session id (a login from an
older CLI) sends no header; running `meho login` again fixes that.

The CLI sets the header with `api.SetSessionIDHeader` on every backplane
call: the generated client, and the hand-built requests too (`meho
targets import`, `meho event-source`, `meho broadcast watch`, `meho
status --watch`). The retry after a token refresh sends it again.

A parked approval request stores `session_from_client=true` when its
session id came from the CLI header (migration 0180). When the approved
operation runs, `resume_dispatch_after_approval()` binds that id to
`client_session_id_var`, not to `agent_session_id_var`. So the audit rows
of the run carry the requester's CLI session, and the run is not an agent
session: the coordination hints add nothing to its answer. The approver's
own CLI session never labels the requester's run. The approve, reject and
expiry rows of such a request also store `session_from_client: true`,
written by `_write_audit_row`.

`ApprovalRequestView` has `agent_session_id` next to `work_ref`.
`meho approvals list` shows two more columns: `WORK-REF` and `SESSION`
(the first 8 characters of the session id; `--json` has the whole id).
Both show `-` when empty. With them, a person can see which session
parked a request and for which change ticket.

### Display-name resolution alongside the sub (#3300)

Every operator-facing approvals surface — CLI `approve` / `show` /
`list`, the `/decide` response, and the console approvals modal /
history / panel — historically rendered `principal_sub` (the requester)
and `reviewed_by` (the approver) as bare OIDC `sub` GUIDs, so an
operator reviewing or auditing an approval saw an identity GUID at the
moment they most needed to know *who*. These surfaces now render a human
display name **alongside** the `sub`, never instead — the `sub` stays
the stable, machine-truthful key. This is the first slice of Initiative
#3301 (console + CLI GUID-to-name resolution).

**No live lookup — the name is hoisted at write time.** There is no
`sub` → name join table (the agent / runner principal tables key on the
Keycloak client id, not the token `sub`; see
`meho_backplane.ui.references`), so the name cannot be resolved after the
fact from the `sub` alone. Migration `0097` adds two nullable
`approval_request` columns:

- `principal_name` — the requester's name, set in
  `create_pending_request`.
- `reviewed_by_name` — the approver's name, set in `approve_request` /
  `reject_request` from the deciding `Operator.name`.

This is the same hoist-at-write pattern `audit_log.principal_name` uses
(#1212). The approval audit rows (`_write_audit_row`) carry the same
`payload['principal_name']` so the name-aware audit views resolve the
row's `operator_sub` too (the payload's other pairs are under "Who the
payload names" in "Audit rows"), and the `/decide` response gains an additive
`decided_by_name` beside `decided_by`.

**Where the requester's name comes from (#3885).** An agent's token
(`client_credentials`) has no `name` claim. But at write time MEHO has
the token's client id (`Operator.client_id`), and a registered agent is
found by it. So one helper,
`meho_backplane.auth.display_name.principal_display_name`, picks the
name in this order:

1. The token's `name` claim. A person's name always wins.
2. For an agent token: the registered agent's name
   (`AgentPrincipal.name`), found by `keycloak_client_id ==
   Operator.client_id` in the caller's tenant. A revoked agent still
   counts.
3. For any machine token (agent, service, runner): the client id itself,
   for example `agent:<name>`.

No name in any step: nothing is stored, as before. Every place that
stores the caller's name calls this helper: the approval request and its
audit rows, the operation run and refusal rows (`write_audit_row`), the
MCP tool rows (`write_mcp_audit_row`) and the tool rows of MEHO's own
agent runs (`write_agent_tool_row`).

**Machine requesters are marked (#3885).** Migration `0149` adds
`approval_request.principal_kind` (nullable text): the requester's
`principal_kind` (`user` / `agent` / `service` / `runner`), saved at park
time. A composite step that waits again during a re-run keeps the kind of
the original requester (`ResumeRequester.kind`). REST returns it as
`ApprovalRequestView.principal_kind`. The console `subject(ref)` macro
shows a badge with the kind next to a machine requester, and the CLI adds
it in brackets: `show` prints `incident-triage (<sub>) [agent]`, and the
`list` PRINCIPAL column puts it first (`[agent] incident-triage`) so a cut
column still shows it. A person, or a request made before `0149`, gets no
marker.

**Fail-open contract.** Resolution can never fail or slow a decision: no
identity provider is called; the surface reads a column already loaded on
the row. When no name was recorded — a token without a `name` claim, or a
pre-`0097` row — the column is `NULL` and every surface degrades cleanly
to the raw `sub` it showed before. The shared resolver
`meho_backplane.ui.references.subject_ref(sub, name)` returns a
`SubjectRef` whose `.display` is `name or sub` (and `None` when there is
no sub at all, e.g. an undecided request's reviewer); the console
`subject(ref)` macro in `_references.html` renders the name leading with
the `sub` alongside in a muted mono span. The CLI mirrors this:
`principalLabel` renders `<name> (<sub>)` for single-line fields
(`approve`, `show`); `principalScanLabel` renders the name for the
width-constrained `list` PRINCIPAL column, where the full sub stays
reachable via `show` / `--json`.

**No PII beyond the display name.** These surfaces resolve to a human
display name only — never email, groups, or other profile fields.
`SubjectRef` is deliberately distinct from `PrincipalRef` (the audit /
broadcast drawer's principal, which also carries email and a service
marker): the approvals contract keeps PII off these surfaces, and #1212
already carries email on audit rows where it exists — that is not
widened here.

### Reviewer-context contract (#3353)

Display names (#3300) resolve *who* asked; the reviewer-context contract
resolves *what* is being asked. A parked request persists
machine-truthful coordinates — a placeholder `op_id` (a composite child
is gated on the un-substituted path, e.g.
`POST:/vcenter/vm/{vm}/power?action=start`, so the grant is
subject-agnostic), a `target_id` GUID, a `params_hash` — none of which a
human can read at the sign-off moment. `resolve_reviewer_context`
(`operations/approval_context.py`) resolves them into a single redacted,
human-legible `ReviewerContext` that **both** operator surfaces render:
the console "Review approval request" modal and the CLI `meho approvals
show`. One resolver, two consumers, so the surfaces never drift — a
regression test (`test_console_and_rest_render_same_resolved_context`)
asserts the REST projection and the console expose the same resolved
values.

What it resolves, all fail-open to `None`:

- **target** — the registered target's `name` + `product` / `version`
  alongside the bare `target_id` GUID (tenant-scoped; a cross-tenant id
  resolves to no name, never leaking it).
- **subject** — for a path-variable op, the concrete entity the write
  touches, recovered from the *identity* fields the caller supplied on the
  gate params (a human `name` and/or the moid bound to a path variable),
  so the reviewer reads `web-01 (vm-1042)` instead of an unresolved
  `{vm}`. The gate params already carry the sub-op's full logical params
  (`connectors/vmware_rest/composites/_write.py`), so no live read is
  needed at render time. When the params name no subject, the resolver
  uses a `subject` string the preview builder stored under
  `proposed_effect.preview`, with the same credential-class and redaction
  rules. `k8s.apply` names its objects there, for example
  `Deployment/prod/web, Service/prod/web` (#3877).
- **parent composite** — for a composite *child* park, the op id of the
  composite that fanned it out, walked off the `request_audit_id` →
  `parent_audit_id` lineage the #3348 direct-seam fix records (see
  *Composite-child park lineage* below).
- **run context** — the `work_ref` change-ticket the automation stamps
  and the originating `run_id`.
- **blast radius** — the preview's blast-radius block when a preview
  produced one (destructive tier / #3312 preview parity), lifted off
  `proposed_effect` so both surfaces render the same block. When
  `TOPOLOGY_ESTATE_GRAPH=true`, the console approval review window also
  shows a target-scoped affected-systems note from `topology/advisory.py`
  anchored to the request's target (`allow_param_anchor=False`), never
  steered by agent-supplied params; while the switch is off, the note is
  omitted.
- **summary** — a redacted plain-language "what will happen" sentence
  built from the operation's catalog summary (or the raw op id when no
  descriptor resolved) + the resolved subject + target.

**Secret hygiene is the hard constraint.** Params stay hidden by design
(the swap-defence + re-dispatch input the read views never project). The
resolver reads **identity fields only** — the path-variable moids and a
caller-supplied `name` — never the request body, arguments, or env
values. A credential-class op (`classify_op` → `credential_*`) gets
**no** subject echo at all. Every candidate identity value is run through
the same connector-boundary redaction engine the response path uses; a
value the engine flags as secret-shaped (a JWT, a bearer token) is
dropped rather than surfaced. Tests under `test_approval_context.py`
assert no secret-keyed param and no secret-shaped value reaches the
summary.

**Fail-open everywhere.** Resolution never blocks or slows a decision:
every sub-resolution degrades to the raw id / a `None` field, and the
whole call is wrapped so a failure returns an empty context rather than
raising. The REST view carries the context on `GET
/api/v1/approvals/{id}` only (its resolution runs a few tenant-scoped
reads); the list view omits it. The field is additive — a pre-#3353
client, or a resolution miss, renders exactly what it did before.

## MCP audit status for post-gate rejections (#1481)

A `tools/call` that a tool handler rejects *after* the dispatch gates
(name / arguments / unknown-tool / RBAC / schema) — e.g. the
approval-queue's self-approval, `approval_request_not_found`, or
`approval_unauthorized` re-raised as `McpInvalidParamsError` — returns
JSON-RPC `-32602` on the wire. The MCP envelope handler
(`backend/src/meho_backplane/mcp/handlers.py`) projects that whole class
onto audit `status_code=403` ("denied") instead of the init `500`
("error"), so the audit row and the live broadcast event
classify a clean policy rejection as denied
rather than a fake server crash. The correction sits at the dispatch
boundary (`except McpInvalidParamsError` in both `handle_tools_call` and
`handle_resources_read`), so it covers every post-gate
`McpInvalidParamsError`, not just self-approval; explicit pre-gate
branches that already set `400`/`403`/`404` pass through untouched, and a
genuine handler fault still records `500`.

## The fixed rules

Some approval rules are fixed: no policy and no admin can lower them.
Since release 0.50 there are two (`FIXED_RULES` in `policy/fixed_rules.py`,
shown on the Policy page): `destructive_waits` and `agent_never_approves`.
The call gate reads no other fixed rule: it decides by the level in force
(`decide_call`). The other ids of that module still name why a step of a
multi-step operation waits and why an edit may not turn approval off. When an agent, a
service login or a runner tries to approve, the refusal names the rule
`floor:agent_never_approves`, on REST and in the service layer. Each rule
and its sentence:
[policy-evaluator.md](policy-evaluator.md#the-fixed-rules).

### Steps of an approved multi-step operation

A multi-step operation has the level of its highest step. A person
approves it once, for the steps on the approval card: the operation and
the steps it declares, at every level (`governed_subops`). In the run
after that approval, a step or a child call on the card goes ahead with no
second approval, up to `dangerous`. One function decides it for both
places: `run_step_wait_reason` in `operations/run_step_rules.py`. The step
gate (`composite._gate_subop`) and the dispatcher's child-call block ask
it, only in a run that goes on after a person's approval. It is the same
on every install. Both places judge a step and a child
call as the one who asked for the run, whoever pressed the button
(`run_step_caller` in `operations/secondary_target_policy.py`): the policy
gate and the step rule read the requester, always rebuilt from the card's
record with the kind of session the request records (`caller_kind`: the web
console, a token, an agent) and the MCP profile of that session
(`mcp_profile`), also when that person approved it. So a step
that may run at once is one the requester may run alone, the way they
asked. A request with no readable record of who asked, of that kind of
session or of that profile, refuses every step of the run, also the approved
step itself
(`requester_record_missing`); the answer asks for a new request. The audit
row still names the person who pressed the button. In every run the step
gate decides at the level of its step check (`step_check` in
`operations/step_level.py`): the level in force, at least the level of the
step; a level name that is not one of the four counts as `destructive`. In
a hosted agent run the check is made with the acting agent. When a step
goes on after its own approval, the check of the rights of who asked
(`approved_step_refusal_now`) decides at that same level.

A step keeps its own approval, whatever its policy answer, when one of
these holds:

- It is a credential call (`descriptor_credential_waits`).
- A fixed rule holds (`fixed_rule_for`): a change of rights or of the
  policy inside MEHO, a change of rights in a target system, a credential,
  an address the caller gives, `destructive` and a delete. A step of a run
  is never a person's own click in the web console, so a change of rights
  or of the policy keeps its own approval whoever approved the run and
  wherever.
- It is marked `requires_approval` for another reason than the plain
  "always ask" mark (`op_policy.has_plain_mark`): for example an override
  row, install-wide or of the caller's tenant.
- No run approval covers it (the root shell mark).
- It is a Keycloak write in MEHO's own login realm, in `master`, in the
  target's admin realm, or in a realm MEHO cannot read
  (`grant_cover_check.grant_cover_refusal`, the check of a direct call).
  No run approval covers it, also not a Platform Admin's. The step waits
  for its own approval, and the direct call's checks
  (`check_rights_change_approval`, `check_grant_approval`) decide that
  request: only a Platform Admin approves it. The run's decision row holds
  neither the approver's web session nor (before the approver's role is
  recorded) the role, so these checks cannot be asked at step time.

A step whose policy answer is "wait" goes ahead under the approval only
when, in addition:

- its policy rule is not one after which every call waits
  (`model:destructive_waits`, `model:always_waits`,
  `model:operation_waits`, `model:protected_realm_waits`), and its row is
  not marked to wait on every call (`policy_always_wait`, set by a
  parameter marked "wait when set");
- it is not marked `requires_approval`: such a step keeps its own
  approval;
- its level in force is not `destructive`: a run approval never covers
  `destructive`, and a step has no bound preview;
- it is on the card of the approval the run goes on under
  (`may_go_ahead` in `operations/approved_run_rights.py`). The card
  lists the steps it showed, by connector and operation (`card_steps` of
  the request's `proposed_effect`, written when the request is made). The
  approved call itself counts once in a run, with the same connector,
  target and params, compared with the stored params hash. Another operation goes ahead under the
  approval only when it is the parent the request records (`resume_parent`:
  its operation and params, as the resume re-enters it after its check value
  matched), on the approved connector and target; its approved step is
  checked when the run reaches it. The parent starts only when the card has
  its levels (`card_has_no_level`) and the request has a recorded decision
  (`approver_role_not_recorded`). A step that the operation does not declare, declared after the
  request, or names under another connector is not on the card. A card
  with no `card_steps` (a request made before this list) covers no step.
  When a person approved only one step of a run (that step's own
  request), its card holds that exact call and the steps it declares, and
  no other step of the run;
- its level is not above the card's level, or the rule for a level that
  rose covers it (`_rise_covered` in `operations/approved_run_rights.py`,
  the one place of this rule): a rise to `caution` is covered, a rise to
  `dangerous` only when the decision audit row records that the person who
  approved may approve it (`approver_may_approve_high_risk`; a row without
  the key counts as no), and a rise to `destructive` never. A level name
  that is not one of the four counts as `destructive`. The resume asks the
  same rule. A card without its `safety_level` and its `registered_level`,
  or with a name that is not one of the four, covers no call
  (`card_has_no_level`);
- the person who approved may approve the step's level in force (the
  higher of its row's level and the gate's level) by the one approve rule
  now, with the role and the relation the decision row records and the
  stricter entries of the stored policy files. A decision row with no
  recorded role counts as no (`approver_role_not_recorded`).

The reason MEHO stores for such a wait (the `wait_reason` of the step's
`approval.request` audit row) names the rule:
`run_step_keeps_own_approval: a step of a run after an approval keeps its
own approval (not_on_the_approval_card)`. A fixed rule is named as
`floor:<rule id>`; the other reasons are `requires_approval`,
`no_run_approval_covers_it`, `approver_may_not_approve_step_level`,
`login_realm_needs_platform_admin`, `every_call_waits`, `destructive`,
`level_above_the_approval`, `card_has_no_level`,
`approver_role_not_recorded` and `no_approval_of_the_run`.

**The note on the approval card of a run.** When MEHO makes the card of a
multi-step operation, it lists the steps of the card that may ask for their
own approval (`card_steps_ask_again` of `proposed_effect`, an entry
`[connector id, operation id]`, `operations/card_ask_again.py`).
The card makes no promise about a step: each entry means "may ask". It
lists every step of the run except a plain read (`_plain_read`). A plain
read is proven from the stored row of the step on its own connector: a
declared read (`is_write_step` is false) at `safe`, with the credential
fact `none`, no approval flag and no address parameter; and no rule of the
call can make it wait (a credential read, the per-call mark, a param rule,
a check that no grant may clear the call, the root shell mark). A step
with no stored row, or with a fact MEHO cannot read, is listed.
With one entry or more, the card also carries one sentence
(`card_ask_again_note`): after a step asked for its own approval, each later
write step of the run that needs a person asks for a new approval as well,
because the run goes on under that step's request; a step that a standing
grant covers runs with no question; a read step can also wait for a person
when the stored policy says so. The REST and MCP approval reads and the web
console show both. A card made in a run that goes on after an approval gets
no note, and a card stored without the list shows none.

The step gate builds the step's row in memory from the level and the
approval flag that the handler passes for the step. It does not read the
stored rows of the step's operation. The override rows of the step's
operation (install-wide and of the caller's tenant) can raise its level or
set its approval flag (`apply_step_policy` in `operations/op_policy.py`),
and a parameter marked "wait when set" can make it wait
(`raise_descriptor_for_params`).

When a person approved a step's own request and the run goes on, the step
is checked again before it runs (`approved_step_refusal_now`). Its level
then is the level of that same in-memory row. The same risk check as for a
child call of the same operation decides (`_rise_stop` in
`operations/approved_run_rights.py`, called by `may_go_ahead`):

- A level of `destructive` above the level on the step's approval card
  stops the step.
- A level of `dangerous` above the card's level stops the step when the
  person who approved may not approve that level.
- A stopped step gets the refusal such a child call gets.
- A higher level that the approval covers lets the step run, as it lets a
  child call run.

The level in force of the approved step is also worked out when the step runs, as for a single call (`_rise_stop`): the
same function as for a new call, with the target's "high risk" mark. When
it is above the `safety_level` on the step's approval card, the step stops
(rule `level_rose_since_approval`), with the same two rules as above: a
rise to `destructive` always, a rise to `dangerous` when the person who
approved may not approve that level.

The saved step is checked with this same rule before the parent operation
enters again (`_saved_step_stop` in `operations/approved_run_rights.py`,
called from `approved_run_refusal`). Its row is the one the step gate builds,
with the level and the approval flag the step's handler declared. Only the
step gate (`_gate_subop` in `operations/composite.py`) writes them, from the
values it used, on the step's approval card as `step_declared`
(`[level, flag]`); this check is the one reader. Its target is the step's
own target as the resume loaded it, with the host the request recorded, and
its level in force has the target's "high risk" mark. When the approval does
not cover the step, the run stops with the step's refusal before the parent
enters, so no step of the run is sent again, also not a credential read that
a resume may repeat. The answer names the step's `op_id`. The `denied` audit
row is a policy decision row of the parent operation, and it must commit:
when it does not, the answer is `audit_commit_failed`. Both resume paths pass
the step's params and target for this check. A re-run never comes back to a
saved step: MEHO refuses the re-run of a step's request (`multi_step_run`).
A request that waited before the upgrade has no `step_declared` and is
checked at its step. So is a step with no stored row.

On both resume paths (the agent's own wait and the requester's re-run)
and before an approved step clears, the person who approved is checked
again by the policy now (`may_go_ahead` in
`operations/approved_run_rights.py`): the one approve rule, with the role
and the relation the decision audit row records and the stricter entries
of the stored policy files, must let that person approve the card's
level and the level of the call now, each on its own: a policy entry holds
for one level. Otherwise nothing runs, and a new approval is needed. A
decision row with no recorded role counts as no: nothing runs, and the
answer says that the decision does not record the role
(`approver_role_not_recorded`).

One exception: a credential read that the run sent at once before the
wait, and that a resume sends again, is sent again with no new wait, so
the run can finish. A re-sent read whose policy makes it wait is still
refused with `composite_resume_read_not_sent`.

Tests: `backend/tests/test_run_steps_on_the_card.py`,
`backend/tests/test_custom_policy_run_steps_login_realm.py`,
`backend/tests/test_custom_policy_run_steps.py`,
`backend/tests/test_custom_policy_run_steps_routes.py`,
`backend/tests/test_custom_policy_run_steps_console_rights.py`,
`backend/tests/test_custom_policy_run_steps_resend.py`,
`backend/tests/test_custom_policy_run_steps_stored_level.py`,
`backend/tests/test_custom_policy_run_steps_hard_to_undo.py`,
`backend/tests/test_custom_policy_run_steps_raised_level.py` and
`backend/tests/test_custom_policy_run_steps_own_recheck.py`.

## A Reader's change is refused, not stored

A caller with the Reader role (`read_only`) who asks for a change gets one
plain sentence next to the code `insufficient_role`. MEHO stores nothing and
runs nothing. The same check covers a new call and a re-run by the
requester (`POST /api/v1/approvals/{id}/rerun`), checked with the role in
the caller's token at the re-run: a requester whose role is now Reader is
refused, and the operation does not run. A multi-step operation that
registers a step list is a change, unless it is a declared read and every
step on its list is a declared read; a change of that kind refuses a
Reader's agent login or hosted run before the call waits, and in a run after an approval a change
step of a Reader's agent is refused and not sent. A
preview is not a change. The rule, the sentence and the places MEHO checks it:
[agent-permission-model.md](agent-permission-model.md#a-reader-cannot-ask-for-a-change-operationsrole_floorspy).

## A credential call always waits for a person

A call that reads, writes, makes or uses a credential (the classes
`credential_read`, `credential_write`, `credential_mint` and
`credential_use`) always waits for a person. No standing grant, no agent
grant and no run approval covers it. A person's own call of a
`credential_use` operation follows its risk level and approval mark. One
rule says so: `service_grants.never_covered_reason`, with
`credential_grant_reason` for these classes. Grant create, run approval
create and agent grant create (an exact op id with `auto-execute`) refuse
such an operation with the reason "A standing grant, an agent grant or a
run approval never covers 'OP': it reads, writes or makes a credential, so
a person approves each call. Leave it out." For a `credential_use`
operation the reason says "it uses a credential". The call of an agent or a
service login waits also at level `safe`. The approval of a parent
multi-step run does not cover such a step or child call: it waits for its
own approval (`run_step_rules.run_step_wait_reason`). This holds also when
the person who approved an earlier step has the rights to run it, and
whatever level the step declares. When
the person approves the step, the multi-step run goes on with this step
cleared; when the person rejects it, the run ends and the step never runs.
A child call (`dispatch_child`) that waits is its own request. When a
person approves it, only the child runs, and the multi-step run does not
go on. The agent's own wait for such a child request runs nothing: its
call of the operation that led to the child is not the approved call, and
it is refused (`not_the_approved_call`). An operation that writes or makes a credential always has the
approval flag: MEHO turns it on when the operation is looked up and when
an API description is ingested, also when the connector registered it
without the flag. A step of a multi-step operation whose operation writes
or makes a credential gets the flag too, whatever flag the step declares
(`apply_step_policy`): the step waits for a person, also at level `safe`
and in the web console, and its risk level stays as it is. No install or tenant override turns it off. So a
person's call waits too, with a token and in the web console, at every
risk level. Details:
[service-principal-grants.md](service-principal-grants.md#credential-calls),
[run-approvals.md](run-approvals.md),
[agent-permission-grants.md](agent-permission-grants.md).

## G11.7-T1 policy hardening (#1401)

Phase C of the wrapper-retirement effort moves connector **writes**
behind this queue, and ops-team operators run those writes as **human**
(`USER`) principals. Four policy changes harden the gate for that — all
reusing the existing queue/approve/resume substrate (no new table,
model, or resume endpoint):

1. **Queue humans, don't hard-deny.** `policy_gate`
   (`backend/src/meho_backplane/operations/_validate.py`) returns
   `NEEDS_APPROVAL` — not `DENY` — when a non-agent principal hits a
   `requires_approval=True` op. The op is parked + resumable, not
   denied to the operator meant to run it.

   **Only the web interface counts as a person (#3980).** For a person,
   what waits depends on how the call arrives, not on whose token it is:
   - **Web interface** (`Operator.web_session` is `True`): `safe` and
     `caution` run at once; `dangerous`, `destructive` and
     `requires_approval` wait for an approval click.
   - **Any call made with a token** — MCP (for example an AI tool), the
     `meho` command line, REST, also a person's own token, and every
     in-process caller without a web session (runbook verify steps, the
     legacy connector route): only `safe` runs at once. Everything else
     waits. MEHO does not try to tell who is behind a token, because an
     AI tool can use a person's login.

   The REST target writes (`POST`, `PATCH`, `DELETE /api/v1/targets`)
   and the four REST topology graph writes follow the same rule. A
   person's token call goes to the matching `targets.*` or `topology.*`
   operation through the dispatcher and answers 202 with the approval
   request id (`api/v1/_wait_for_approval.py`); the console writes at
   once. See [targets.md](targets.md) and [topology.md](topology.md).
   `meho targets import` sends one write per row, so each row makes its
   own approval request. For a large file, a person imports it in the web
   console, or runs the import with `--work-ref`. Then a person goes
   through all its rows with
   `meho approvals approve --filter-work-ref <ref> --in-order`, which asks
   for a yes at each row. The run opens one browser sign-in for all its
   rows.

   Only `verify_access_token_with_refresh`
   (`backend/src/meho_backplane/ui/auth/refresh.py`) sets
   `web_session=True`. No token claim, header or request field can set
   it. The rule lives in `_person_park_reason` (`_validate.py`). Service
   principals keep their standing-grant rule (`_service_safety_gate_reason`).

2. **Who may approve: one approve rule.** `approve_request` asks
   `check_may_decide` (`approval_queue.py`) after the role check.
   First the role rules that stay next to the approve rule: a change of
   rights inside MEHO only for an Admin or a Platform Admin, with a click
   in the web console (`check_rights_change_approval`), and a change of a
   login's or group's rights (`check_grant_approval`). Then the one
   approve rule, `may_approve` in `policy/approve_rule.py`, with:
   - the approver's role: Reader, Operator, Admin or Platform Admin. A
     platform admin counts as the highest role in every tenant, whatever
     their role group there is. `Operator.effective_tenant_role` is the
     one place of this rule. These role checks read the helper: the
     shared role check of the REST routes (`require_role` in
     `auth/rbac.py`), the role check of the web console
     (`_require_ui_role`, so also the passkey step
     `/ui/approvals/{id}/touch`), the route check of the approvals pages,
     the Reader check and the role floor of an approve and a reject,
     the role check of the run after the approval (`dispatcher.py`),
     the check that refuses a Reader who asks for a change
     (`reader_change_denial` in `operations/role_floors.py`, for a new
     call and for a re-run of one's own approved request), the role
     floor of an operation for the person who asks for it
     (`asker_floor_denial` in `operations/role_floors.py`), and the role
     checks of the MCP door (`mcp/registry.py`, `mcp/handlers.py`,
     `operations/reader_call.py`; see `mcp.md`), and the role checks of
     the shared code behind the doors: the memory scopes
     (`memory/rbac.py`), the session store (`session_store/rights.py`),
     the previews that read the live system, the stop of a run, the
     scores of the search for operations, the read of a built-in
     connector in the connector review
     (`operations/ingest/service.py`), and `targets.probe` and
     `targets.remove`, and the role checks inside the REST routes
     (`api/v1/`): the ingest job of a built-in connector, the Vault
     check and the `tenant_role` field of the status answer, `policy
     explain` for one's own call, the unblock of a login, the list and
     the end of the runbook runs, the read of a runbook template, the
     role floor of a standing grant, and the Admin checks of the
     settings, policy and tenant routes, and the role checks inside the
     pages of the web console (`ui/`): the write pages and forms, the
     Admin buttons of the read pages, the menu entry "Blocked people",
     the copies of the connector review, the list of the runbook runs
     and the role on the account page, and the confirm of the groups of
     a tenant import (`operations/ingest/service.py`), in the console
     and over REST. A guard test fails when new
     code reads the role group for a decision
     (`tests/cross/test_role_checks_read_the_helper.py`). So the role
     floor of `targets.register` refuses no platform admin who asks, also
     one in a tenant's Operator or Readers group. The usual approval
     policy then decides whether the call runs at once or waits: over
     REST and over MCP, a `targets.register` request waits for approval
     like an Admin's. A person's own request still follows the
     approve rule for one's own request. And a
     platform admin in a tenant's Operator group approves a waiting
     `policy.apply` request there, and the approved operation runs;
   - the level in force of the call (`approval_risk_level`: the card's
     `safety_level`). A card with no level, with a value that is not one
     of the four level names, or with no `registered_level` key (a card
     made before release 0.50) counts as `destructive`. Such a card covers
     no call when it runs (`card_has_no_level`);
   - the relation of the approver to the request (`approval_relation`):
     their own, their own agent's (one of the people behind the login
     that asked), any agent's, another person's, or nobody known behind
     the login that asked;
   - the stricter entries of the stored install's and tenant's policy
     files (`approvals.levels`, `approvals.operations`), read once per
     request (`load_approve_policy`).

   The default table: an Operator approves `safe`, `caution` and
   `dangerous`, also their own and their own agent's; an Admin and a
   Platform Admin approve every level; a Reader approves nothing, also
   with the `approver` flag. A request with nobody known behind the login
   that asked needs the role for `destructive`. A refusal of the
   approver's own request or their own agent's is
   `SelfApprovalForbiddenError` (REST 403 `self_approval_forbidden: ...`);
   any other refusal is `ApprovalGroupForbiddenError` (REST 403
   `approval_group_required: ...`). Both texts name the rule and the
   roles that may approve. There is no break-glass self-approval, no
   own-approval rule for a token `caution` change, and approver routing
   does not decide who may approve.

   **Who may reject: the same function.** `reject_request` asks
   `check_may_decide`, the function that `approve_request` asks, before
   the state changes. It runs every check of who may approve: the role
   rules of a change of rights (`check_rights_change_approval`,
   `check_grant_approval`), the one approve rule with the stricter
   entries of the stored policy files, and the role the operation needs
   (`_check_approver_role_floor`). The reject path has no check of its
   own. Both paths load the row with `_load_pending` (the role check, the
   tenant, the `pending` guard). So a person who may not approve a
   request may not reject it, with the same errors and a text that says
   "reject". The request stays `pending` and no decision row is written.
   What an approve checks about the moment of the click (the deadline,
   the sign-in, the params, the preview) is not asked at a reject. To
   take back your own pending request, use withdraw (see
   [The sender withdraws its own request](#the-sender-withdraws-its-own-request-4987)).

   The REST reject route (`POST /api/v1/approvals/{id}/reject`) gives the
   reason of each refusal, as the approve and the decide routes do:
   `approval_group_required` or `self_approval_forbidden` (the approve
   rule, with the roles that may decide), `role_floor_required` (the role
   the operation needs) and `rights_change_required` (a change of
   rights: "Only an admin may approve or reject it.", or over REST
   "Reject this change of rights in the web console.").

   **The web console window.** The request window asks the same function
   through `approve_right` (`operations/approval_rights.py`). When the
   answer is no, the Approve button is disabled, the window shows no Deny
   button and no Deny form, and a sentence says so. The person who asked
   also reads the withdraw command (`ui/templates/approvals/_modal.html`).

   **The audit row of a refused attempt.** A refused approve or reject
   writes no `approval.decision` row. The audit row of the HTTP request
   itself names the rule that refused, as `approval_rule` in its payload,
   next to its `caller_kind` (`refusal_rule_on_audit_row` in
   `approval_queue.py`). Every refusal of `check_may_decide` has a rule:
   `floor:agent_never_approves` (a machine login), the rule of the approve
   rule (for example `approve:reader_never`), `approve:rights_change`
   (`check_rights_change_approval`), `approve:rights_of_a_login`
   (`check_grant_approval`) and `approve:operation_role` (the role the
   operation needs). `ApprovalRoleFloorError` cannot be built without a
   rule. The REST route check refuses a Reader before the
   approve rule runs, so the three decision routes name the Reader rule
   there themselves (`_note_reader_rule` in `api/v1/approvals.py`).

   **When the preview fails.** At park time the dispatcher builds the
   approval card with `_build_proposed_effect`. When that build raises,
   `_build_park_effect` stores `_preview_failed_effect` instead: the op
   identity, the catalog `op_class` and `safety_level`,
   `preview_populated: false` and `preview_failed: true`. So the request
   keeps the risk level of the operation, and the approval rules above
   read it. The approval card says "MEHO could not build the preview of
   this change." A `destructive` operation still refuses to park without
   its preview binding and blast radius. The multi-step park
   (`composite.py`) uses the same helper.

   **How to audit an approval.** The `approval.decision` audit row
   carries `reviewed_by` (the approver's `sub`), `self_approved` (true
   when the approver asked, or is one of the people behind the login that
   asked), `approval_rule` (the rule of the approve rule, for example
   `approve:operator_up_to_dangerous`, `approve:admin_all`,
   `approve:stricter_level`), `approver_role`, `approver_relation`,
   `approver_platform_admin` (true when the approver is a platform admin;
   with `self_approved: true` and `grant_in_login_realm: true` it finds a
   platform admin who approved their own change of rights in MEHO's own
   login realm) and `approver_may_approve_high_risk`. That
   last key keeps its meaning (the approver is an admin): the steps and
   the run after approval read it, so a call whose level rose to
   `dangerous` after an Operator's approval is refused and needs a new
   approval. The approve rule does not change it. The `approval.approved` add-on step
   event carries `reviewed_by`, `self_approved` and `approval_rule`.
3. **Resume target re-hydration.** The REST `…/approve` route persists
   only `target_id` on the row, so it re-loads the live `Target` by id
   (`targets.resolver.resolve_target_by_id`, tenant-scoped, `deleted_at
   IS NULL`) before the `_approved=True` re-dispatch. A write op whose
   handler reads `target.host` / `target.name` / `target.fqdn` now
   resolves the correct target instead of `None`. A target soft-deleted
   between request and approval resolves to `None`, so the re-dispatch
   fails closed (structured connector error) rather than reviving a
   tombstone. Tenant-wide ops (no original target) keep `target_id IS
   NULL` → `None`.
4. **Write-op secret redaction.** The broadcast/audit sensitivity
   classifier gained two op-id classes so the new Phase-C write ops'
   secrets never land in an audit row or broadcast frame —
   `credential_write` for request-param secrets (`vault.kv.put`,
   `vault.auth.userpass.write` / `update_password`, `k8s.secret.create`)
   and `credential_mint` extended for response secrets
   (`vault.token.create`, `vault.auth.approle.generate_secret_id`). Both
   collapse to aggregate-only and are **non-upgradeable** — no per-call
   or per-tenant override may surface the credential on the feed. See
   `docs/codebase/broadcast.md`.

**An approved request is checked again when it runs.** The
`_approved=True` re-dispatch does not ask for the approval again.
This matters for humans too: with humans routed to `NEEDS_APPROVAL`, the
full gate on resume would make the call wait again instead of running it.
The run still checks what can change while the call waits
(`operations/approved_run_rights.py`): the grants of an agent that asked,
a revoked agent login (also the acting agent of a hosted agent run), a
blocked login, and the risk level. The level in force of the call is
worked out again too, with the same function as for a new call
(`call_level`): the operation, the "high risk" mark of the target and the
stored raises. When the level the approval card would show now is higher
than the card's `safety_level` (for example the target got the "high
risk" mark after the approval), nothing runs and the call needs a new
approval. As for the operation's own level, a rise to `dangerous` still
runs when the person who approved may approve that level. The refusal names the rule `level_rose_since_approval`, and so
does its audit row. A card with no `safety_level` covers no call
(`card_has_no_level`). An approved step of a multi-step operation gets the
same checks before it clears. When a person runs an approved call from an
approvals surface, the call runs as that person; its steps and child calls
are judged as the one who asked. Every refusal of the approved call
carries its code, on the first run (the `reason_code` of the result and
of the audit row) and in the 409 answer of a re-run. When the rights of the
one who asked refuse the call now, the code is the one of the rule that
refused (`deny_reason_code`, for example `agent_grant_denied`), not
`policy_denied`: on the first run, on an approved step, and on the run of
`targets.mark_high_risk` and `targets.unmark_high_risk` (a `connector_error`
answer whose extras carry `reason_code`).
An approved multi-step operation whose step lists hold a step the tenant
may not use now does not start: its code is `step_not_available`, and its
answer is the sentence a first call gets ("'<operation>' runs nothing,
because its step '<step>' is not available: <why>"). A re-run of it gets
403 `approval_rerun_refused` (`rights_refused`) with that sentence.
MEHO does not read the role of the login that asked again then, because
it has no newer token of that login. A role lowered while the request
waits counts at a re-run. To stop a login at once, block it.

## The approval groups and how a person approves (#3325)

**Who may approve.** One approve rule decides: `may_approve` in
`policy/approve_rule.py`, asked by `check_may_decide` in
`operations/approval_queue.py` (see step 2 of the approval flow above).
MEHO reads the person's role only from the signed login token. No request
field, header or command-line flag can set it.

| Role | `safe` | `caution` | `dangerous` | `destructive` |
|---|---|---|---|---|
| Reader (also with the `approver` flag) | no | no | no | no |
| Operator | yes | yes | yes | no |
| Admin | yes | yes | yes | yes |
| Platform Admin | yes | yes | yes | yes |

The relation does not change the table: the person's own request, their
own agent's, any agent's and another person's are the same. A request
with nobody known behind the login that asked needs the role for
`destructive`. A stricter `approvals.levels` or `approvals.operations`
entry of the stored policy files raises the role that is needed; it never
lowers it. The full table with every relation is
`backend/tests/policy_plan/plan_tables.yaml` (section `approve`).
`tests/test_approve_rule_table.py` runs every cell of it through the web
console and REST, with the `may_approve` field of the list, the
decision audit row of an approve and the audit row of a refused attempt;
`tests/test_approve_rule_reject.py` checks who may reject;
`tests/test_reject_asks_approve_checks.py` checks that a reject asks the
checks next to the approve rule too (a change of rights, a grant
request, the role the operation needs) and that the console window
offers no Deny button to a person who may not reject;
`tests/test_approve_rule_card_level.py` checks a card
that the floor of an open row raised;
`tests/test_approve_rule_platform_admin.py` and
`tests/test_approve_rule_platform_admin_run.py` check a platform admin
with a lower role group in the tenant, through the approve and the run
after it.

- Agents, service principals and runners never approve, on any path
  (`NonHumanApprovalError`, checked first).
- A change of rights inside MEHO: only an Admin or a Platform Admin,
  never an Operator (`check_rights_change_approval`). A Keycloak write in
  MEHO's own login realm: only a Platform Admin. A platform admin
  approves a change of rights in every tenant, whatever their role group
  there is.
- There are no exceptions per system, per connector or for a limited
  time. Break-glass self-approval and approver routing do not decide.
- An op with a role floor (for example `targets.register` and the
  `topology.*` writes) also needs an approver with that role
  (`_check_approver_role_floor`).
- Approve and reject stay human-only: they have no MCP path
  (`mcp/human_only.py`).

**The list of who may decide.** One function answers "which roles may
decide this request": `deciders_of` in `operations/approval_deciders.py`.
It gives the roles, the lowest first, and the rule that sets the lowest
one. Three surfaces show its answer, so they never say different things:

- `meho policy explain` (`approvers.roles` and `approvers.rule`), for a
  call and for a stored request (`--request`);
- the request window of the web console: the row "Who can approve", and
  for a change of rights the row "Rights change" ("An Admin approves it
  in the web console", or a Platform Admin);
- the refusal of a person who is not an admin for a change of rights
  ("Only a Platform Admin may approve it").

The list is not worked out next to the approve. The approve, the reject
and the list ask one function that takes values, not a login:
`may_decide` in `operations/approval_queue.py`. The values are a
`DecidingPerson` (`operations/deciding_person.py`): the role, the Platform
Admin mark, the relation to the request, whether the click is in the web
console, and whether the request sets the password of the person's own
login. The approve and the reject turn the login into these values at the
door (`check_may_decide`, with `deciding_person`). The list asks
`may_decide` once per role, for a second person with a click in the web
console (`second_person`), and names the roles that pass. So every check
of the click decides the list too, in the same order:

1. A stored card that is not an object refuses every person
   (`ApprovalCardUnreadableError`, "MEHO cannot tell ..."; the "may I
   approve?" answer says `cannot_tell`).
2. A machine login never decides; a Reader without the `approver` flag
   cannot decide (`_check_person_may_decide`). Only the `user` kind counts
   as a person: an empty or unknown kind never decides.
3. A change of rights (`check_rights_change_approval`): an Admin, or a
   Platform Admin when the approval card needs one, in the web console.
4. A change of a login's or a group's rights (`check_grant_approval`):
   in MEHO's own login realm a Platform Admin in a chosen tenant; never
   the login whose password the change sets. The login that asked is the
   same login in any spelling of its UUID (`same_login`).
5. The one approve rule (`may_approve` in `policy/approve_rule.py`), with
   the level in force of the request, the relation and the stricter
   entries of the stored policy files.
6. The role the operation needs (`_check_approver_role_floor`).

The list names no role, and gives the reason, for a change of rights
whose login or group is not known (`unknown_login_or_group`), for a
request whose status is `expired` (the expiry reason), and for a stored
card that is not an object ("MEHO cannot tell ..."; `{}` stays the
supported empty card).

`who_may_decide` asks two checks before these, the two that every click
on Approve asks first, in the same order:

1. Has the deadline of the request passed (`_deadline_has_passed`, the
   check of the approve)? Then no role may approve, and the answer holds
   the expiry reason ("The time for this request ran out ..."). This
   holds also before the background job marks the request as expired.
2. Can the change still run (`nobody_approves_reason`)? When it cannot,
   for example a policy import whose stored plan has mistakes, no role
   may approve. The answer then holds the stored refusal. A stored card
   that is not an object never reaches this check: the approve, the list
   and the approvals list (`nobody_approves_on_policy`) all say "MEHO
   cannot tell ..." for it, also for a policy import.

There are three answers, and the texts follow them:

| Answer | The window and the refusal say |
|---|---|
| A role may decide | the lowest role that may |
| No role may decide | the reason the approve gives every person (the stored refusal, or "Send a new request"), and no approver |
| MEHO cannot tell (a part fails) | the same as "no role": "MEHO cannot tell who may approve this request. It cannot be approved. Send a new request." |

When no role may decide, the window shows no "Rights change" row and no
"Platform admin must approve" row. The Approve button is off for
everyone and the sign shows the reason: the expiry reason, the stored
refusal, or "MEHO cannot tell ...". A person who may decide the request
can still deny it (`approve_cannot_run` in the window, worked out in
`_who_decides` of `ui/routes/approvals/routes.py`).

A stored approval card that is not a mapping cannot be read. The list
then names no role ("MEHO cannot tell ..."), at `POST
/api/v1/policy/explain` for the request and in the request window. The
approve and the reject cannot read such a card either, so the window
shows no Deny (`right_when_card_cannot_be_read`), and it is drawn with an
empty card.

The list is about roles. What the approve checks for one person stays
with the approve: the person's own request, the person's own login, the
sign-in and the place of the click.

Where the answer depends on the values of the call (a change of a login's
or a group's rights, a policy change whose card says who decides),
`meho policy explain` for a call names no role and says so
(`approvers.reason`): it asks without the values.

Tests: `tests/test_who_may_approve_list.py` (every level and relation,
with the default policy and one stricter entry: the list of explain, the
roles the Approve button works for and the window row are the set of the
plan data), `tests/test_approval_window_names_who_decides.py` (the
window before any click), `tests/test_approval_deciders.py` (the edge
cases of one request) and `tests/test_one_decide_function.py` (the table
test: the list equals the roles whose click goes through, for every
level, relation and special request; the door and `may_decide` give the
same answer; no role for an expired request or a card that is not an
object; a second tenant's policy never changes the list).

**How a person approves.** The web interface is the normal place. An
approval needs only a normal session.

- **Web interface:** a signed-in person with the right role clicks
  **Approve**. One click is enough, also for a `destructive` change. The
  console asks for no new sign-in. The proof on the approval row is the
  session's own sign-in (`channel: web`, method `session`).
- **Command line:** `meho approvals approve <id>` opens one browser
  sign-in per run, made only for approvals (the client
  `meho-cli-approve`, #3979, #5515). This is how the command line gets a
  person's session. One sign-in approves every request of the run, also
  several `destructive` ones. The stored `meho login` token, an MCP
  token, an API token and an agent token never approve.
- **REST:** the same rule as the command line: the token must be a
  person's token of the approval client. Details:
  [Approve needs a person's token of the approval client](#rest-backendsrcmeho_backplaneapiv1approvalspy).
- **Reject** needs no approval sign-in, on every surface.
- **One approve needs a fresh sign-in:** a person who approves their own
  change of rights needs a sign-in at most
  `PER_ACTION_SIGN_IN_MAX_AGE_SECONDS` old (default 5 minutes), the limit
  of the dangerous settings (`fresh_sign_in_missing` in
  `operations/approval_queue.py`). When another Admin approves the
  change, a normal session is enough. In the console the approval window
  then shows **Sign in to approve**: a link to the console login that
  asks for the credentials again. In test mode the robot login is not
  asked.

**The approval sign-in flow is shown in health (#6280).** The realm file
binds the client `meho-cli-approve` to its own Keycloak login flow
`meho approval sign-in level`: one conditional sub-flow with the level
step (approval level 2, maximum age 0), the password form, then the
one-time code step when the person has a code app. No other step. The built-in realm has it
from the realm file; the bootstrap Job makes it and binds the client on
every upgrade, and stops when `meho-admin` lacks `manage-realm`
(docs/codebase/core-bootstrap.md). On a customer's own Keycloak an admin
sets it up by hand or with `keycloak.authflow.ensure_approval_flow`.
`auth/approval_sign_in_flow.py:read_approval_sign_in` reads the realm with
the backplane's Keycloak admin client and puts the state into
`/api/v1/health` (and `meho_status`) as `approvals.sign_in`:

| `state` | Meaning |
|---|---|
| `ok` | The flow has exactly the steps of the realm file, and the client's browser flow is this flow. |
| `flow_missing` | The realm has no flow with that name. |
| `flow_differs` | The flow has other steps; `detail` names the first difference. The realm stage and the operation never bind the client to it. |
| `not_bound` | The flow is right, but the client is missing, has no own browser flow, or uses another flow (`detail`). |
| `not_checked` | The check could not run; `detail` is a reason word. A setup MEHO knows: `keycloak_admin_not_configured`, `no_right_to_read_login_flows`, `no_right_to_read_realm`, `no_right_to_read_clients`. A failed read (`read_failed`): `keycloak_timeout` (5 seconds for the whole check), `keycloak_unexpected_answer`, `keycloak_unreachable` or `keycloak_check_error` (any other error). |

A failed read is never `ok`. The answer is kept for 60 seconds per
admin URL and client (`_KEEP_S`), because `/api/v1/health` and
`meho_status` are called often; a fix in Keycloak shows up within a
minute. A failed read is kept only 5 seconds (`_KEEP_FAILED_S`). The expected steps are the ones of
`keycloak.authflow.ensure_approval_flow` (`approval_flow_difference` in
`connectors/keycloak/ops_authflow.py`), so the check, the operation and the
realm file agree. `meho doctor` turns the state into its line `approval
sign-in` (`cli/internal/cmd/doctor_approval.go`): `ok` passes, every other
state is a warning with the fix. The state is shown only. It decides no
approve: in every state an approve needs a person's token of the approval
client and nothing more.

**The sign-in levels of the realm (#6281).** With no level names in the
realm, Keycloak gives `acr` `"1"` to every sign-in that asked for
credentials, whatever flow ran. So the realm names its levels in the realm
attribute `acr.loa.map`, one table shared with the passkey touch:

| Level | `acr` | Given by |
|---|---|---|
| 1 | `"1"` (no name) | any normal sign-in |
| 2 | `meho-approve` | the approval sign-in flow (its level step: level 2, maximum age 0) |
| 3 | `meho-touch` | the passkey touch flow |

`meho approvals approve` and the console's second sign-in send
`acr_values=meho-approve` (`cli/internal/auth/freshsignin.go`,
`ui/auth/approval_sign_in_routes.py`). MEHO asks for no level at an
approve: it records the `acr` it saw on the approval row
(`approval_auth.acr`) and checks nothing about it. So a person who signs
in only through a company login approves like every other person.

**The console's second sign-in client (#6282).** The console has its own
approval client, `meho-web-approve` (`UI_KEYCLOAK_APPROVE_CLIENT_ID`): a
confidential client with the secret of `meho-web`, bound to the same flow
`meho approval sign-in level`. The console uses it for one thing: the
fresh sign-in before it shows a secret value
(`ui/routes/secret_values/sign_in.py`). An approve does not use it. Its
redirect URI is `<public URL>/ui/auth/approval-callback`.

- `GET /ui/auth/approval-sign-in?return_to=…`
  (`ui/auth/approval_sign_in_routes.py`) needs a console session. It
  sends the browser to Keycloak with this client, PKCE, `prompt=login`,
  `max_age=0` and `acr_values=meho-approve`. The pending flow keeps the
  session id, because the browser leaves out the `SameSite=Strict`
  session cookie when a login server on another site sends it back.
- `GET /ui/auth/approval-callback` checks `state` and the login-binding
  cookie like the normal callback, exchanges the code with the approval
  client, checks the token through the JWT chain, and keeps it
  (Fernet-encrypted, `web_session.approval_token`, migration 0176) only
  when `azp` is the approval client and `sub` is the session's person.
  Else `403 approval_sign_in_other_person`. The normal login is
  unchanged.

`/api/v1/health` shows the state of the command line's approval client in
`approvals.sign_in` and the state of the console's client in
`approvals.web_sign_in`
(`approval_sign_in_flow.read_web_approval_sign_in`; an empty
`UI_KEYCLOAK_APPROVE_CLIENT_ID` is `not_bound`). It shows no sign-in
level: MEHO asks for none.
`approvals.sign_in` is `ok` only when the realm really gives the level:
the flow steps, the level step settings (`loa-condition-level` 2,
`loa-max-age` 0), `acr.loa.map` with `meho-approve` = 2 and no other name
on level 2, no own `acr.loa.map` on the client, and the binding. Direct
grant or device grant on the client is `flow_differs` too. The
realm stage (`core/keycloak_flows.py:ensure_levels`, and step settings in
`ensure_flows`), `meho admin keycloak bootstrap-clients` and
`keycloak.authflow.ensure_approval_flow` all add `meho-approve` to
`acr.loa.map` and keep the names already there. All three stop before
they write when another name already has level 2, or when the approval
client has its own `acr.loa.map` (shared rules in
`core/keycloak_levels.py`; the Go copy is in `flows.go`). The realm stage
makes only the login flows that the realm file binds to a client other
than `meho-web` (`stage_flows`), so it never makes or binds a flow of the
console client, such as the passkey touch flow. The flow got a new name
with the level, so an upgraded realm gets the new flow and the client is
bound to it; the earlier flow `meho approval sign-in` stays unused.

Every approval records who approved (`reviewed_by`), whether it was a
self-approval (`self_approved`), which rule allowed it (`approval_rule`)
and the proof of the approve (`approval_auth`: channel `web` or `rest`,
method `session`, `approval_sign_in`, `one_time_code` or
`test_mode_robot_session`).

With `AUDIT_CLIENT_IDENTITY` on (off by default), approvals also name the
login client (see the `client` block in [audit_query.md](audit_query.md)):

- The request keeps the requester's `client` block in its stored effect
  (`proposed_effect["client"]`). No new column. A request made again for
  an earlier requester (a step of a multi-step operation that waits again)
  keeps that requester's block: `requester_of` reads it from the approved
  request, and `ResumeRequester.client` carries it. The reviewer who runs
  the step is never named there.
- The `approval.decision` row of an approve adds `approver_azp` and
  `approver_channel` (`web` or `token`) next to `approval_auth`.
- For an approve over REST (`/approve` and `/decide`, so also `meho
  approvals approve`), the row also keeps the `User-Agent` header, cut to
  256 characters: `"approver_user_agent": {"value": "...",
  "self_declared": true}`. The tool sends this text about itself, and MEHO
  cannot check it.

## Changes of rights: who the change is for

`operations/grant_approval.py` checks the Keycloak writes that change who
has rights: `keycloak.group.member.add`, `keycloak.role_mapping.assign`,
`keycloak.role_mapping.client.assign` and `keycloak.group.update_attributes`.
It also checks two writes that change how a login signs in:
`keycloak.user.update` (a new email or user name) and
`keycloak.user.credential.delete` (a passkey or one-time code removed).
The connector registers them
(`connectors/keycloak/ops_write_grant.py`) and adds a `grant` block to the
preview of the waiting request:

- `user_id`: the login the change is for. A user name is resolved to its
  id when the request is parked.
- `group_id`: the group the change is for, resolved the way the handler
  resolves it. An id in the params wins; without one, the name is looked
  up on its level (`parent_id`). So a request cannot name one group and
  point at another by id.
- `login_realm`: the target manages a realm of MEHO's own login, see
  `_backplane_login_realms()`.
- `platform_admin`: the group the handler will change is the platform
  admin group, the roles include the platform admin role, or the change
  gives a role of the `realm-management` client (in any case). For a role
  change in the login realm, the parts of the role count too (see "A role
  is judged by what it really gives" below).
- `members`: for a group attribute change in the login realm, the ids of
  the logins in the group (up to 1000, read page by page). `None` when
  they could not be read, when Keycloak answers with something that is
  not a list (an error object, `null`), or when the group has more. The
  card shows it; no approval rule reads it.

A value that could not be read is `None`, never a guess.

The shared check (`check_may_decide`, used by `approve_request`,
`reject_request` and `approve_right`) calls `check_rights_change_approval`,
then `check_grant_approval`. The second refuses with `ApprovalRoleFloorError`
(403):

- when the login or the group the change is for is unknown (the lookup
  failed when the request was parked). Nobody can approve such a request;
  the requester sends a new one;
- in the login realm, when the approver is not a platform admin, for
  every change of rights there; the text says why when the change can
  give platform admin rights (a group or role that gives them; see "How
  MEHO decides that a group change gives platform admin rights" and
  "Every Keycloak write in the login realm needs a platform admin" in
  [connectors-keycloak.md](connectors-keycloak.md));
- when the change is a `secret.move` that sets the password of the
  approver's own login (`FOR_LOGIN`).

`register_grant_op` takes `applies`, a check of the params: only a request
that passes it counts (`secret.move` with a Keycloak side). Such an op does
not count in `is_rights_change_op`. With `per_call=False` an op is checked
here too, but it gets no per-call mark and does not count in
`is_rights_change_op`: it is a change of rights only in the login realm
(the Keycloak writes that only take away). Such an op can register a check
by its params (`register_grant_cover_check`, `operations/grant_cover_check.py`):
when the check says so, the policy gate looks up no standing grant and no
run approval for the call.
A card can name the login of a change whose params name none: the `grant`
fact `for_login` (`FOR_LOGIN`, set by a `secret.move` that sets a password
in the login realm). Then that login never approves it, and an unknown
login cannot be approved. `register_harmless_keys_rule`
records an op whose card carries `harmless_keys_only`
(`HARMLESS_KEYS_ONLY`); `grant_changed_since_request` refuses the run of
such a request when the approved card does not have it
(`GRANT_REASON_OLD_CARD`), in every realm. The Keycloak rule that uses it
is in "Every Keycloak write in the login realm needs a platform admin" in
[connectors-keycloak.md](connectors-keycloak.md). `platform_admin_reason(request)` gives
the reason a platform admin must approve (from `platform_admin_reason` in
the `grant` block), or `None`; the refusal text and the console card show
it.

An admin may approve a change of their own login and a change of a group
they are in, except a `secret.move` that sets the password of their own
login (`FOR_LOGIN`). In the login realm one platform admin is enough
(#7651): the platform admin who asked (`principal_sub`) may approve it,
whatever way they asked (the web console, a token, the command line, MCP
or their own agent), also a change that can change the approval sign-in.
`create_pending_request` still stores `asked_in_web_console`
(`ASKED_IN_WEB_CONSOLE`) in `proposed_effect`, but it no longer decides who
may approve. A platform admin behind the agent, service or runner login
that asked may approve it too. A request without the `grant`
block, or with a group MEHO could not read, gets the strict rule. The decision audit row carries `grant_user_id`,
`grant_group_id` (when the change names a group), `grant_for_approver`,
`grant_in_login_realm` and, when the request named one, `grant_username`.
MEHO does not link two logins of one person.

**The run is bound to the ids the approver saw.** The handlers resolve a
user name or a group name again when the change runs. A name can move to
another account or group while the request waits. So right before every
approved run, `grant_changed_since_request` builds the card again against
the live system and compares `user_id` and `group_id` with the stored
ones. A changed id, or one that cannot be read, refuses the run with the
`object_changed_since_approval` error code. The check runs for every
change of rights, also without a preview hash, in the shared resume check
`refuse_resume_if_preview_changed` (the approve surfaces and the agent's
own resume) and in the re-run after a failure (`approval_rerun`).

**The run is also bound to the facts that decided who may approve.** The
same check refuses the run:

- when the change now needs a stricter approval than the one it got: the
  live card says login realm or platform admin where the saved one said
  no, or cannot say which it is;
- for an operation registered with `bound_ids` (a card key and a refusal),
  when the live card lists other ids under that key than the saved card.
  `keycloak.user.credential.delete` uses it for `will_remove`, so the run
  removes only the credentials the approver saw. This check runs before the
  handler reads the system again, so the handler also compares its own
  read with the approved card (`approved_preview`) before it deletes.

### A role is judged by what it really gives

A role can be made of other roles, and those can be made of more roles.
For `keycloak.role_mapping.assign` and `keycloak.role_mapping.client.assign`
in the login realm, the connector reads the parts of every named role, on
every level (`ops_write_effective_roles.py`), and puts them on the card as
`effective_roles`. Each entry has `id`, `name`, `client_id` (`None` for a
realm role), `realm_management` and `login_role`. `realm_management` marks
a role of the `realm-management` client. `login_role` marks a realm role
that MEHO's login turns into platform admin rights. As at login, that is
only the realm role whose name is exactly `JWT_PLATFORM_ADMIN_ROLE_NAME`
(same case). When the setting is unset, no role has this mark.

If any part has one of these marks, `platform_admin` is true, so a platform
admin must approve. If no part has a mark, `platform_admin` is false. The
name of the role that was asked for does not decide. If MEHO cannot read all the parts (a read fails, a role is
missing, more than 500 roles, nesting deeper than 10 levels),
`effective_roles` is `None` and `platform_admin` is the strict case.
Outside the login realm the list is empty and nothing changes.

The run is bound to the list. Both ops are registered with `bound_ids` on
`effective_roles`: if the live list has other role ids than the approved
one, the run is refused and a new request is needed. A request parked
before this rule has no list, so it is refused at the run too, in every
realm. Both ops are also registered with `bound_ids_missing`, so this
refusal says plainly: "This request was made before MEHO read what a role
gives. Send it again."

## The rights-change mark: an admin approves it in the web console

A waiting request can carry one mark: "this is a change of rights"
(`ApprovalRequest.rights_change`). Only an admin approves it, and only
with a click in the web console (`Operator.web_session`). The admin may be
the person who asked: the decision row then has `self_approved: true` and
the rule of the approve rule that allowed it. An Operator never approves
it, at any risk level.

**One check.** `Operator.may_approve_rights_change()` decides who is an
admin: a person in a chosen tenant with the `tenant_admin` role or
platform admin rights. It is used by `check_rights_change_approval` in
`operations/grant_approval.py`, which the shared check
(`check_may_decide`) runs first. So the approve, the reject and the "may I
approve?" sign (`approve_right`) give the same answer. The refusal is one
sentence:

- not an admin: "This is a change of rights. Only an admin may approve it."
- an admin on the command line or over REST (no web session): "This is a
  change of rights. Approve this change of rights in the web console."
  This holds also for another admin's request.
- a reject gets the same two answers with the word "reject": "Only an
  admin may approve or reject it." and "Reject this change of rights in
  the web console."

The REST detail is `rights_change_required: <that sentence>`, and
`may_approve_reason` is `rights_change`.

**Only a platform admin, when the card says so.** An operation can
register a check of its approval card with
`register_platform_admin_approves`. When the check gives a reason,
`check_rights_change_approval` refuses every approver who is not a
platform admin, with that reason. `policy.op_edit` and
`policy.op_remove_override` use it: a request that ends approval
(`ends_approval` on the card) or changes the whole install needs a
platform admin ("This edit turns approval off or changes the whole
install. Only a platform admin may approve it."). `policy.apply` uses it
too: a card with `scope: install` needs a platform admin, because the
run of an install import refuses anyone else.

A click on Approve for a policy change is refused when the person who
clicks may not run that change, for example an Admin who is not a
platform admin on an import for the whole install. MEHO stores no
approval, the request keeps waiting as it was, and a platform admin can
still approve it.

**Nobody, when the change cannot run.** An operation can register an
async check with `register_nobody_approves`: it gets the approval card,
the call's values and the tenant, and says why the change cannot run, or
nothing. MEHO runs it in three places: in the dispatcher after the card is
built and before the request is stored (the call answers
`refused_before_approval` and nothing is stored), in `preview_operation`
for a call that would wait (the same refusal), and at every approve click
in `_load_pending_for_approval`, for every person, also a platform admin,
before anything is recorded. A click on Reject by a person the approve
rule allows still clears the request.
An operation with no registered check takes the same path as without the
hook.

`policy.apply` registers `import_refusal`, the one answer to "can this
import run?". Its run does not call it: the run calls the same named checks
(`import_named_refusal`) first, then `apply_policy` compares the plan with
the card (see below). So nothing the run refuses can pass the store, the
preview or the click. It refuses, in this order: the
card has no plan; the plan has mistakes (it names them); the file does not
match the call's `file_sha256`; the stored policy changed after the plan
(the call's `based_on`); the install's limits or classifications changed
after the plan of a tenant import. A changed stored policy depends on the
moment, so it can still turn up at the run. An admin's run at once in the web console has no card; there the
import plans the file itself and its own checks refuse it.

The named checks read only the stored policy files, so they also have a
form that reads nothing (`import_refusal_with`, registered with
`register_nobody_approves_on_policy`). The approvals list asks it for each
pending row with the policy files it read once for the page
(`approval_rights.cannot_run_on_list`), so a stale import shows no
"Waiting for you", is not put first, and its row says why nobody can
approve it (`data-approval-cannot-run`). The "approve in order" window
counts such a step as one the person may not approve
(`approve_right_on_list`, reason `cannot_run`). The list does not make the
plan again: an import the compare below would refuse can still look
approvable there, and the click refuses it. The request window keeps
`approve_right`, so an admin can still deny a stale import there (#8034).

At the click the compare is the last check inside `import_refusal`, after
the named checks (`import_named_refusal`); it runs only on a stored card
(the hook's `stored` flag): at the approve click, and when same-call reuse
looks for a waiting request of the same call. MEHO makes the plan again, now, from the stored file and the
state of now, and compares what it does (the diff, the mistakes and the
no-change part, in one fixed form: every object with its keys sorted, every
list sorted by that form; not the warnings) with the card. When they
differ, nobody can approve: "The import would do something else now than
the card shows, so nobody can approve it. Make a new request." This catches
any stored change that alters the import, also one no named check knows,
for example a removed risk-level edit or a new operation in the catalog.

At the run the compare is inside `apply_policy`, on the one plan it builds
under the policy lock: the run calls the named checks
(`import_named_refusal`), then `apply_policy` compares that plan with the
card (`check_plan`) and saves that same plan; a different plan is refused
with the same sentence before the first change.
With `APPROVAL_SAME_CALL_REUSE` on, a waiting request whose card does not
match the plan of now is not given out again: the same call gets a new request
with a new card. The old request waits until its time limit ends it; every
approve click on it is refused, and a reject clears it. The store and the
preview are not compared: their card was just built, and the preview's card
is the short form.

**The audit row of a refused click in the web console.** The console
answers a refused click on Approve or Reject with a page, often with HTTP
200. The one audit row of the click has `outcome: refused` in its payload
and the kind of reason in `error`: `exception_class` (for example
`RightsChangeApprovalError`), or `error_code` `fresh_sign_in_required`
when the session's sign-in is too old to approve the person's own change
of rights. `error_code` always holds a code, never a sentence. It is a
known code (`REFUSAL_CODES`: `fresh_sign_in_required`) when the text
starts with that code and a colon. Every other text gets `approval_refused`.

Run approvals (`RunApprovalService.approve`): a list with a rights-change
operation is refused for everyone (`rights_change_required`): a run
approval list never covers a change of rights. The turn-down of such a
pending list is refused for everyone too. A list knows the operation
but not the realm, so every registered group or role operation counts.

**An admin's own call in the web console waits like every other call.**
The policy gate has no rule of its own for a change of rights in the web
console: the call gets the answer of its level in force
(`operations/decide_call.py`). So it waits, and the admin approves it in
the web console; the admin may be the person who asked (see above). In
MEHO's own login realm only a platform admin approves it
(`check_grant_approval`). `operations/rights_change_console.py` keeps
`params_write_credential` (with the check a connector registers with
`register_credential_params_check`; the Keycloak writes register
`carries_credential`, which looks for keys such as a client's `secret`, a
user's `credentials` or a `password`).

In the login
realm the guard of `connectors/keycloak/ops_meho_own_login_guard.py`
refuses many of these writes first, before any wait (a delete or most
changes of a client MEHO signs in with, a new mapper on it, most realm
keys), and no approval lets them run. A change that can change the
approval sign-in and that the guard lets through
always waits, also for a platform admin in the web console
(`may_make_alone`); a platform admin approves it, and that may be the
platform admin who asked or a person behind the login that asked
(#7651): a connector registers a check
of such a request with `register_approval_sign_in_check`
(`operations/approval_sign_in_writes.py`; the Keycloak checks are in
`connectors/keycloak/approval_sign_in_writes.py`). For Keycloak these
are: a `client.update` of a sign-in client, or one that sets the
`clientId` of one on another client; a `client.create` with the
`clientId` of a sign-in client; a `client.delete` of a sign-in client; a
`protocol_mapper.create` on a sign-in client or of a sign-in claim; a
scope mapper update of a sign-in claim; and a `realm.update` of other keys
than names, mail, events and languages. The sign-in clients are the CLI
and web approval clients, the console login client and the client of the
Keycloak admin API (`KEYCLOAK_ADMIN_CLIENT_ID`), compared without letter
case. The key
`asked_in_web_console` of `proposed_effect` is internal
(`INTERNAL_EFFECT_KEYS` in `operations/_preview.py`): no approval response
returns it.

`policy.apply` and `policy.classify` check again in the handler: a run
by the person who asked (the admin approved the own request, or a re-run
of a failed approved request) writes only for an admin in the web console.

**Who sets the mark.**

- The park step (`create_pending_request`) sets it for a group or role
  change in MEHO's own login realm (`grant_facts`, see above). Outside
  the login realm, such a change carries the mark when its operation is
  also registered with `register_rights_change_op` (every Keycloak one
  is, see the next point).
- An operation registered with `register_rights_change_op` is a rights
  change on every request. `policy.classify` (a change of a category,
  labels or the "always wait" mark, see
  [policy-classification.md](policy-classification.md)) is one. The
  Keycloak connector registers every write that is a change of rights this
  way, also the group, role and login writes above (`GRANT_OPS` in
  `connectors/keycloak/ops_write_grant.py`), so they carry the mark in
  every realm. The login-realm checks above come on top.
- Any other caller passes `rights_change=True` to `create_pending_request`.

**No grant and no run approval covers a registered change of rights.**
`register_grant_op` and `register_rights_change_op` also mark the
operation with `declare_per_call_approval`. So making a standing grant for
it is refused, a stored grant row does not clear a call, and a run approval
list that names it is refused. This is one rule in the core: a connector
that registers a change of rights needs no second mark. The Keycloak
writes that are changes of rights are listed in
[connectors-keycloak.md](connectors-keycloak.md), "Writes that are
changes of rights".

A request parked before the column existed has no stored mark. It counts
through the same `is_rights_change` check, so an upgrade weakens nothing.

**Where the person sees it.** `ApprovalRequestView.rights_change` on REST.
`meho approvals show` prints `Rights change: approve this change of rights in the web console`,
and the request window in the web interface shows the same sign
(`data-approval-rights-change`).

**A tenant with one admin, and a change a platform admin must approve.**
A platform admin must approve a waiting change of rights where the card's
`login_realm` fact is true: the change is in MEHO's own login realm, in
`master` or in the target's admin realm, or MEHO could not make sure that
it is not. One platform admin is enough: the platform admin who asked may
approve it, whatever way they asked (#7651). So the note warns only when
MEHO finds no platform admin who may approve. In every other realm, the
person who asked approves the waiting change in the web console, so MEHO
shows no platform-admin note there.

- `auth/tenant_admins.py` counts the admins of a tenant with MEHO's own
  Keycloak admin client: the enabled members of every group (at any level)
  whose attributes give `tenant_admin` in the tenant (`tenant_role` with
  `tenant_id`, or `meho_tenant` `<tenant>:<name>:Admins`) or
  `platform_admin`. A child group takes a missing attribute from its
  parent, as the token does. A service account (a username that starts
  with `JWT_SERVICE_ACCOUNT_USERNAME_PREFIX`) is not counted: only a
  person may approve. The answer is kept 60 seconds per tenant.
- The count is "not known" (`None`) when the admin client is not set up,
  a read fails or is refused, platform admins come from a realm role
  (`JWT_PLATFORM_ADMIN_ROLE_NAME`), or no enabled admin is found. "Not
  known" never gives a warning.
- At request time, `rights_change_note` in `operations/approval_queue.py`
  runs after the request and its approval step event are saved (the
  dispatcher, the composite step and the MCP read of an own request),
  outside the `try` that answers "denied". For every waiting change of
  rights (`is_rights_change(request)` is true) it calls
  `only_admin_note(tenant_id, requester_sub, login_realm=...)` in
  `auth/tenant_admins.py`:
  - the "no admin" note shows for every waiting change of rights with a
    sure count of zero admins, also `policy.apply`, `policy.classify` and
    a change in any other realm;
  - the platform-admin note shows only when MEHO finds no platform admin in
    the tenant (with `asker_never_approves`: none other than the person who
    asked), and the card's `login_realm` fact is true, by the
    facts the approve uses: `grant_facts(request)` is not `None` and its
    `login_realm` is true. The connector sets the fact for MEHO's own
    login realm, for `master` and for the target's admin realm, and also
    when it could not make sure that the change is not in one of them. A
    card without the realm fact counts as the login realm, as in the
    approve.

  `policy.apply`, `policy.classify` (they have no realm) and a change in
  another realm get no platform-admin note. A platform admin who may approve and a count
  that is not known give no note. Only platform admins count here, because in
  these realms only a platform admin approves. So an asker who is a tenant
  admin, an Operator, an agent or a service login gets the note when the
  tenant has no platform admin. A failed read of the note gives
  no note; the call still waits for approval. The platform-admin note is in
  `extras.approval_note` and at the end of `error`: "A platform admin must
  approve this change. It is in MEHO's own login realm, in `master` or in
  the target's admin realm, or MEHO could not make sure that it is not. A
  platform admin who asked for it may approve it themselves. MEHO found no
  platform admin in this tenant." and a link to the approvals guide. For a
  change that sets the password of the asker's own login, the asker is
  always refused (`asker_never_approves` in `grant_approval.py`): the
  asker does not count, and the note leaves out the sentence "A platform
  admin who asked for it may approve it themselves." and ends "MEHO found no
  other platform admin in this tenant." The request is still stored, so an admin
  added later can approve it. `meho operation call` prints the note under
  the parked hint. The web console shows it in the waiting answer of the
  Keycloak pages, the operation run window, and the classify page.
- `/api/v1/health` and `meho_status` report the number of tenant admins and
  platform admins together in `approvals.rights_change_admins`. The number
  of platform admins on their own is not in them.
- `GET /api/v1/tenants/platform-admins` gives the number of platform admins
  of the caller's tenant (`platform_admin_count`), or `null` when MEHO
  cannot count them. Only an Admin of the tenant or a platform admin (also
  one with a lower role group in the tenant) may call it; anyone else gets
  403 `insufficient_role`.
- `meho doctor` reads that route for its line "second admin"
  (`cli/internal/cmd/doctor_approval.go`). With zero platform admins it
  warns "No platform admin in this tenant: nobody can approve a change of
  rights in MEHO's own login realm." Its fix says "add a person to the
  Keycloak group MEHO-Platform-Admins; MEHO counts only the platform admins
  who get the rights from a group". The group name comes from
  `keycloak.PlatformAdminGroupName`. One platform admin gives an ok line
  with a plain note: "1 platform admin in this tenant; one is enough to
  approve changes of rights. A second platform admin is good practice, in
  case the first one loses access." Two or more platform admins give an ok
  line. A caller who may not call the route (403) gets a skipped line "not
  checked: needs an admin login", and the doctor does not fail. A count that
  is not known, and a backplane without the route (404), give no line.
- The count skips a group member with no id, an empty id or an id of only
  spaces. The platform admins are then not known.
- A member of a group that gives `platform_admin` counts as a platform
  admin, unless their own `platform_admin` value is not `true`. Such a
  member still counts in `approvals.rights_change_admins`, but not as a
  platform admin. A person who has the rights only from their own value is
  not counted, in line with the guard for the last platform admin, which
  also counts only the people who have the rights from a group.
- The fix of the `meho doctor` line "approval sign-in" says who runs
  `keycloak.authflow.ensure_approval_flow`: the call waits. Asked in the
  web console or with a token, the platform admin who asked may approve it.
- The note for each number of admins (`only_admin_note`):

  | Admins | Note |
  |---|---|
  | no admin at all | "This tenant has no admin." and the guide link, for every waiting change of rights. No sentence about who must approve, because one more admin would not be enough. |
  | no platform admin | the full note above and the link, only where the card's `login_realm` fact is true; elsewhere no note. This holds when the tenant has tenant admins only, too. |
  | only the requester is a platform admin | no note: they may approve it themselves. For a change that sets the password of their own login, the shorter note ending "MEHO found no other platform admin in this tenant." |
  | another platform admin | no note |
  | not known | no note |

  The "no admin" note shows only for a sure count of zero. Today the read of
  the realm gives "not known" instead of zero (see above), so this note comes
  into use when that read changes. On an approved request (a retry with the
  same key), the part about who must approve goes and the rest stays in every row.

## The "may I approve this?" answer (#3329)

People see, for each request, whether they may approve it and why not.
MEHO works the answer out on the server; the command line and the web
interface only show it.

- **Where it is worked out.** `approve_right(operator, request,
  policy=...)` in `operations/approval_rights.py`. It asks
  `check_may_decide`, the function that `approve_request` and
  `reject_request` ask, so the answer also says whether the person may
  reject. The caller must pass the stored policy files. The checks, in
  the order of the approve: a machine login never approves
  (`not_a_person`), a `read_only` person without the `approver` flag
  cannot decide (`no_approval_access`), only a `pending` request can be
  approved (`not_pending`), the role rules and the one approve rule
  (`rights_change`, `own_change`, `wrong_group`), and the role floor of
  the operation (`role_too_low`). While a stored approvals part cannot be
  read, everybody but a Platform Admin gets `policy_not_readable`. The caller loads the stored policy
  files once per request (`load_approve_policy`) and passes them, so the
  stricter entries count in the list as at the click.
  Otherwise the answer is `ok`. For the person's own request or their
  own agent's that the approve rule allows, the answer is yes with
  `own_change`. It does not check what can change before the click: the
  sign-in age, the deadline, the params and the preview binding. The
  approve still checks those. The read writes nothing.
- **REST.** `GET /api/v1/approvals` and `GET /api/v1/approvals/{id}`
  carry `may_approve` and `may_approve_reason` for the caller. The
  withdraw answer leaves both `null`. `POST …/decide` answers with
  `self_approved` and `approval_rule` after an approve: the same values
  as the `approval.decision` audit row.
- **Command line.** `meho approvals list` has an `APPROVE` column
  (`yes`, `yes:own_change`, `no:<reason>`, `-` when not pending).
  `meho approvals show` has a `May approve` line. `meho approvals
  approve` prints a self-approval line after a self-approval (also with
  several ids and with `--in-order`). On a 403 it prints the server's
  text as it is, then says the web interface is the normal place to
  approve.
- **Web interface.** The request window shows the answer for a pending
  request, and the Approve button is disabled when the answer is no.
  This is not a new gate: the approve POST runs `approve_request`,
  which checks again (see the module docstring of
  `ui/routes/approvals/routes.py`). After a self-approval the outcome
  card says so. A refused approve (403) shows the server's refusal text
  as it is in its banner, then the same hint as the command line
  (`WEB_APPROVAL_HINT`: the web interface is the normal place to
  approve). A refused reject carries no hint. The routes find a refused
  own-change approve by the `SelfApprovalForbiddenError` cause, because
  since #3328 the detail is the plain refusal text, not the
  `self_approval_forbidden` token.
- **"Approve group in order" window** (`ui/routes/approvals/in_order.py`).
  Each pending step shows the same answer. When a step the run has not
  reached says no, the window says the run will stop there; the steps
  before it can still go. A step the run approved as a self-approval
  says so on its row, and the done banner counts them. A refused step
  shows the refusal text and the hint. Each step's approval checks
  again.

### The policy rule on the request (#6044)

The old policy evaluator never runs, so no "may I approve?" answer and no
approve is compared with it, and the approve path writes no shadow record
([policy-evaluator.md](policy-evaluator.md)).

A new request stores the policy rule that decided the call:
`approval_request.policy_rule` (`{"source", "rule_id", "text",
"decided"}`) and `policy_version` (migration `0168`). The rule is the rule
of the policy model that decided (`model:<rule>`), with `decided` true
(`policy/stamp.py`). Its `approval.request` audit row has the same rule in
`audit_log.policy_rule`. The `approval.decision` rows name no rule, also
an expiry that a retry writes for an old overdue request. The console
shows a "Policy rule" line in the request details.

### The "Raised" line on the request

A request whose level in force (`proposed_effect.safety_level`) is above
the level of its operation's own row (`proposed_effect.registered_level`)
shows one more line in the console request details, for example "Raised:
the target is high risk", "Raised: inside MEHO" or "Raised: the call cannot
be undone". The line is the reason that the policy decision recorded when
the call was made: the `wait_reason` of the request's `approval.request`
audit row names the rules that set the level
(`recorded_level_reasons` in `operations/decide_call.py`). The console reads
that record (`read_recorded_reasons` in `ui/routes/approvals/raised_level.py`,
called by `operations_for` in `render.py`) and `raised_line` gives the line.
Nothing is worked out a second time, and nothing more is stored. A request
whose record names no reason with a line shows no line.

A higher level that a tenant or the installation stored for the operation
is in both levels of the card, so the two are equal. The record names this
raise (`raised_by_tenant`, `raised_by_install`), and the request shows its
line: "Raised: this tenant set a higher level for the operation" or
"Raised: this installation set a higher level for the operation". For every
other reason the line shows only when the first level is above the second. The answers that an agent
reads have no new field. See `docs/codebase/policy.md`, "The default
policy", part "High-risk targets".

### The `routing` section of a policy file limits nobody

A policy file may hold a `routing` section ([policy.md](policy.md)). It
is stored as data, and the import still checks its entries
(`routing_mistakes` in `policy/routing.py`). It does not decide who may
approve: the one approve rule and the stricter entries under `approvals`
of the policy files do (`policy/approve_rule.py`).

A new request stores no approver kinds: `approver_roles`, `approver_rule`,
`approver_category` and `approver_install_category` stay NULL (migrations
`0167` and `0173` added them; a database step only adds). The click reads
none of them. The `approval.request` and `approval.decision` audit rows of
an older request that stored them still carry `approver_rule` and
`approver_roles`.

**At the click** (`_load_pending_for_approval` in
`operations/approval_queue.py`) the checks run in this order:

1. A machine login never decides, and a `read_only` person without the
   `approver` flag cannot decide (`_check_reviewer_role`).
2. The request is loaded for the person's tenant, under a row lock, and
   must still be pending.
3. The deadline has not passed (`ApprovalRequestExpiredError`).
4. The operation's own check that the change can still run, for every
   person, also a platform admin (`nobody_approves_reason`, registered
   with `register_nobody_approves`).
5. Who may decide (`check_may_decide`, with the stored policy files read
   once by `load_approve_policy`):
   - the role rules of a change of rights: a change of rights inside MEHO
     only for an Admin or a Platform Admin, in the web console
     (`check_rights_change_approval`), and a change of a login's or a
     group's rights (`check_grant_approval`);
   - the one approve rule (`may_approve` in `policy/approve_rule.py`):
     the person's role, the level in force of the request, the person's
     relation to the request (their own request, their own agent's, any
     agent's, another person's, or nobody known) and the stricter
     entries of the policy files. A refusal of the person's own request or
     their own agent's is `SelfApprovalForbiddenError`; any other is
     `ApprovalGroupForbiddenError`;
   - the role floor of the operation (`ApprovalRoleFloorError`).
6. The params hash, when the caller sends the params
   (`ParamsMismatchError`).
7. The preview binding of a request that is `destructive` by its own row
   (`PreviewBindingMissingError`).

Then `approve_request` checks a delegated decision (allowed only while
test mode is on) and, only for the approver's own change of rights, the
age of the sign-in (`fresh_sign_in_missing`).

`approve_right` in `operations/approval_rights.py` asks the same
`check_may_decide`, so the console sign and the approval card, the REST
fields `may_approve` / `may_approve_reason`, the "waiting for you" order
and the push recipients (`approve_right_any_status`) say what the click
decides. They do not check what can change before the click: the sign-in,
the deadline, the params and the preview binding.

**Console.** The request window shows "Who can approve" from the list of
who may decide (see "The list of who may decide" above). The bell list
names no approver. There is no **For you** tab (`tab=for_you` is an
unknown tab, 422), and the bell counts every pending request of the
tenant (`count_pending`, a count query of its own). The bell list shows
at most 50 rows; the count goes on past that. The Pending tab still lists
the requests the signed-in person may approve first.

**Run approvals** ask the same approve rule for each entry of the list,
with the policy that is stored at the moment a person approves it
([run-approvals.md](run-approvals.md)).

## Delegated decisions: the reason-line convention (#3692)

Sometimes an approver decides because **another person told them to, in
writing**. The approver still decides under their own identity
(`reviewed_by`). The decision reason records the other person, their
words, and where the work is tracked. It uses three `Key: value` lines
at the end of the reason, in the style of git trailers
(`Signed-off-by:`):

```text
Ran the delete after sign-off in the change window.

Instructed-by: lead@example.com
Instruction: "please run the cleanup tonight"
Refs: #12, CHG-9
```

Rules (`parse_delegation` in `operations/approval_queue.py`, pure and
deterministic):

- A reason is **delegated** when any line starts with `Instructed-by:`.
  Keys are case-insensitive.
- The trailer lines must be the **last paragraph** of the reason (after
  a blank line), and every line in that paragraph must be `Key: value`.
  Other keys in the block are ignored.
- `Instructed-by:`, `Instruction:` and `Refs:` must all be present and
  non-empty. `Refs:` is comma-separated. Surrounding double quotes on
  the instruction are removed; the words inside are kept as written.
- A key may appear only once.

If a delegated reason breaks a rule, `DelegatedReasonInvalidError` is
raised **before** any state change, so the row stays `pending` and no
decision audit row is written. Both `approve_request` and
`reject_request` call the parser, so every decide surface gets the same
check:

| Surface | Refusal |
|---|---|
| REST `/approve`, `/reject`, `/decide` | 422, `detail` starts with `delegated_reason_invalid:` |
| Console approve / deny | the modal re-renders with a 422 banner naming what is missing |
| CLI `meho approvals approve` / `reject --reason` | posts to `/decide`; prints the 422 body |

**On the ledger.** There is no new column and no migration (the same
choice as the #2087 break-glass audit). A valid delegated decision adds
a `delegation` object to the `approval.decision` audit row's payload,
next to the verbatim `reason`:

```json
{"decision": "approved", "reviewed_by": "<approver sub>",
 "reason": "Ran the delete ...\n\nInstructed-by: ...",
 "delegation": {"instructed_by": "lead@example.com",
                "instruction": "please run the cleanup tonight",
                "refs": ["#12", "CHG-9"]}}
```

It also emits the WARNING log event `approval_delegated_decision`
(`approval_request_id`, `op_id`, `decision`, `reviewed_by`,
`instructed_by`, `tenant_id`). Find delegated decisions on the ledger by
filtering `approval.decision` rows whose payload has a `delegation` key.

**On the read surfaces.** `get_decision_delegation` reads the block back
from the decision audit row. `GET /api/v1/approvals/{id}` carries it as
the optional `delegation` field of `ApprovalRequestView` (the list view
leaves it `null`). `meho approvals show` and the `approve` / `reject`
summary print `Instructed by` / `Instruction` / `Refs`. The console shows
the same three lines on the decided modal and on the outcome card right
after a decision (`project_request_to_view(row, delegation)`).

**Reason length.** All three REST bodies (`ApproveRequestBody`,
`RejectRequestBody`, `DecideRequestBody`) and the console form cap
`reason` at `MAX_REASON_LENGTH` (2000 characters). A longer reason is a
422.

`work_ref` is unchanged: it stays the requester-side change ref. The
`Refs:` values may match it, but they do not have to.

### Delegated decisions are allowed only while test mode is on (#3693)

On every install, an approve or reject must be the approver's own call.
A decision made on someone else's instruction is allowed only while test
mode (`YOLO_MODE`, see [test-mode.md](test-mode.md)) is on. The old
switch `APPROVAL_ALLOW_DELEGATED_DECISION` is gone.

Test mode is read from the environment at boot. No request field,
header, or parameter can change it.

How the check runs (`_check_delegated_allowed` in
`operations/approval_queue.py`):

- Both `approve_request` and `reject_request` call it right after
  `parse_delegation`, before any state change. So it covers REST, CLI,
  and console at once. There is no MCP decision path.
- An ordinary decision (no `Instructed-by:` line) always passes, on
  every install.
- An incomplete delegation block is still a 422 (`delegated_reason_invalid`),
  checked first.
- A valid delegation block with test mode off raises
  `DelegatedDecisionForbiddenError`. The row stays `pending` and no
  decision audit row is written. MEHO logs the WARNING event
  `approval_delegated_decision_refused` (`approval_request_id`, `op_id`,
  `decision`, `operator_sub`, `instructed_by`, `tenant_id`).
- With test mode on, the decision goes through and is recorded as
  described above.

How a refusal reads:

| Surface | Refusal |
|---|---|
| REST `/approve`, `/reject`, `/decide` | 403, `detail` starts with `delegated_decision_forbidden:` |
| Console approve / deny | the modal re-renders with a 403 banner |
| CLI `meho approvals approve` / `reject --reason` | posts to `/decide`; prints the 403 body |

`GET /api/v1/health` shows the stance in
`approvals.delegated_decision_posture`: `"production_own_hand_only"`
(test mode off) or `"lab_class_delegation_allowed"` (test mode on).
`GET /ready` shows test mode itself in `features.approval_queue.yolo_mode`.

## The sender withdraws its own request (#4987)

The sender of a request can take it back while it still waits for
approval. This is **not** a decision. Before #4987 the only way was to
reject your own request, which looked like an approver said no, needed a
person, and was a decision an agent must never make.

- **Who:** only the sender (`operator.sub == request.principal_sub`).
  Any kind of principal may do it: a person, an agent, or a service
  account. Anyone else gets 403 `not_request_sender`, an approver
  included. The route uses `verify_jwt_and_bind`, not the
  approvals-plane gate and not `require_human_principal`.
- **When:** only while the request is `pending`. A decided, expired or
  already withdrawn request gets 409 `approval_request_already_<status>`.
  The owner check runs first, so a non-sender never learns the state.
- **What changes:** `withdraw_request` (`approval_queue.py`) takes the
  same row lock as approve and reject, sets `status = 'withdrawn'`,
  `withdrawn_at` and `withdraw_reason` (columns added by migration
  `0119`), and drops a stored credential handoff (#3537).
  `reviewed_by` and `decided_at` stay NULL.
- **Audit:** one row, `path = 'approval.withdraw'`,
  `event_class = 'approval_decision'`, `operator_sub` = the sender. The
  payload has `withdrawn_by` and the optional `reason`, and no `decision`
  or `reviewed_by` key. The audit query shows its result as `withdrawn`,
  never `ok`, and a filter for operation runs
  (`event_class = operation_execution`) does not return it: the
  operation never ran (#5717). The class is the one of the other rows
  that close a request (approve, reject, expiry). Rows written before
  #5717 keep the class `operation_execution`; audit rows never change. A paired
  add-on gets the `approval.withdrawn` step event (#3027).
- **Nothing runs:** approve, reject and decide on a withdrawn request
  see a closed row and answer 409 `approval_request_already_withdrawn`.
  An agent run that waits in process for the decision stops at once
  with `error_code = "approval_withdrawn"`.
- **Surfaces:** `POST /api/v1/approvals/{id}/withdraw` with an optional
  `reason` (answers with the updated request view), and
  `meho approvals withdraw <id> [--reason TEXT]`. List, show and the
  console show `withdrawn` with the time and the reason. The console
  has a "Withdrawn" tab, and its request page says "Withdrawn by the
  sender" and shows no approve or deny buttons.
- **MCP:** there is no withdraw tool. Adding one to the agent tool list
  is a separate team decision.

## Single-operator tenants

On a tenant with **one** person, that person approves their own change
where the approve rule allows it: an Operator their own `safe`,
`caution` and `dangerous` change, an Admin also their own `destructive`
change. The wait keeps the preview binding, the blast-radius review and
the approval record. The `approval.decision` row records
`self_approved: true` and the rule that allowed it. A site that wants a
second person makes it stricter with an `approvals.levels` entry of its
policy file. MEHO does not read the install variable
`APPROVAL_ALLOW_SELF_APPROVAL`: the one approve rule decides whether a
person may approve their own request.

### Who is the requester of an agent run

The request row records who asked (see [Subject + actor attribution on
the request row](#subject--actor-attribution-on-the-request-row-1481)
above). The two agent-run entry points in
`backend/src/meho_backplane/agent/invocation.py` record it differently:

- **Scheduled run** — `AgentInvoker.run_scheduled` signs the agent in
  with its own `client_credentials` grant and binds no
  `actor_delegation`. The row gets `principal_sub=<agent-sub>` and
  `principal_act=NULL`. This is how writes that run on a schedule wait
  for approval ([`scheduler.md`](scheduler.md)).
- **Run started by a person** — `AgentInvoker.run` binds the agent as
  the RFC 8693 **actor** with `actor_delegation(...)`. The person stays
  the subject: the row gets `principal_sub=<person>` and
  `principal_act=<agent-sub>`, so the rules for the person's own change
  apply.

### The people behind a request

A request made by an agent, a service login (an add-on) or a runner
counts as a request of the people behind that login. The code is
`backend/src/meho_backplane/operations/people_behind.py`.

**Who counts.** `find_people_behind` looks in the login's tenant when the
request is made (`create_pending_request`):

| Login | People behind it (reason code) |
|---|---|
| Agent | who registered it (`registered`) or owns it (`owns`), from `agent_principal` by client id; who gave one of its grants in force (`gave_grant`, `agent_permission`, key = token `sub` or client id, not expired); who wrote (`agent_definition`) or last changed (`changed_agent_definition`) an agent definition with `identity_ref` = the client id; who made a schedule of those definitions, active or not (`made_schedule`); when one of those schedules waits for events, who made an event source of the tenant (`made_event_source`) |
| Service login | who paired (`registered`) or owns (`owns`) its add-on (`addon_pairing` by `service_account_sub` or client id); who gave one of its standing grants in force (`gave_grant`, not revoked, not replaced, not expired) |
| Runner | who registered (`registered`) or owns (`owns`) it (`runner_principal` by the token's `runner_id`, or by client id) |
| Every machine login | who started (`started_run`) or last handed over (`handed_over_run`) a runbook run assigned to it that has not ended |
| A person, or a delegated call | nobody: the person is the requester |

**A machine login never counts as a person behind another login.**
`machine_subs` (`backend/src/meho_backplane/auth/machine_logins.py`)
leaves out every id that MEHO knows as an agent, service or runner login:
a row of the `machine_login` table, or the login of an agent definition,
an agent, an add-on or a runner of the tenant. Each REST call
(`verify_jwt_and_bind`) and each MCP call (`verify_mcp_jwt_and_bind`) of
a machine login adds its id to `machine_login` (`note_machine_login`,
safe to run twice). So does the sign-in of a hosted agent run that a
schedule or an event starts (`_authenticate_scheduled_agent`). When MEHO finds only machine logins, the list is
empty and only an admin may approve.

The checks investigator runs as an agent (`run_scheduled`), so its
requests follow the agent row. A sensor never makes a request.

**What MEHO stores.** Migration `0178` adds four columns and a table:

- `approval_request.people_behind` — JSON list of
  `{"sub", "name", "why"}`, one entry per person and reason. `NULL` for a
  person's request. An empty list: MEHO knows nobody behind the login.
  The name is the newest `principal_name` of the person in the tenant's
  audit log, or `null`. A step of a multi-step operation that waits
  again keeps the list of the first request (`ResumeRequester`).
- `agent_definition.updated_by_sub` — set by every edit of a person
  (`AgentDefinitionService.update`). An edit by a machine login keeps the
  person who was there. The migration fills it from the newest successful
  `agent.edit` audit row of the definition by a login that is not a
  machine login, else from `created_by_sub`. A machine login here is a
  row of `machine_login`, or the login of an agent definition, an agent,
  an add-on pairing (client id or service login) or a runner of the
  tenant: the same records `machine_subs` reads. It reads only audit rows from the time the definition
  was created, so an edit of a deleted definition with the same name does
  not count.
- `runbook_runs.reassigned_by` — set by `RunbookRunService.reassign_run`
  when a person hands the run over. A handover by a machine login keeps
  the person who was there.
- `run_approval.principal_client_id` — the client id of the add-on login
  that asked for a run approval list. At approve time MEHO finds the
  add-on pairing by the login id and by this client id. `NULL` on a list
  from before the upgrade: then MEHO uses the login id alone.
- `machine_login` — one row per tenant and login id that MEHO has seen
  as an agent, service or runner login. The migration fills it from
  the requests of such logins (`approval_request.principal_kind`) and
  from the `client` block of the audit rows.

**The rule.** One shared check, `check_may_decide`, used by every
approve door (`approve_request`, so REST approve and decide, the CLI and
the web console), by the reject (`reject_request`) and by the "may I
approve?" answer (`approve_right`,
`approve_right_any_status`: the button, the lists, the waiting count and
web push):

1. A change of rights: `Operator.may_approve_rights_change(requester,
   behind)` refuses the requester and every person behind it, also an
   admin.
2. The one approve rule (`may_approve`) gets the relation of the person
   to the request (`approval_relation`): a person behind the login that
   asked is `own_agent`, and a machine login with nobody known behind it
   is `unknown_requester`, which needs the role for `destructive`. An
   unknown origin never gets less control than a known one. A refusal of
   a person behind the login is `SelfApprovalForbiddenError` with
   `behind=True`.

Run approval lists (`RunApprovalService.approve`) look up the people
behind the service login at approve time (`_relation` in
`operations/run_approvals.py`), so a list that waited across the upgrade
follows the rule too. The relation goes to the same approve rule: a person
behind it is `own_agent`; nobody known is `unknown_requester` (only an
Admin or a Platform Admin); a change of rights is never in a list.
`tests/cross/test_people_behind_doors_guard.py` lists
every door and fails when a new function writes an approval without the
check.

**Audit.** When a person behind the login approves, the
`approval.decision` audit row carries `self_approved: true`,
`approver_behind_requester: true` and `approver_behind_why` (the reason
codes). The `approval.approved` step event of an add-on carries only
`self_approved: true`.

**Where people see it.** REST `ApprovalRequestView.people_behind`
(`sub`, `name`, `why`, `why_text`) and `people_behind_known`, only
when a person calls the API: for a person's request, and for an agent,
service or runner login that reads the request, the answer leaves both
keys out; the web
console request card ("Set up by Ann. Grant by Bob.") and the request
modal ("Behind it"); `meho approvals show` ("Behind it:"). When MEHO
knows nobody, each says "Set up by: not known".

### Troubleshooting — `self_approval_forbidden`

| Symptom | Cause | Fix |
|---|---|---|
| `approve` returns `self_approval_forbidden` | The request is your own change, and you are not in MEHO-Admins. | Ask a person in one of the groups the refusal names to approve it on the Approvals page. On a one-operator tenant, make yourself an **Admin** (MEHO-Admins; the change applies at your next login), then approve with a click in the web interface. |
| `approve` returns `self_approval_forbidden` and the text says you set up, changed or started the login that asked | You are one of the people behind the agent, service or runner login (see [The people behind a request](#the-people-behind-a-request)). | Ask another person the text names. |
| `approve` refuses with "MEHO does not know who set up the login" | A machine login asked and `people_behind` is empty. | An admin approves it, or give the login a grant in MEHO so its next requests have a known person behind them. |

### Where operators see this

- **Docs-site guide** — `docs-site/guides/approvals-and-break-glass.md`
  ("Do real work → Approvals and break-glass"). It explains who may
  approve and when a person may approve their own request.
- **Console** — the approvals modal (`ui/templates/approvals/_modal.html`)
  shows the refusal text when the Approve button is disabled for an own
  change and after a refused self-approval (403). The text says who may
  approve and where to ask.
- **Refusal texts** — the console, the REST `403` (the command line
  prints it) and the "may I approve this?" answer name no setting, no
  emergency switch and no other way to approve an own change.
  `test_ui_approvals.py`, `test_ui_approvals_rights.py`,
  `test_approval_rights.py` and `test_api_v1_approvals.py` check it.
- **Chart value** — the chart has no `config.approvalAllowSelfApproval`
  key. Helm refuses a values file that still sets it.

## G0.20-T3 — execute a parked direct op on approve via every surface (#1503)

Before #1503 the **only** execute-after-approve path for a parked
**direct** operator op (an operator calling a `requires_approval` op
directly, not via an agent run) was REST `POST .../approve` carrying the
original `params` in-band. Approving the same parked write via `/decide`
or the MCP/CLI by-id approve surface committed the decision but never
re-dispatched — and simply re-calling the op re-parked it. So an
operator who approved a colleague's parked direct write through the
activity feed / `/decide` / MCP saw it marked approved while the write
never landed.

Two changes close that gap, scoped to the **direct**-op path:

1. **Store the params on the row.** `approval_request.params` (nullable
   JSON, migration
   `backend/alembic/versions/0036_add_approval_request_params.py`) holds
   the original dispatch params, written by `create_pending_request` at
   park time. The row already held `connector_id` / `op_id` /
   `target_id`; adding `params` makes it a complete re-dispatch
   primitive, so a surface that holds only the request id can still
   re-execute the exact original call. The column is **internal
   re-dispatch input only** — it is never serialised onto a read view
   (`_view`, the MCP `_row_to_dict`) or a broadcast frame; the redacted
   `proposed_effect` and the swap-defence `params_hash` remain the
   reviewer-facing fields. (This reverses, for the direct-op path only,
   the "keep params off the row" tradeoff #1117 made for the agent-run
   case — see [agent-runtime.md § Awaiting-approval resume](agent-runtime.md#awaiting-approval-resume-t9-1117).)

2. **Re-dispatch from the approve decision on every surface.** The
   single execute-after-approve entry point is
   `approval_queue.resume_dispatch_after_approval` — it re-hydrates the
   stored target by id (G11.7-T1 fail-closed semantics preserved) and
   re-dispatches with `dispatch(..., _approved=True)`, falling back to
   the stored `request.params` when the surface supplies none. REST
   `/approve` (caller params, hash-verified) and REST `/decide` both
   route through it; `/decide` returns the dispatch outcome (`dispatch_*`
   fields) alongside the decision. (The decision itself is REST / CLI /
   console only — there is no MCP approve verb; see the MCP section
   below.)

   Every caller loads the request for its own tenant first. The run
   functions (`resume_dispatch_after_approval` and
   `_dispatch_resume_with_bound_context`, which the re-run after a failed
   run uses) also check it themselves: a request of another tenant gets
   the same "not found" error (`ApprovalNotFoundError`), and nothing runs.

**No `run_id` gate any more (#2293).** At first, `/decide` ran the op
only when `run_id IS NULL` (a direct operator op). It skipped an
**agent-run** request (`run_id` set), because the waiting agent runs that
one itself. That skip was removed. When the agent had stopped waiting
(wait timeout, pod restart, run cancelled), the approval committed but
nothing ran.

Now `/decide` tries to run the op on **every** approval, for both kinds of
request. The one-resumer claim (`claim_resume`, inside
`resume_dispatch_after_approval`) decides who runs it. Only the caller
that wins the claim runs the op:

- `/decide` wins: it runs the op, or refuses it before it runs. A
  waiting agent then runs nothing. It reads the request again and
  returns the stored result of that run: the refusal, or the result of
  the run (`_lost_claim_envelope` in `agent/approval_wait.py`). When no
  result is stored yet, it returns an `already_resumed` answer that says
  the outcome is not known yet; it never says the operation ran.
- The waiting agent wins: `/decide` runs nothing and returns
  `dispatch_status="already_resumed"`.
- No agent is waiting any more: `/decide` wins and runs the op.

So the op runs at most once.

**Double-execution prevention (terminal-state guard).**
`approve_request` flips the row to `approved` (terminal) and commits
*before* the re-dispatch runs. A concurrent second `/decide`/approve on
the same row hits the already-decided guard (409 / `not_pending`), so the
stored params drive exactly one execution.

**No params to run with.** A surface that sends no params (`/decide`,
the console, MCP by-id approve) runs the params stored on the row. When
the row holds none MEHO can run with (a row parked before migration 0036
has `params IS NULL`; params whose secret values MEHO already hid), the
operation does not run. `resume_dispatch_after_approval` records the
refusal like the release and target refusals (`_refuse_resume`, #6064):
the claim is taken, one audit row is written
(`result_status = "approval_resume_params_unavailable"`), and the refusal
is stored as the run result. The request shows `result_state = "failed"`
with that reason on every surface. The requester can then re-run it and
send the params (`POST /api/v1/approvals/{id}/rerun`).

## Run an approved request again after its run failed (#5417)

A person approved one exact call, and its run failed. For example, a file
write ran before the folder it needed existed. The requester can now run
the same call again with no new approval, as long as nothing changed.
Before this, the request stayed `approved` with a failed result, and nothing
could run it again: the run claim (`resumed_at`) is set once and never
cleared, and a second `/decide` answers 409.

**Route.** `POST /api/v1/approvals/{id}/rerun`, body `{"params": {...}}`
(optional). Code: `operations/approval_rerun.py`
(`rerun_failed_request`) and the route in `api/v1/approvals.py`. It is not
a decision, so it is not on the approvals gate and not human-only. A
person, an agent or a service principal can re-run **its own** request.
There is no MCP tool for it; the agent working surface is unchanged.

**When it runs.** All of these must hold, checked in this order:

| Rule | Refusal |
|---|---|
| The caller made the request (`sub == principal_sub`). | 403 `not_request_owner` |
| `result_state` is `failed`. Not `executed`, not `uncertain` (MEHO does not know if the change happened, so it never runs it again), not `started` (still running), not a request that is not `approved`. | 409 `approval_rerun_not_allowed` |
| The stored result is not the refusal of a blocked asker (`principal_blocked`). That refusal is final: the block came after the approve, ahead of the run or between two steps of it, so the approval covers no later run, also after the block is lifted. (The approve of a request whose asker is blocked is refused, and nothing is stored.) MEHO checks this rule first, also for a secret reveal and a call whose answer only the caller gets. The claim does not match such a result either. | 409 `approval_rerun_needs_new_approval` (`asker_blocked`) |
| The request is not for a step of a multi-step operation (`resume_parent` is not set). A re-run would send the steps after the approved step again, so the requester starts a new run of the operation. | 409 `approval_rerun_needs_new_approval` (`multi_step_run`) |
| MEHO has params to run with: the caller sent them, or the request stored them. | 422 `approval_rerun_params_required` |
| The `expires_at` deadline has not passed. | 409 `approval_rerun_needs_new_approval` (`deadline_passed`) |
| MEHO was not updated since the request was made (same check as `refuse_resume_if_release_changed`). | same (`release_changed`) |
| The work reference (`Meho-Work-Ref` header) is the approved one. | same (`work_ref_changed`) |
| The params match `params_hash`. | same (`params_changed`) |
| The saved target still resolves. | same (`target_gone`) |
| The saved target has the connection settings it had when the request was made (`target_hash`, same check as every approved run). | same (`target_changed`) |
| A `destructive` request: a new server-side preview has the approved `preview_hash`. | same (`preview_changed`) |
| A `destructive` request: the live card builds, and the object it names is still the one on the approval card, or is gone (`approval_object_check.py`, same check as every approved run). | same (`object_changed`) |
| An operation whose card shows the object as it is now: that state is still the one on the approval card (`approval_state_pin.py`, same check as every approved run). | same (`object_changed`) |
| No step on the step lists of a multi-step operation is an operation the tenant may not use now (`step_not_available`, the same check as a first call). | 403 `approval_rerun_refused` (`rights_refused`) |
| The caller's role is `operator` or higher, from the caller's token now. | 403 `insufficient_role` (`insufficient_role`); a Reader also gets the plain sentence in `message` |
| A new call of the caller, made now, would not be refused: no `deny` grant, a matching grant (also for the steps of a multi-step operation), a role that meets the operation's floor, an agent login MEHO has not revoked (`approved_run_rights.py`, the same checks as every approved run). | 403 `approval_rerun_refused` (`rights_refused`) |
| The risk level did not go up to `destructive`, and not to `dangerous` past what the person who approved may approve. | 409 `approval_rerun_needs_new_approval` (`risk_raised`) |
| The level in force of the call now (the same function as for a new call, with the target's "high risk" mark) did not rise above the `safety_level` on the approval card to `destructive`, and not to `dangerous` past what the person who approved may approve. | 409 `approval_rerun_needs_new_approval` (`level_rose_since_approval`) |
| The decision of the approval records the role of the person who approved. | 409 `approval_rerun_needs_new_approval` (`approver_role_not_recorded`) |
| The one approve rule, with the policy files now, lets the person who approved approve the card's level and the level of the call now. | same (`approver_may_not_approve_now`) |
| The approval card has its `safety_level` and its `registered_level`. | same (`card_has_no_level`) |
| The call is the approved one and runs once. | same (`not_the_approved_call`, `approved_call_used`) |
| The request has a readable record of who asked, with the MCP profile of the session that asked. | same (`requester_record_missing`) |
| The one who asked still sees the saved target with that MCP profile. | same (`target_gone`) |
| MEHO finds the operation of the request. Checked before the preview, so a request with a saved preview gets this code too. | same (`operation_not_found`) |
| The stored card holds the preview as it was built (no `stored_preview_differs`). MEHO keeps a built preview that differs for one run only. | same (`approved_preview_used`) |

The operation, connector and target always come from the request, so the
caller cannot change them. A refused re-run runs nothing. The `detail` of a 409 names the code in brackets, for example
`approval request <id> cannot run again (card_has_no_level): ...`.

**Credential writes.** MEHO keeps their params only in the one-time
encrypted custody (`execution_handle`), and the first run deletes it. A
re-run of a credential write must send the params again. They must match
`params_hash`. The requester's reveal choice (`reveal_secret: true` of the
original call) is not in that custody: it is on the request row
(`approval_request.reveal_secret`). A request with that choice never runs
again (`state_secret_reveal`): it runs once, when the person who asked
fetches the value. A `reveal_secret` flag sent with the params of another
re-run comes off before the hash check and does not change the stored
choice.

**Runs once.** The re-run has its own claim, because `resumed_at` stays
the one-way latch of the first run. The claim is one conditional `UPDATE`:
it sets `resume_result` to NULL and adds one to `rerun_count` (migration
`0129`), only while the stored result is a failure and `rerun_count` is
still the value the caller read. Two re-runs sent at the same time: one
wins, the other gets 409. That also holds when the first re-run already
ran and failed again before the second one claims: the second one read the
old `rerun_count`, so its claim does not match and it must read the
request again. While the re-run runs, `result_state` reads `started`.

**Who runs it.** The run uses the requester's identity, like the agent's
own resume after approval (`dispatch(..., _approved=True)`), through the
same `_dispatch_resume_with_bound_context` the approve paths use. So the
work reference, the session link and the result-handle owner are bound the
same way. A request made inside a hosted agent run binds that acting agent
again. The approval is not asked for again. The re-run checks what the
first run checks (the grants of an agent that asked, a revoked agent
login, a blocked login and the risk level), and also the caller's role
and grants from the caller's token now: it needs the `operator` role, the
same role as the call route (else 403 `insufficient_role`), and a call
that a new call of the caller would refuse is refused
(`operations/approved_run_rights.py`, see `agent-permission-model.md`).
This is checked before the claim, so a refused re-run does not change the
request. A refused request stays approved and can run again later, when
the rights allow it. The dispatcher checks the same rules again when the
run starts.

**Result.** The new result replaces `resume_result`, so `/result`,
`result_state` and `resume_outcome` show the latest attempt. When the run
raises instead of returning a result, MEHO stores a failed result
(`rerun_failed: ...`), so the request can be run again later.

**Audit.** Every re-run writes an `approval.rerun` row (`policy_decision`,
parent: the request row), in the same transaction as the claim:
`status_code` `202`, `payload.result_status` `accepted` and
`payload.attempt`. The first run after the approval is attempt 1, so the
first re-run is attempt 2. The run's own row also carries
`approval_rerun_attempt` next to `approval_request_id`. A refused re-run
writes an `approval.rerun` row with `result_status` `refused`, the reason
code in `refusal`, and `status_code` `403`, `409` or `422`. A refusal of
the rights check also carries the full text in `reason`. A re-run refused
to a caller who did not make the request (`insufficient_role` or
`not_request_owner`) writes a row with the caller as `operator_sub` and
`principal_sub`, the request id, and `requester_sub` set to `null`. It
has no other field of the request, so no audit view shows the caller as
the requester.

**Response.** `RerunResponseBody`: `approval_request_id`, `attempt`,
`dispatch_status`, `dispatch_op_id`, `dispatch_result`, `dispatch_error`.

**Pinned by tests:** `tests/test_approval_rerun.py`,
`tests/migrations/test_migration_0129_add_approval_request_rerun_count.py`,
the credential-write re-run tests in `tests/test_secret_values_hidden.py`
and `tests/migrations/test_migration_0131_add_approval_request_reveal_secret.py`.

## An approved secret reveal runs when the person who asked fetches it

Every request with `reveal_secret: true` that waits for a second
person's approval follows one rule: a read that shows secret values (for
example `vault.kv.read`), and an operation that creates a credential (for
example a token or a secret id). The approval is a one-time permission
for the person who asked, not a run. The code is in
`operations/approved_reveal.py`.

- **Approving runs nothing.** Every approve surface (REST `/approve` and
  `/decide`, the console approve card, the in-order page) goes through
  `resume_dispatch_after_approval`. For such a request it answers with
  `status: "waiting_for_requester"` and claims nothing. The answer to the
  approving person holds no value. An `async` approve starts no
  background run. The CLI `meho approvals approve` prints the same.
  The console says the next step of that answer (`next_step`) to the
  approver, so the approver can tell the person who asked where to go:
  the card after an approve (`_run_state.html`, filled by
  `run_watch._waiting_for_requester`) and the row of the step in the
  in-order window (`in_order.py`) name the button "Show value" and the
  value page `/ui/secret-values/<id>` of the request. The text above the
  list of the in-order window, the question at a dangerous step there,
  and the help of `meho approvals approve` (`--in-order`, `--wait`) say
  that approving such a request runs nothing, and when it runs.
- **The request view says so too.** `ApprovalRequestView.waits_for_requester`
  is `true` for such a request (`waits_for_requester`). When the answer to
  `meho approvals approve --wait` is lost on the network, the CLI reads
  the request again. For such a request it does not wait for a run, and
  prints the one way to the value: the person who asked presses "Show
  value" on the value page of the request in the web console.
- **An approve in order stops at a change that has not happened.**
  `ApprovalRequestView.reveal_changes_something` is `true` when such a
  request may change something when it runs (`is_write_reveal`). Only
  an op of class `read` or `credential_read` counts as a read, and both
  the class of its op id and the class stored on the request must say
  so. Every other class counts as a change: a credential write, a token
  create, and also class `other` (for example an apply, a scale or a
  reboot). So a hand-written `safe` operation whose op id says `other`
  counts as a change, also when its request stores `read`.
  The console in-order page and `meho approvals approve --in-order` stop
  at such a step, so the steps after it do not run before it. After a
  read they go on: a read changes nothing. On a later in-order run, a
  reveal approved earlier and not fetched yet still stops the run, with
  a message that it waits for the person who asked.
- **The person who asked fetches the value on the value page.** The
  console's value page (`POST /ui/secret-values/{id}`, see the next
  point) calls `fetch_approved_reveal`. It runs the
  operation through `resume_dispatch_after_approval(..., requester_fetch=True)`
  and gives the value only in that one answer. No other place fetches
  the value. There is no REST route for it. On
  MCP, `call_operation` with `approval_request_id` is refused for every
  request with `reveal_secret`, in every state of the request, and uses
  up nothing
  ([mcp.md](mcp.md#reading-the-state-of-your-own-approval-request-mcp_own_request_status-off-by-default),
  [redaction.md](redaction.md#secret-named-fields-in-every-answer-reveal_secret-for-people-and-service-principals)).
  So the answer to the approver (`next_step`) and the refusal of
  `run_approved_request` name only the value page,
  `/ui/secret-values/{id}`, and its "Show value" button: opening the
  page runs nothing. The command line says the same words
  (`showValueStep` in `cli/internal/cmd/approvals/reveal.go`).
- **The value page of the web console.** `/ui/secret-values/{id}`
  (`ui/routes/secret_values/`) shows the value of an approved request
  with `reveal_secret`, for every operation. It is the console's one
  place for this: the Vault view's "Show value" link and the approval
  page (for the person who asked, once the request is approved) both
  open it. `GET` shows the request and, for an approved one, a "Show
  value" button or a link to sign in again. It never shows a value.
  `POST` uses up the one-time permission (CSRF-checked) and goes through
  `fetch_approved_reveal`, so its rules hold: only the person who asked,
  same tenant, once, within `APPROVAL_REVEAL_FETCH_WINDOW_SECONDS`. A
  request of another person, another tenant, or without `reveal_secret`
  is a `404`.
- **A fresh sign-in before the console shows a value.** The console
  shows a value only when the person's second sign-in is at most 300
  seconds old (`ui/routes/secret_values/sign_in.py`,
  `has_fresh_secret_sign_in`). The second sign-in is the console's own
  approval sign-in (`ui/auth/approval_sign_in_routes.py`,
  `prompt=login`, `max_age=0`); the proof is the `auth_time` of its token
  on the session row, checked with `has_fresh_sign_in(...,
  max_age_seconds=300)`. A missing `auth_time` fails. MEHO checks it in
  the `POST` that shows the value, not when the page opens: once ahead of
  the read, once more in the same act as the `released` audit row, and last
  in the audit middleware, as the very last step before the answer is
  sent.
  The answer holds the value only when the stored row says `released`. A
  sign-in that got too old after the row was stored adds a second row for
  the same try, `sign_in_too_old_after_write`, and shows nothing.
  One fresh
  sign-in covers every value opened inside the 300 seconds. When it is
  older, the console shows no value and a link to
  `/ui/auth/approval-sign-in?return_to=<the page>`. The same check runs
  before the console's own direct runs with `reveal_secret`: the Vault
  read and the Operations page. Without it, nothing runs.
- **One audit row for each try on a value in the console.** Each try writes
  one `secret_value.web_console` row (`ui/routes/secret_values/audit.py`,
  class `security_event`). Its payload says `shown_in: "web_console"`,
  with or without `AUDIT_CLIENT_IDENTITY`, and names `op_id`,
  `connector_id`, the target, `approval_request_id` (`null` for a direct
  run), and the person who tried (`principal_name`, the same key as on
  the `approval.request` and `approval.reveal` rows). It never holds a
  value or a field name.
  `outcome` is `released`, `refused` or `failed`. `released` means that MEHO built the answer with the secret values put back and let it go to the browser; the row is written before the answer leaves, so it does not say that the browser got it.
  `reason` says why no value was released; the list of reasons is in [`ui.md`](ui.md). On the
  value page each try writes exactly one row, after the outcome is known
  (plus that one correction row).
  The fetch and the run keep their own rows. Tests:
  `tests/test_ui_secret_values.py`.
- **No cache keeps the answer with the value.** An answer that holds the
  value says `Cache-Control: no-store` and `Pragma: no-cache`
  (`no_store.py`). The dispatcher marks the answer when it puts the
  values in (`_protect_secret_values` calls
  `no_store.mark_answer_holds_secret`). `fetch_approved_reveal` also
  marks every approved reveal that ran with `status: ok`. This covers an
  operation that makes a new credential too, although its answer has only
  the place where the credential is stored, not the value. Each route opens
  `no_store.answer_scope` around the run and sets the headers only when
  the answer was marked: `POST
  /api/v1/operations/call`, MCP, and the console's operation page, Vault
  read page and value page. So these keep their usual headers: a
  refused fetch, a run that was refused (for example the target changed)
  or ended with an error, the stored run result
  (`GET /api/v1/approvals/{id}/result`), the request view, and the same
  call without `reveal_secret`. A person's `reveal_secret: true` on a
  plain read, sent from a value page of the web console, runs at once,
  with no approval, and says no-store too.
  Tests: `tests/test_approval_reveal_no_store.py`, `tests/test_ui_vault.py`,
  `tests/test_ui_operations.py`, `tests/test_ui_secret_values.py`,
  `tests/test_mcp_approved_secret_request.py`.
- **A reveal call cannot run in the background.** `reveal_secret: true`
  together with `async: true` is refused before any run starts: HTTP 422
  `reveal_secret_with_async` on `POST /api/v1/operations/call`, and bad
  input (reason `reveal_secret_with_async`) on MCP `call_operation`. The
  answer says the rule: MEHO shows secret values only in the web
  console, to a signed-in person.
- **Once, and only for a short time.** The fetch must win the one-resumer
  claim, so a second fetch is refused (`reveal_already_used`). It must
  come within `APPROVAL_REVEAL_FETCH_WINDOW_SECONDS` (default 900, 15
  minutes) of the approval (`reveal_window_passed`). After that, the
  person sends the request again. Such a request also never runs again
  with "run again" (`state_secret_reveal`), also when its one run failed.
- **A call whose answer only the caller gets uses the same core.** An
  operation can declare answer fields that only the caller gets
  (`register_caller_only_fields`, for example the handoff of
  `secret.handoff.export`). Its request waits for the person who asked
  too, when it was asked without `reveal_secret` (`runs_when_called_again`,
  part of `waits_for_requester`): approving runs nothing, on every approve
  surface, inline or `async`. The stored request decides the way: a request
  stored with `reveal_secret` goes the reveal way above.
  - **What the approver reads before the approve in order.** The console's
    in-order window and `meho approvals approve --in-order` use the same
    check (`waits_for_requester`), so they do not say that such a step
    runs at once. The window's opening text names both kinds of step, and
    its question at a dangerous step says that approving runs nothing and
    who runs it, in the words of the approve answer: a hosted agent run
    that asked and still waits runs it in that wait; else the person who
    asked sends the call once more (`requester_runs` of the step, from
    `in_order._requester_runs`). The command line says
    the same in the question before a step, and names the call
    (`meho operation call <connector> <operation> --approval <id>`,
    `requesterRunsFor` in `cli/internal/cmd/approvals/reveal.go`). The
    help of `--in-order` and `--wait` names both kinds
    (`requesterRunsHelp`). On a later in-order run on the command line, a
    step approved earlier that has not run stops the run with that call.
    Tests: `tests/test_ui_approvals_in_order.py`,
    `cli/internal/cmd/approvals/approve_in_order_test.go`, `reveal_test.go`.
  - **What the approver reads in the request window.** The window's data
    has `calls_again` (`render.project_request_to_view`). For such a
    request the warning above Approve (`data-approval-gate-calls-again`),
    the confirm of an early step, the confirm of a step after a refused
    one and the last confirm say that approving runs nothing, in the same
    words as the in-order window. None of them says "immediately". Tests:
    `tests/test_approval_surfaces_reveal_secret.py`.
  - **Who runs it.** A hosted agent run that still waits for the approval
    runs it in that wait and gets the answer there. Else the person who
    asked runs it once with its own input, `run_approved_request` (the
    approval request id): in the body of `POST /api/v1/operations/call`,
    with `meho operation call <connector> <op> --approval <id>`, or with
    MCP `call_operation` while `MCP_RUN_APPROVED_REQUEST` is on (off by
    default, `mcp/tools/_call_operation_run_approved.py`; see
    [mcp.md](mcp.md)). `approval_request_id` keeps its own meaning (the
    status read on MCP) and never runs a call.
  - **The checks.** All entries call `run_approved_call_for_requester`,
    which uses the same checks and the same one-resumer claim as the
    reveal (`run_once_for_requester`): same login, same tenant, same
    operation, approved, not used, within the time window, stored params
    unchanged. What runs is the stored call. It runs once under the login
    of the person who asked, and only they get the whole answer. A second
    send is refused with `already_used`; another login gets
    `not_request_owner`; another tenant and an unknown id get
    `approval_request_not_found`. A request stored with `reveal_secret` is
    refused with `is_a_reveal`; nothing is used up. Its text names only the
    one place that gives the answer: the value page of the web console,
    `/ui/secret-values/{id}`. The refusal comes before the check of the
    status and of the approval, so the text promises no value and fits a
    request in any state. It says the rule sentence (`REVEAL_RULE_TEXT`),
    and that the page shows the state of the request. It says that the
    person who asked presses "Show value" in the web console if the page
    shows it, and that the page then says whether the value can still be
    seen. The page of a request that is not approved has no "Show value".
    The page shows the button of an approved request also after the time
    limit; only a press gives the answer.
  - **Size limit.** The answer of the run goes through the response size
    limit of every `call_operation` answer
    (`RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES`), on REST and on MCP. Over
    it, the caller gets the fixed receipt with `delivery: "unavailable"`:
    no part of the answer and no handle, `extras.delivered_bytes` and
    `extras.delivery_max_bytes`, and one `extras.next_step` that says the
    approval is used and to ask again with a new call. The receipt itself
    fits the limit. The command line prints that step after `next step:`.
    No stored copy holds the caller-only field.
  - **The next step each caller reads** (`operations/requester_run_text.py`).
    The answer of the first call has `extras.requester_runs_once: true`
    and an `extras.next_step` that names the REST field and the command
    line flag. On MCP the step names `run_approved_request` only while its
    switch is on; with it off, it says that this tool cannot collect the
    answer and names the command line and REST. When a hosted agent's
    wait ends before the approval, the timeout answer says that the
    answer was not collected and that the agent asks again with a new
    call. When the request is rejected, expires or is withdrawn during the
    wait, the answer has no step to run it and no
    `extras.requester_runs_once`. On MCP, `extras.requester_runs_once`
    shows only while `MCP_RUN_APPROVED_REQUEST` is on. The MCP status read
    names the step only before the claim; once the one who asked has
    claimed the run, it says that the operation is running and that only
    they get the answer. A run that won the claim and then ended with no
    result (its task was cancelled, or it raised) stores the result
    `run_ended_without_outcome`: the approval was used and no outcome was
    recorded, with no step to run it again. For an operation that changes
    something it is `uncertain`. The command line prints `meho operation
    call ... --approval <id>` as the step. The approve and decide answers
    on REST carry the step in `dispatch_next_step`, and the command line
    prints that step. For a request stored with `reveal_secret`, the step
    names the value page of the web console and its "Show value" button
    (`_show_value_step`).
  - **Audit.** Each try writes one `approval.requester_run` audit row that
    names the request and the outcome; the run writes its own audit row.
    A try by another login of the same tenant writes a row with the
    outcome `not_request_owner`; an unknown id and a request of another
    tenant write no row. The row of a try that passes the checks is
    written from the result of the one-run claim: the try that won it
    writes its outcome in the same transaction as the claim, so a used
    approval always has its row, also when the task is cancelled during
    the run. The outcome is `run`, or the code of a refusal that took the
    claim (for example `release_changed_while_waiting`);
    the try that lost it writes `already_used`. So two sends at the same
    time write one `run` row and one refusal. An answer over the size
    limit adds one row with the outcome `answer_too_large` and the two
    sizes. The reveal way shares this core, so its `approval.reveal` rows
    follow the same rule.
  - Every stored copy of the answer holds the fixed mark in place of the
    caller-only field. Tests: `tests/test_secret_broker_handoff.py`.
- **Tied to the request.** Only the person who sent the request, in the
  same tenant, may fetch. The value page answers `404` to anyone else.
  The stored params must still match
  the stored hash (`reveal_params_changed`), and the usual checks of an
  approved run hold (same release, same target, same preview).
- **MEHO keeps no value.** The run result stored on the request
  (`resume_result`) has no answer (`result: null`, `handle: null`,
  `extras.secret_value_withheld: true`). The result cache keeps nothing
  either: for a `reveal_secret: true` run the dispatcher sets
  `secret_reveal` in the reducer context, and the reducer returns the
  answer whole, with no handle, also when it is over the JSONFlux limit.
  The audit row of the run keeps
  fingerprints only, as for every reveal. The same holds for every
  approved run of a `credential_mint` operation (its class stored on the
  row or given by its op id), also without `reveal_secret`:
  `resume_result` has no answer (`persist_resume_result`). The answer of
  such a run hides its secret fields, also with `reveal_secret: true`.
  `harbor.robot.create` and `vault.auth.approle.generate_secret_id`
  store the new credential in Vault and answer with the place, a keyed
  fingerprint and the length, never the value; `vault.token.create`
  refuses every call. Each fetch attempt writes one
  `approval.reveal` audit row with its outcome (`run` or the refusal
  code). A fetch that passes the checks writes its row from the result
  of the one-run claim: `run` (or the code of a refusal that took the
  claim) for the fetch that won it, written in the same transaction as the
  claim, `already_used` for a fetch that lost it,
  `run_failed` when the run raised before the claim.
- A refused fetch shows its message on the value page and no value.
  The `secret_value.web_console` audit row of the try names the code as
  its `reason`. Codes: `not_a_reveal`, `not_approved`, `already_used`,
  `window_passed`, `params_changed`.

### Reading a long script, page by page

The park-time preview of `linux.script.run` holds page 1 of the script (64 KiB). The
full script is in the encrypted hand-off store until the approved call runs
(`consume` deletes it). While the request waits, the approver reads the other
pages with `GET /api/v1/approvals/{id}/script?page=N` (same access as
`GET /api/v1/approvals/{id}`; 410 with a plain sentence after the decision; 409
when the stored script cannot be decrypted; 404 for a request with no script or
a page that does not exist), with `meho
approvals show <id> --script-page N`, and with the page links of the console
block (`GET /ui/approvals/{id}/script?page=N`). The read does not delete the stored
script (`approval_handoff.read`). After the decision the console block has no
page links and says that only page 1 is shown. Details and limits:
[`connectors-linux.md`](connectors-linux.md).

## Surfacing the approved dispatch's result to the originating consumer (#3209)

Before #3209 the result of the approved re-dispatch was visible **only** in
the approver's inline HTTP response (the `dispatch_*` fields on `/approve` /
`/decide`). A paired, out-of-process consumer that parks an op for approval
and then *waits* on the decision could not retrieve it: `ApprovalRequestView`
carries no execution result, and `GET /api/v1/audit/by-work-ref` reduces
params to a hash and exposes no response body. For a **non-idempotent** op
that is a hard block — the concrete case is VCF
`installer.sddc.bringup.start`, where resuming in place means *polling the
SDDC task id the re-dispatch returned*, not re-submitting (a second submit
starts a second bring-up). So a paired add-on's resume-in-place engine
had to **re-park** non-idempotent ops instead of resuming them.

The fix is a durable capture + a principal-scoped read, both composing with
the existing exactly-one-resumer substrate rather than duplicating it:

1. **Capture at the winning resume path.** `resume_dispatch_after_approval`
   — the single execute-after-approve entry point shared by REST `/approve`
   \+ `/decide`, the console approve, and the async approve background task
   (#3079) — persists the re-dispatch's reduced result envelope onto
   `approval_request.resume_result` (nullable JSON, migration `0096`) right
   after the dispatch returns. Only the resumer that **won**
   `claim_resume` (#2293) reaches the capture (`persist_resume_result`), so
   it runs at most once per approved request; a loser that no-ops
   `already_resumed` leaves the winner's result untouched. The stored value
   is `OperationResult.model_dump(mode="json")` — the **same** reduced /
   handle-shaped envelope the approver sees inline, so a set-shaped response
   rides a JSONFlux `handle` (v0.1-spec §4), never a raw body. The capture is
   **fail-soft**: the dispatch's own synchronous audit row already committed
   inside `dispatch()` (the v0.1-spec §6 record of what executed), so a
   capture-write failure logs `approval_resume_result_persist_failed` and is
   swallowed rather than breaking the approve path. NULL until captured: a
   `pending` / `rejected` / `expired` row, an **agent-run** request resumed
   in-process (the in-process waiter re-dispatches on the agent's own task and
   does not route through this helper — the agent already consumes the result
   in-loop, so it needs no surfacing), and every pre-0096 row all keep NULL.

2. **Principal-scoped read.** `GET /api/v1/approvals/{id}/result`
   (`read_approval_result`) returns the captured envelope, but — unlike the
   rest of the approvals surface — it is **not** `operator`-gated. Any
   authenticated principal may call it, and the service then enforces that
   only the request's **owner** (`operator.sub == principal_sub`, the party
   that parked the op) reads it; every other principal, operator role or not,
   gets `ResultAccessForbiddenError` → 403 `not_request_owner`. This is what
   lets a non-operator service/agent principal — the paired add-on that
   dispatched the op — retrieve *its own* result while no one else can.
   Tenant isolation is upstream (`get_request` → 404 on a cross-tenant id,
   never reaching the owner guard). The read writes one synchronous
   `approval.result` audit row (`method='APPROVAL'`, `status_code=200`,
   parent-linked into the request's replay subtree #2086), recording the
   request `status` and `resume_result_present` so a poll-until-ready pattern
   is visible on the ledger without the payload ever landing on it.

The response (`ApprovalResultView`) carries `status`, `resumed`
(`resumed_at is not None`), `reviewed_by` / `decided_at`, and `result` (the
captured envelope, or `null` while unready). A consumer polls until
`status == "approved"` and `result` is populated, then resumes by poll on the
returned task id. When the approved run failed on an upstream vim fault,
`result.extras.upstream_fault` carries the fault type and full faultstring
(#3567), so the owner can see why without the approver-owned
flight-recorder handle. The `resume_result` **payload** is internal to this
surface — like `params` it is never projected onto the default read view
(`_view`) or a broadcast frame. Only a short summary of it (status, error
code, audit id) appears on the list and show views; see "Approved, but the
run failed" below (#3543).

### Who owns a result handle from an approved run (#3548)

The approved op runs under the **approver's** `Operator`. Before #3548 a
large result spilled into a handle owned by the approver's `sub`. But
`/result` serves only the **parker**, so the parker got an envelope with a
handle it could not open (`handle_not_found`).

Now the parker owns it:

- `_dispatch_resume_with_bound_context` binds
  `operations.reducer.handle_owner_sub_var` to `request.principal_sub` for
  the run (token reset in `finally`).
- `dispatcher._reduce_or_error` uses that value as
  `reducer_context["operator_sub"]` when it is set. Otherwise it uses the
  dispatching operator's `sub`, as before.
- The tenant does not change. The approver can only load rows from its own
  tenant, so the parker's tenant is the same.
- Every spill in the run follows the binding, including the child ops of a
  resumed multi-step (composite) op.

The same function also binds a hosted agent's connector list again. The
request stores it when the call starts to wait (`allowed_connectors`, JSON,
migration `0175`, NULL for a caller without a list). The run and each step
of a multi-step operation then stay on targets of those connectors
(`operations/_target_connector_limit.py`), also when a person approves
after the agent stopped waiting.

What this means:

- One owner per handle. The parker can page and query it with
  `result_query`. Any other principal still misses, **including the
  approver**. The approver still sees the summary and sample rows inline. The
  approver did not ask for the data.
- The audit model is unchanged. The run's audit row still names the
  approver as the actor. The parker's `result_query` reads run under the
  parker, so they match the parker's `approval.result` row.
- Only the operator-surface resume does this. A normal dispatch, and the
  in-process agent-run resume (it already runs as the parking agent), keep
  handles owned by the caller.

**Relation to the #3027 add-on step event.** `record_approval_step_event`
already durably records the *decision* (`approval.approved` / `.rejected`)
for the paired add-on that requested the approval
(`AddonStepEventService.record_if_owned_committed`). That answers "was it
approved?"; the `/result` surface answers "what did the approved re-dispatch
produce?" — complementary, not a duplicate.

On MCP, with `MCP_OWN_REQUEST_STATUS` on (off by default), the owner makes
the same read with `call_operation(connector_id, op_id, approval_request_id)`.
The owner is the same login. The read checks no agent grant.
It uses `read_approval_result` too, so the owner check and the
`approval.result` audit row are the same. Another person's request and an
unknown id both answer `approval_request_not_found`
([mcp.md](mcp.md#reading-the-state-of-your-own-approval-request-mcp_own_request_status-off-by-default)).

### How the one who asked reads the outcome of an approved run (#7623)

The one who asked, a person or an agent, reads the outcome of the run after
the approval. This holds also when the operation itself ended with a refusal,
for example a step that could not read a file because the login lacks a
right. The answer is the same one a direct call gets: the status, the error
code, the operation's own answer and `extras.remediation`, with secrets
hidden as in a direct call.

| Front | How to read it |
|---|---|
| REST | `GET /api/v1/approvals/{id}/result` (`result` is the stored answer) |
| Command line | `meho approvals result <id>` |
| MCP | `call_operation(connector_id, op_id, approval_request_id)`, with `MCP_OWN_REQUEST_STATUS` on |
| Web console | the request's page shows the summary (`resume_outcome`) |

An agent on MCP that sends the request id as `run_id` gets a `-32602` error
with `data.reason="run_id_is_approval_request"` and a text that names the
way to read it: `approval_request_id` with `MCP_OWN_REQUEST_STATUS` on, the
command line and REST with it off. Only the caller's own request in its
tenant gets this text. A request of another person or another tenant gets the
usual `unknown_run` (`_unknown_run_for` in `mcp/tools/_call_operation_async.py`).

**The next step of a multi-step operation's own refusal.** A multi-step
operation that ends with its own refusal returns an answer with an `error`
issue and a `guidance` text (#3809). The dispatcher copies that `guidance`
into `extras.remediation` (`_composite_error_guidance` in
`operations/dispatcher.py`), the key a raised error with its own next step
sets. So the caller reads it also when the answer is behind a result handle,
and the audit row of the run keeps it in `payload.error`. An operation that
sends or handles a secret gets no copy: an older connector could put vendor
text in `guidance`, and the dispatcher never hides a `remediation` (#4854).

**An error event.** When MEHO stores a run result with `status="error"`
(`persist_resume_result`), it logs one `approval_run_failed` event at the
`error` level. The event holds the request id, the op id, the error code,
`execution_outcome`, whether there is a `remediation`, and the audit id of the
run. It holds no error text and no answer.

Tests: `tests/test_approval_result_surface.py` (a waiting call is approved and
ends with a structured refusal, read on REST and MCP, with a made-up secret and
a 2nd tenant), `tests/test_operations_dispatcher.py` and
`tests/test_mcp_call_operation_async.py`.

## The audit row of an approved run (#3864)

When a person approves a request, MEHO runs the operation. The run writes its
own audit row, separate from the `approval.decision` row. The decision row
only says "approved". The run row says whether the change landed.

What the run row holds:

- `method='DISPATCH'`, `path` and `payload.op_id` set to the real op (for
  example `keycloak.user.create`).
- `payload.result_status` is `ok` or `error`. A failed run also has
  `payload.error` with the `error_code` and the safe details (#2680),
  with `remediation` when the operation named a next step (#7623).
- `payload.approval_request_id` names the request it ran for.
- `parent_audit_id` points at the request's `approval.request` row, next to
  the decision row (#2086). The agent-run resume sets `parent_audit_id` the
  same way, but its run row has no `payload.approval_request_id` (follow
  `parent_audit_id` to the request), and its `operator_sub` is the agent
  that made the call, not the approver.
- `operator_sub` is the approver, who ran it.

The approve response (`dispatch_status`, `dispatch_error`) and the stored
`resume_result` carry the same outcome. `resume_result.audit_id` is the id of
the run row, for a failed run too.

Before #3864 the REST `/approve` and `/decide` routes left their own log
labels (`audit_op_id="approval.decide"` and siblings) in place during the run.
The dispatcher copies every `audit_*` label into the run row, so the run row
was labelled `approval.decide`. A search for the real op found the request
and the decision, but no run. `_dispatch_resume_with_bound_context` now clears
those labels for the run (`_run_audit_context`) and puts them back after. The
route's own row keeps `approval.decide`.

Two failures that must never read as success, both covered by
`tests/test_approval_failed_run_record.py`:

- **The password ref cannot be read.** `keycloak.user.create` and
  `keycloak.user.reset_password` read the password from `password_secret_ref`.
  When Vault refuses, cannot find, or cannot be reached for it (a connection
  failure or timeout during the read), the run fails with
  `vault_credentials_read_error`. The error shows only the ref prefix (for
  example `tenants/…`) and the error class. No user is created.
- **The Keycloak account may not write.** A 403 from Keycloak fails the run
  with `connector_http_403`.

## Retry-safe approval requests, binding identity, and run phase (#3486)

A durable client, such as an add-on that drives a two-person governed
delete, retries after a crash or restart. Three things make that safe.

### 1. Send an `idempotency_key` so a retry gets the same request

`call_operation` (REST `POST /api/v1/operations/call`, MCP `call_operation`)
takes an optional `idempotency_key` (1 to 200 characters,
`CallOperationBody.idempotency_key`). It only matters when the call waits
for approval.

- **First call.** The new `approval_request` row stores the key
  (`idempotency_key` column, migration `0105`).
- **Retry of the identical call.** If the same principal in the same tenant
  has a `pending` or `approved` request with this key, and that request was
  asked the same way as this call (see "Asked the same way" below),
  `create_pending_request` returns that request. The reply is the normal
  `awaiting_approval` envelope (HTTP 200) with the **same**
  `extras.approval_request_id` and `extras.approval_request_reused: true`.
  No new row, no new `approval.request` audit row, no second
  `approval.pending` event. The first row's audit record stands.
  With the switch `APPROVAL_RETRY_OWN_AUDIT_ROW` on (on by default), the
  retry writes one `approval.reuse` audit row of its own, in the same
  transaction (`_reuse_for_key_retry`, the same row the same-call path
  writes). It names the reused `approval_request_id`, the `params_hash`
  of the retry's params and the retry's own agent session, and the
  answer's `audit_id` is that row. It also holds
  for a retry that gets an `approved` request, and for a retry that lost
  the insert race to another retry. A retry that expires an old request
  and parks a new one is not changed: it writes a new `approval.request`
  row. With the switch off, the retry writes no row and `audit_id` is the
  first call's.
- **Asked the same way.** A request counts for the key only when it was
  asked the same way as this call (`_Asker` in `approval_queue.py`): the
  same kind of login (`principal_kind`), the same people behind the login
  (`people_behind`, compared by the set of `sub` values, casefolded: the
  compare of the self-approval rule, `behind_subs`), the same
  `reveal_secret` choice, the same acting agent (`principal_act`, empty for
  a direct call), the same agent run (`run_id`, empty outside a run) and
  the same MCP profile of the session (`mcp_profile` in the request's
  record of who asked, `_records_profile`).
  A call that the same person sends directly and a call that an agent
  sends for that person are asked differently, and so are the calls of two
  agent runs, and the calls of two sessions with different profiles: the
  run of a request looks at targets with the profile the request records.
  A request whose record holds no profile is given back to no call.
  Both the compare and the stored row read the same values.
  A request asked another way is not returned, and
  the call gets its own request, which waits for a person. The first
  request stays as it is. The new request cannot keep the key in its own
  column while the first one holds it there (the unique index below), so
  MEHO keeps the key for it in `approval_request_key`. A later retry asked
  the same way as the new request gets the new request back.
- **Same key, different call.** "Identical" means the same `op_id`,
  `connector_id`, target, `params_hash`, `preview_hash`, and `work_ref`. If
  any of them differs, the call is refused with `status="denied"` and
  `extras.error_code="idempotency_key_conflict"`, and
  `extras.approval_request_id` names the request that holds the key. Nothing
  is parked. The refusal writes a `denied` audit row. This holds for every
  live request the key gets back, in its own column or in
  `approval_request_key`, also for one asked another way
  (`_refuse_key_held_for_another_call`). MEHO checks all of them before it
  gives a request back, so a key that gets back requests of two calls
  refuses a retry of each. A `pending` request past its deadline does not
  count, but only after MEHO locked it and read it again
  (`_holds_key_after_lock`): an approve that started before the deadline
  holds the row lock, and the request it approves keeps the key.
- **When the key is free again.** A `rejected` or `expired` request no
  longer holds its key, so the same key parks a new request. An `approved`
  request keeps its key even after it ran: a retry then returns the request
  that already ran, so the op is never run twice.
  The answer keeps its `status` and `extras`, but its text is
  "awaiting_approval: the approval request `<id>` is already approved". This
  text is the same for every approved request, also for one that shows a
  secret value. When the request has the note of `rights_change_note` (see
  [the note for a tenant with one admin](#the-rights-change-mark-an-admin-approves-it-in-the-web-console)),
  the note follows this text. On an approved request, the note keeps only "MEHO
  found no other platform admin in this tenant." and the guide link, also in
  `extras.approval_note`: the part about who must approve is left out. A
  retry of a waiting request keeps the text "requires approval before
  execution" and the full note.
- **A late retry.** A request can pass its deadline (`expires_at`) while
  it is still `pending`, because the expiry sweeper runs only every few
  minutes, or not at all when it is off. Such a request can no longer be
  approved, so a retry does not get it back. Instead, `create_pending_request`
  locks it and expires it in the same transaction (`_lock_and_expire_pending`,
  the same steps and the same `approval.decision` audit row as
  `expire_stale_requests`). Like the sweeper, it records the expiry under
  the system identity `system:approval-expiry` (`expiry_operator` in
  `approval_queue.py`), not under the requester. Then it parks a new
  request with the same key.
  The reply carries the new `approval_request_id` and no
  `approval_request_reused`. After commit the dispatcher publishes
  `approval.expired` for the old request and `approval.pending` for the
  new one.
- **Who can match.** The key is scoped to `(tenant_id, principal_sub)` and
  to the way the call was asked (see "Asked the same way"). Two requesters,
  two logins with one `principal_sub` but other people behind them, two
  acting agents, two agent runs, or two runs with different `work_ref`
  values, never share one request. With the switch `APPROVAL_SAME_CALL_REUSE` off,
  a call with no key makes a new request every time. With it on (the default), see
  "The same call without the same key" below.

### The same call without the same key (`APPROVAL_SAME_CALL_REUSE`, on by default)

Two agent sessions can ask for the same change with no key, or with keys
that differ. Without the switch, each call makes its own request and the
approver sees the same change twice. With the switch on,
`create_pending_request` looks for a waiting request before it builds a
new row (`_find_same_call_pending_request`). It reuses the request when all
of this is the same:

- the tenant and the login (`principal_sub`), so nobody learns about the
  request of another person;
- `op_id`, `connector_id`, target, `params_hash`, `preview_hash`,
  `work_ref` and the `reveal_secret` choice.
- the kind of login (`principal_kind`: `user`, `agent`, `service` or `runner`).
  The kind, the people behind the login and the `reveal_secret` choice are
  the same compare as for a retry key (`_Asker`).
  The approval checks read the kind stored on the request. So a call of
  the same login with another kind gets its own request with its own
  kind.
- the people behind the login (`people_behind`, compared by the set of
  `sub` values, casefolded). The self-approval check reads only the list
  stored on the request, and the people behind an agent, service or
  runner login can change between two calls. So a call whose people
  behind differ gets its own request with its own list. A person's own
  call has no people behind on either side.
- the acting agent (`principal_act`). In this lookup
  (`_find_same_call_pending_request`), a call with an acting agent never
  gets the request of a direct call, and the other way round. A direct
  call has none on either side.
- the MCP profile of the session (`mcp_profile` in the request's record of
  who asked). A call from a session with no profile and the same call from
  a session with a limited profile get two requests, because each request
  runs with the view of its own session.
- the connection settings of the target (`target_hash`, the hash the run
  after the approval compares). A request asked before the port, the host
  or another connection setting of the target changed would be refused at
  its run (`target_changed_since_approval`), so the call gets a new
  request.

The check of a step of a multi-step operation (`enforce_subop_policy`)
passes `allow_same_call_reuse=False` to `create_pending_request`, so a step
always gets its own request and a normal "waits for approval" answer.

A retry key that was linked to a request while the switch was on keeps
finding that request after the switch is turned off.

The answer has the same `approval_request_id` and
`extras.approval_request_reused: true`. No new request row is made, and no
second `approval.pending` event is sent. The call writes one audit row of
its own in the same transaction (`_write_reuse_audit_row`). It is not a
second `approval.request` row:

- `path` is `approval.reuse` and `event_class` is `policy_decision`.
  `status_code` is 202 when the request waits for approval. The row of a
  retry with the same key can have 200 instead: the table below says which
  status code goes with each state (200 for an approved request).
- `payload.approval_request_id` names the reused request.
- The row of a retry with the same key (`APPROVAL_RETRY_OWN_AUDIT_ROW`) also
  has `payload.request_state`, the state of the request it found, and a
  status code that fits it:

  | `request_state` | Meaning | `status_code` | Shown as (`result_status`, console label) |
  |---|---|---|---|
  | `waiting` | The request waits for approval. | 202 | `pending`, "Awaiting approval" |
  | `approved_not_started` | Approved, and the run has not started. | 200 | `pending`, "Approved, not run yet" |
  | `approved_started` | Approved, and the run has started without a stored result. | 200 | `pending`, "Approved, run started, no result yet" |
  | `approved_executed` | Approved, and the run ended ok. | 200 | `ok`, "Approved, run OK" |
  | `approved_failed` | Approved, and the run failed. | 200 | `error`, "Approved, run failed" |
  | `approved_uncertain` | Approved, and MEHO does not know if the run changed anything. | 200 | `error`, "Approved, result unknown: check the target before you run it again" |

  An audit read shows an `approval.reuse` row by its `request_state`, not by
  its status code. The table is `REUSE_STATES` in `audit_query/query.py`. The
  audit query (REST, CLI, MCP) and its `result_status` filter use it, and so
  does the web console (`ui/references.py`: the label, the colour and the
  "what happened" line). The row says the state at the time of the retry, not
  the state now: `pending` means the request had not finished then. The
  "what happened" line of the drawer does not say "ran": the retry ran
  nothing.

  The row of a call that gets the waiting request of the same call
  (`APPROVAL_SAME_CALL_REUSE`) is always for a waiting request. It has no
  `request_state` and its status code is 202. It reads `pending`, and the
  console shows "Awaiting approval". Its "what happened" line in the drawer
  (`_build_what_happened`) is: "<who> asked again for <operation> on
  <target>. At that time the same call was waiting for approval, and this
  call got that request." It does not say "ran".
- `payload.params_hash` is the hash of this call's params
  (`compute_audit_params_hash`: secret values are masked before the hash).
- `agent_session_id` is the session of this call, not the session of the
  first call. `parent_audit_id` is the first call's `approval.request` row.
- The answer's `audit_id` is the id of this new row.

With `APPROVAL_RETRY_OWN_AUDIT_ROW` off, a retry with the same
key writes no such row, and its `audit_id` is the first call's
`approval.request` row. With `APPROVAL_RETRY_OWN_AUDIT_ROW` on (the default), a retry with
the same key also writes this row, and its `audit_id` is this row.
A key that is different from the key of the waiting request does
not matter. MEHO keeps that other key in the table `approval_request_key`
(one row per key, linked to the request; migration `0183`). The key lookup
(`_find_idempotent_request`) reads it too, so a later retry with that key
gets the same request back, also after the request was approved. The table
keeps no tenant or login: they come from the request row.

- Only a `pending` request inside its deadline is reused. An approved
  request may have run, so it is never returned. A rejected, withdrawn,
  expired or overdue request gives a new one. The lookup expires nothing.
- Only a direct call is checked. A call inside an agent run, a step of a
  multi-step operation (both kinds: one sent through `dispatch_child`, and
  one saved to restart after approval), or a re-run for an earlier
  requester always gets its own request. A step sent through
  `dispatch_child` is found by its depth (`composite_depth_var` is not the
  top level).
- Only a stored direct request is reused. A stored request of an agent run
  (`run_id` set) or of a step of a multi-step operation (`resume_parent`
  set, or `composite_step` not false) is never returned to a direct call:
  approving it would run that run or that step, not the direct call. Every
  new request stores `composite_step` (migration `0183`): true for a step
  sent through `dispatch_child`, false for any other call. A request made
  before the migration keeps NULL, because it may be a step that was
  already waiting. The lookup returns only a request marked false, so such
  an older request is never returned to another call. Its retry with the
  same key still gets it back.
- A retry with the same key still gets its request back, also for a step.
- A late retry with key A can expire its overdue request A and then get a
  waiting request B of the same call. The answer is B with
  `approval_request_reused: true`. After commit the dispatcher still
  publishes `approval.expired` for A, and no second `approval.pending` for
  B.
- Two calls that arrive at the same moment each get their own request;
  there is no database lock for this case.

**Races.** A partial unique index,
`approval_request_idempotency_key_idx` on `(tenant_id, principal_sub,
idempotency_key) WHERE idempotency_key IS NOT NULL AND status IN
('pending', 'approved')`, makes sure two racing calls cannot both insert.
The losing insert runs in a savepoint (`_insert_idempotent_request`). When
the index refuses it, the savepoint rolls back and the winner's row is
returned the same way as a normal retry. When the index refuses it
because a request asked another way holds the key, MEHO stores the new
request with the key in `approval_request_key`.

Before it looks a key up, every call with a key takes the lock of that key
for its login (`_take_idempotency_key_lock`, `pg_advisory_xact_lock` on the
tenant, the login and the key; PostgreSQL frees it at commit or rollback).
So two calls with the same key never look it up and store a request at the
same moment. The second one looks the key up only after the first one
committed, and finds the request the first one stored or linked. This holds
also when the request that held the key is rejected or expires in between.
SQLite (the unit tests) has no such lock.

Two late retries can also race to expire the same overdue request. The key
lock makes the second one wait, and it then finds the replacement. An
approve or reject takes no key lock, so a row can still change under a
retry: the retry and the approve both want the row lock, and only one gets
it first. When the retry's locked re-read finds no `pending` row,
the row changed under it: another retry expired it and parked a replacement,
or a sweep, reject or approve got there first. `_resolve_idempotent_request`
then looks the key up again and returns what holds it now, for example the
replacement as a reused request. It never returns the expired row it read
first. That second lookup refreshes the row the session already holds
(`populate_existing`). This matters when an approve commits while the late
retry waits for the lock: the row is now `approved`, and the retry returns
it. With the cached `pending` state it would try to expire the row again,
miss again, and never return.
`tests/integration/test_approval_idempotent_retry_pg.py` runs these races
(two late retries; a late retry against an approve; a late retry for
another call, asked another way, against an approve; two retries beside a
holder asked another way; the same two retries with the holder rejected in
between) on a real Postgres.

**What does not change.** The lookup runs inside `create_pending_request`,
after every park gate in `_handle_needs_approval`. So a retry still goes
through the policy gate, the destructive-tier `preview_hash` check (#3197),
and the permission preflight. A retry with a stale `preview_hash` is refused
with `preview_hash_mismatch`, as before. The key is not used for the
sub-op requests a composite (multi-step) op makes, and not on the resume
path. Tenant isolation and the one-resumer latch (`resumed_at`) are
unchanged.

### 2. `preview_hash` on list and show

`ApprovalRequestView` (`GET /api/v1/approvals` and `GET
/api/v1/approvals/{id}`) now carries `preview_hash`, the destructive-tier
binding stored at park time. With `op_id`, `target_id`, and `params_hash`, a
client can match a request to the row it previewed. It is `null` for a
non-destructive request. The field is additive.

### 3. `result_state`: has the approved op run yet?

`status` has five values (`pending` / `approved` / `rejected` /
`expired` / `withdrawn`); migration `0119` added `withdrawn` to the `CHECK`
constraint. Next to it, the list and show views carry
`result_state`, worked out from the row by `approval_result_state` (it is
not stored):

| `result_state` | Meaning |
|---|---|
| `null` | `status` is not `approved`. |
| `not_started` | Approved. No resumer has claimed the run yet (`resumed_at IS NULL`). |
| `started` | A resumer claimed the run (`resumed_at` is set), but no result is stored yet. The op may still be running. |
| `executed` | The stored result (`resume_result`) has `status == "ok"`. |
| `failed` | A result is stored, its `status` is not `ok`, and it does not say the outcome is unknown. |
| `uncertain` | A result is stored, its `status` is not `ok`, and `extras.execution_outcome` is `uncertain` (#5025). MEHO does not know if the change happened. |

So a client that lists or shows requests can tell "approved, not run yet"
from "approved and run" without polling the owner-only `/result` read. The
result body itself stays on `/result` only; the views show the phase, not
the payload.

Both resume paths store the result (`persist_resume_result`): the operator
surface (`resume_dispatch_after_approval`) and the in-process agent waiter
(`_resume_approved_or_already_resumed` in `agent/approval_wait.py`). So a
request the agent resumed also reaches `executed`, `failed` or `uncertain`.
Limits of `started`: the result write is best-effort, and a re-dispatch that
raised instead of returning an envelope stores nothing. In those cases the
row stays `started` until the next start of MEHO, when the restart recovery
below ends it as `uncertain`.

#### `uncertain`: MEHO does not know if the change happened (#5025)

One rule for every view: `result_state_of_envelope` in
`operations/approval_queue.py`. REST, MCP, the CLI (`UNCERTAIN`) and the
console all read it. Every view gives the same advice: do not run it again,
check the target first. No view says "failed" or "did not succeed" for it.

Eight cases end as `uncertain`:

| Case | Where | Stored result |
|---|---|---|
| The audit record could not be saved after the change ran. | `result_audit_commit_failed` | `error_code` `audit_commit_failed` |
| A change was sent and the answer was lost: a read timeout, a write timeout, or a dropped connection after the request was written. | `result_connector_timeout(..., changes_target=True)` | `error_code` `connector_timeout`, `retry: false` |
| The same on a connection that is not HTTP: an SSH command that timed out or lost its connection, or the same fault of the Kubernetes client, of the Vault client (`requests`) or of a database driver. | the general error arm of the dispatcher (`connection_lost_after_send`) | `error_code` `connector_error`, `retry: false` |
| A step of a multi-step operation ended `uncertain`, and the operation then failed (it handed back the step's result, returned its own error, or raised). | `_composite_steps.mark_when_a_step_is_unknown`, on the error audit path of the dispatcher | the operation's own error, `retry: false`, and `steps`: each step's `op_id` and `state` (`done`, `failed` or `unknown`) |
| An approved re-run stopped with such a timeout or lost connection. | `rerun_failed_request` (`connection_lost_after_send`) | `error` `rerun_failed: ...`, `retry: false` |
| The product ended the login session after MEHO sent a change, and MEHO did not send it again. | `result_connector_auth_failed(..., changes_target=True)` | `error_code` `connector_auth_failed`, `retry: false`, advice `LOGIN_ENDED_ADVICE` |
| MEHO stopped in the middle of an approved run. | `recover_interrupted_approvals` | `error_code` `interrupted_by_restart`, `retry: false` |
| An async run of a change lost its worker. | `operation_run_reaper` | the run row is `uncertain` (see `async-governed-dispatch.md`) |

The rule holds for every kind of connection. On HTTP, a connect timeout, a
pool timeout, a refused connection and a refused login
(`connector_auth_failed` at stage `establish`) stay plain errors, because
nothing was sent. An approved change always starts with a fresh login
(`drop_login_before_approved_change`, see `backend.md`), so a login that ended
while the change waited does not end the run. On the other connections, the
types are listed once, in `operations/uncertain_outcome.py`:

- uncertain: `TimeoutError` (what `asyncio.wait_for` raises around an SSH
  command), `ConnectionError` (reset, aborted, broken pipe),
  `asyncssh.ConnectionLost`, aiohttp's `ServerDisconnectedError`,
  `ClientOSError` and `ClientPayloadError`, the `ReadTimeout`,
  `ConnectionError` and `ChunkedEncodingError` of `requests` (the Vault
  client), pymongo's `AutoReconnect`, asyncpg's
  `ConnectionDoesNotExistError`, and pytds's `TimeoutError` and
  `ClosedConnectionError`;
- a plain error, because nothing was sent: `ConnectionRefusedError`,
  aiohttp's `ClientConnectorError` and `ConnectionTimeoutError`, the
  `ConnectTimeout` of `requests`, pymongo's `ServerSelectionTimeoutError`,
  and the credential errors of MEHO (`VaultClientError`, a failed Vault
  login; `CredentialsReadError`; `TargetSecretNotFoundError`;
  `TargetSecretReadFailedError`).

The not-sent list is checked first, because some of its types are
subclasses of types on the other list.

A connector may wrap a fault in its own error (`raise RuntimeError(...) from
exc`, as the VPN user create of the pfSense connector does). So
`connection_lost_after_send` reads the `__cause__` chain from the outside in,
up to eight links. The first link whose type is on a list decides. A wrapped
httpx fault counts the same way: `ReadTimeout`, `WriteTimeout`, `ReadError`,
`WriteError` and `RemoteProtocolError` are uncertain, `ConnectError`,
`ConnectTimeout` and `PoolTimeout` are plain. A wrapper that cuts the chain
(`from None`) is judged by its own type only.

Errors of the steps before the call stay plain errors too: the target or
secret lookup, the input checks and a refused probe. The shared loader of
the target's secret (`_resolve_and_load` in `connectors/_shared/vault_creds.py`)
turns a `requests` fault of the read into `TargetSecretReadFailedError`, so
a secret read that times out can run again, while the same `requests` fault
during a Vault change is uncertain. A timeout while an SSH connection opens
has the same type as a timeout of the command, so it counts as uncertain: in
doubt, MEHO does not run the change again.

A multi-step run keeps a log of its steps while it runs
(`track_composite_steps` around the run in `_execute_and_audit`). Its
`dispatch_child` writes each step into the log (`recording_steps`). The log
carries the run's `audit_id`, so the error result of a step itself, which
passes the same audit path, is never marked by the log of its parent. Only
steps that run through `dispatch_child` are in the log. A call that a
multi-step operation sends on its own connection is not a step of the log:
when its fault reaches the dispatcher, the general error arm judges it like
any other error.

A timeout of a read operation (`safety_level` `safe`) stays a plain error.
Any other level counts as a change (`changes_target`).

MEHO never runs an uncertain change again. `retry` is `false`, an approved
request starts only once (`resumed_at`), and the re-run (#5417) refuses a
request whose state is not `failed`, so it refuses `uncertain` too. The
claim of the re-run (`_claim_rerun`) also leaves out a stored result whose
`extras.execution_outcome` is `uncertain`, in its SQL.

The summary of such a run (`resume_outcome`, see below) carries the advice
as its `guidance`, because a timeout, a failed audit write and a restart
store no guidance stamp. `POST /decide` answers
`dispatch_execution_outcome: "uncertain"` next to `dispatch_status` and
`dispatch_error`, so a client that reads only the decide answer (`meho
approvals approve --in-order`) can tell this run from a plain failure
without a second read.

**Restart recovery.** At start-up (`main.py`, after the release check),
`recover_interrupted_approvals` gives every `approved` request that has
`resumed_at` set and no result a stored `uncertain` result and one audit row
(`path` `approval.recovery`). In the same transaction it deletes the
request's encrypted stored run input (the `approval_execution_payload` row)
if one is left. A run deletes that row in its own step just after the request
is marked started, so a restart in between can leave it behind. The audit
row says whether a row was deleted (`run_input_removed`). It runs
nothing. It is safe on a one-machine install because the old pod is stopped
first and its running work drained, so a request that is `started` with no
result cannot still be running. An install with several pods needs a lease
(a time-limited claim that shows a run is alive) before it may use this step.

**What the approver can check.** The approver gets the request itself (the
operation, the target and the params the approval named), the audit row of
a recovery, and the advice to check the target. MEHO keeps no vendor id
(for example a job id) from a lost or unauditable answer: the vendor answer
is dropped on purpose when no audit record can be written, and nothing may
leave MEHO without one. A timeout has no vendor answer at all.

**Paths that start a change.** The approved path has a lasting record before
the vendor call (the `resumed_at` claim). An async run has a lasting
`operation_run` row. A change that runs at once with no approval (a standing
grant for a service principal, or a safe or auto-approved call) has no
record before the vendor call: its first record is the audit row written
after the call. That gap is open. A restart in the middle of such a call
leaves no trace, and the caller sees the dropped connection.

#### The "outcome unknown" list and "Mark as checked" (#5026)

Someone must look at an approved change whose outcome MEHO does not know.
The "outcome unknown" list shows these changes, and a person records what
they found on the target. Code: `operations/approval_outcome_check.py`.

**Who is on the list.** An `approved` request where either:

- its stored result is `uncertain` (`reason` `uncertain`), or
- its latest run started more than
  `APPROVAL_OUTCOME_UNKNOWN_AFTER_MINUTES` minutes ago (default 15, from 1
  to 1440) and stored no result (`reason` `started_no_result`). A run that
  started less than that ago is not listed: it may still be running.

and no check covers it (see below).

**When the latest run started.** The first run starts at `resumed_at`. A
re-run (#5417) clears the stored result and sets `rerun_started_at` in the
same claim (migration `0142`). So the minutes count from
`rerun_started_at`, or from `resumed_at` when there was no re-run. A re-run
that just started is not listed, even when the first run was long ago.

A request that never ran, a run with a known result (`executed` or
`failed`), a request that is not `approved`, and a request of another
tenant are never listed. A long operation that is still running after the
set minutes is listed too. Marking such a run does not stop it.

**What a check covers.** A check records why the request was on the list
(`outcome_check_reason`) and when (`outcome_checked_at`). It keeps the
request off the list only while both are still true: the reason is the
same, and the check is not older than the start of the latest run. So the
request comes back on the list when:

- a person checked a run with no result, and that run later stores an
  `uncertain` result, or
- a person checked a run, that run later failed, and a re-run then has no
  result after the set minutes (or ends `uncertain`).

`list_outcome_unknown` is the one list rule (one SQL clause, with
`outcome_unknown` as its Python twin for one row). Every surface reads it,
so they show the same rows:

| Surface | How |
|---|---|
| REST | `GET /api/v1/approvals?outcome_unknown=true` (`status` is ignored) |
| MCP | `meho_approvals_list` with `outcome_unknown: true` (`status` is ignored) |
| CLI | `meho approvals list --outcome-unknown` (not with `--status`) |
| Console | the "Outcome unknown" tab of `/ui/approvals` |

Each row says what ran (`op_id`, `connector_id`), on which target
(`target_id`), when the latest run started (`outcome_unknown.run_started_at`:
the latest re-run, else the first run; the minutes count from this time),
who asked (`principal_sub`), who approved (`reviewed_by`) and what to check.
The REST and MCP views carry `outcome_unknown: {reason, advice,
run_started_at}` on every listed request (and on show), `null` on all
others. `resume_outcome.resumed_at` stays the start of the first run. The
console row carries a second line with the target (its name in this tenant,
else its id), the start of the latest run and the advice; the console
modal's "Run started" is the start of the latest run too
(`run_started_at` in `ui/routes/approvals/render.py`). The advice of an
`uncertain` run is the same advice as above. A run with no result gets: "The
run started and stored no result. MEHO does not know if the change
happened. Do not run it again. Check the target first."

**Mark as checked.** `POST /api/v1/approvals/{id}/outcome-check` with
`{"verdict": "happened" | "did_not_happen", "note": "..."}`, `meho
approvals mark-checked <id> --outcome happened|did-not-happen --note TEXT`,
or the form in the console modal (`POST /ui/approvals/{id}/outcome-check`).
`mark_outcome_checked`:

- needs a person who may decide approvals (the same rule as approve and
  reject: `_check_reviewer_role`, and the REST route is human-only). No
  fresh sign-in is needed: nothing runs.
- needs a note (1 to 2000 characters, not only spaces).
- locks the row and refuses a request whose outcome is known (409
  `outcome_not_unknown`) or that a check already covers (409
  `outcome_already_checked`).
- sets six columns on the request (`outcome_checked_at`,
  `outcome_checked_by`, `outcome_checked_by_name`, `outcome_check_verdict`,
  `outcome_check_note`, `outcome_check_reason`, migration `0142`). A new
  check replaces an older one that no longer covers the request; the audit
  row of the older check stays. It writes one audit row: `path`
  `approval.outcome_check`, class `approval_decision`, status 200, with
  `verdict`, `note`, `outcome_unknown_reason`, `resumed_at`, `rerun_count`
  and `run_started_at` in the payload.
- keeps the stored result (`resume_result`) and `result_state` as they
  were, and never runs anything. An approved request starts only once, so
  the check cannot start it again.

REST and MCP show the check as `outcome_check: {verdict, note, checked_by,
checked_by_name, checked_at}`. `meho approvals show` prints `Checked:`,
`Check note:`, `Checked by:` and `Checked at:`. The console shows a
"checked: it happened" or "checked: it did not happen" badge in the list
and the check in the modal. A checked request leaves the list until the
check no longer covers it (see "What a check covers").

### 4. Approved, but the run failed: `resume_outcome` (#3543)

`status` stays `approved` even when the run after the approval failed (for
example a Vault write that Vault refused). `result_state` already tells
`executed` from `failed`. Next to it, the list and show views carry
`resume_outcome`, a short summary read off the stored result by
`operations/approval_outcome.py` (`resume_outcome`):

| Field | Meaning |
|---|---|
| `resumed_at` | When MEHO started the run (the `resumed_at` claim). |
| `result_status` | `status` of the stored result: `ok`, `error`, `denied`, ... `null` while no result is stored. |
| `error_code` | `extras.error_code` of a failed run, for example `connector_error`. |
| `audit_id` | The audit row the dispatcher wrote for the run. |
| `execution_outcome` | `uncertain` when MEHO does not know if the change happened (#5025). `null` for any other run. |
| `exit_code` | The exit code of a finished command or script, when the `ok` result body has an integer `exit_code` (for example `linux.script.run`). `result_status` stays `ok` because MEHO ran the script, so read this field for the script's own result. A non-zero code shows in `meho approvals show` ("the script ran, but it failed"), in the console card after Approve and in the dialog. `null` when the result has no exit code. The MCP tools `meho_approvals_list` and `meho_approvals_get` send this field only with the switch `MCP_APPROVAL_EXIT_CODE` on (off by default); with it off their answer is the same as before. |
| `guidance` | The next step a failed multi-step operation names (#5377), for example "The VM waits on question _vmx1: show it to the user and answer it with vmware.vm.question.answer." For an `uncertain` run without such a stamp, MEHO's fixed advice: "MEHO does not know if the change happened. Do not run it again. Check the target first." `null` for any other run. |

`resume_outcome` is `null` for a request that is not approved, and before
the run starts. The result body and the free-text `error` stay on the
owner-only `/result` read: an odd or missing field reads as `null`, never
raises.

**Where `guidance` comes from (#5377).** A multi-step operation can end with
its own error answer (#3809): a `result` body with an `error` issue, whose
`status` word (for example `result_unknown`) the dispatcher copies into
`extras.error_code`. So `error_code` already carries that word. When the
approval store writes the result on the row (`persist_resume_result`), it
stamps the body's `guidance` text into `extras.approval_guidance`
(`with_approval_guidance` in `operations/approval_outcome.py`). The summary
reads only that stamp, never the body. The stamp is written only when all
of these hold:

- the run did not end `ok`;
- the body's `status` equals `error_code`, so the body is MEHO's own error
  answer, not a vendor answer;
- neither the run's op nor the parked op is in a secret class
  (`credential_read`, `credential_mint`, `credential_write`,
  `credential_use`).

So no param and no vendor text of an operation that sends or reads a secret
reaches the summary (the rule of #4854). For other operations the text is
MEHO's own words: a multi-step operation keeps a vendor error in its
`issues`, never in its `guidance`, because every approver reads the
guidance. Like every error result, the body has already passed the
dispatcher's secret cleanup (`redact_error_result`). The text is cut at 500
characters. For
`vmware.composite.vm.device.cdrom`, the text names the running task ids and
the question id; the question text and any read error stay in the body
(`vm_question`, `tasks_error`).

A result stored before the stamp existed has no `extras.approval_guidance`,
so its summary has no `guidance`. This matters after an upgrade: an older
connector could copy vendor error text into the body's `guidance` (the VM
resize step did), and that text must not reach the list and show views.
It stays on the owner-only `/result` read. The card after an approve in
the console stamps the fresh result the same way before it reads the
summary.

Where it shows:

- **REST** `GET /api/v1/approvals` and `GET /api/v1/approvals/{id}`: the
  `resume_outcome` field.
- **MCP** `meho_approvals_list` / `meho_approvals_get`: `result_state` and
  `resume_outcome`, same shape.
- **CLI** `meho approvals list`: a `RUN` column (`not-run`, `started`,
  `ok`, `FAILED`, `step-asked` when a step asked for its own approval, or
  `-` when the request is not approved). `meho approvals
  show` and `approve`: `Run:`, `Run started:`, `Run result:`, `Error code:`,
  `Next step:` (the `guidance`, when set; for an `UNCERTAIN` run one
  `Warning:` line with the advice instead) and `Run audit:` lines, with the
  `meho audit show <id>` command for the audit row. `approve` reads the
  request again after the decision, so it prints the same summary as
  `show`.
- **Console** `/ui/approvals`: a run badge next to the `approved` pill in
  the history list (`ran OK`, `run failed`, `outcome unknown`, ...). The
  detail modal of an uncertain run shows a warning banner with the advice
  "Do not run it again. Check the target first.", and its card after an
  approve says "Approved, but the outcome is unknown". The detail modal of a
  failed run shows a red banner with the error code and a link to the audit
  row (`/ui/audit?audit_id=<id>`). The card after an approve says "Approved,
  but the run failed" when the run returned an error. Both show a "Next
  step" line with the `guidance`, when set. When another resumer
  (usually the waiting requester) won the run claim (`already_resumed`),
  the card reads the request again and shows its stored result: the same
  refused or failed card, or the normal "Request approved" card when the
  run landed. No stored result yet gives an "Approved, the run is still
  going" card that names the approvals history as the place where the
  result will show. The card never says the operation was re-dispatched
  when another caller may have refused it.
- **A step asked for its own approval.** A run that ends
  `awaiting_approval` (a step of a multi-step operation made a request of
  its own) is stored as `failed`, but nothing failed. The summary keeps
  the id of the new request (`waiting_request_id`, read off
  `extras.approval_request_id`; console only, not on REST or MCP). The
  console shows the state `waits_for_step_approval`: the card and the
  detail modal say "a step of the run asked for its own approval" and
  link the new request, or point to the list of all requests when the id
  is not known; the list badge says "a step asked for approval". The
  words say what happened, not that the step waits, so they stay true
  after the step's request is approved, refused, expires or is withdrawn.
  The CLI prints `Run: a step asked for its own approval` (the list's
  `RUN` column `step-asked`) and names `meho approvals list --status all`. The in-order
  approve, in the console and the CLI, stops at such a step and says the
  same, not "send it again". The console's stopped card also links that
  request when its id is a UUID. Every link to that request opens it in
  the approvals dialog (`hx-get`), not as a page load.

**Decision: reads of an approval request stay as they are here.** A client
that polls `GET /api/v1/approvals/{id}` until the run ends makes one
routine REST read per poll. Routine reads moving off the audit log and into
request usage records is the job of #3757 (it retires the per-request
wrapper rows), not of this change. The owner-only `/result` read keeps its
`approval.result` audit row on purpose: it hands out the result payload,
which is a data release worth a record. With `result_state` and
`resume_outcome` on the list and show views, a client no longer needs to
poll `/result` to learn whether the run ended.

**Pinned by tests:** `tests/test_approval_resume_outcome.py` (summary
shape, odd envelopes, a resume that errors shows on REST show, list and
MCP, the `guidance` stamp rules, a credential operation with no vendor
text, and a result stored before the stamp that shows no guidance),
`tests/test_uncertain_outcome.py` (the shared rule, the timeout rule and the
restart recovery), `tests/test_uncertain_outcome_any_connection.py` (an SSH
timeout or lost connection of a change, the re-run refusal and its SQL, a
failed secret lookup, a read that times out),
`tests/test_uncertain_outcome_vault_and_steps.py` (a Vault change that loses
its answer, a secret read that times out, a wrapped timeout and the cause
chain, and a failed multi-step run with an uncertain step), `tests/test_ui_approvals.py` (run badge, failed-run modal,
uncertain-run badge, modal and card, failed approve card, the "Next step" line, and no "Next step" for an older stored result),
`tests/test_connectors_vmware_rest_typed_vm_question.py` (a CD-ROM change
that times out on a VM question names the question id in the summary) and
`cli/internal/cmd/approvals/approvals_test.go`.

### The add-on governed-destroy round trip (#3478)

For the add-on that proposes a destructive op: send an `idempotency_key`
with the `call_operation` that carries the `preview_hash`. Derive the key
from something stable on your side, for example your run id plus the row
you want to delete. If you crash before you store the
`approval_request_id`, send the identical call again with the same key. You
get the same request back. Then watch `result_state` on `GET
/api/v1/approvals/{id}`, and read the result body from `/result` once it is
`executed` or `failed`.

**Pinned by tests:** `tests/test_approval_idempotent_park.py` (retry,
scoping, conflict, race, `result_state` on the REST list and show after both
resume paths), `tests/integration/test_approval_idempotent_retry_pg.py` (two
late retries, and a late retry against an approve, on a real Postgres) and
`tests/migrations/test_migration_0105_add_approval_request_idempotency_key.py`.

## `proposed_effect` builder hook (#1437)

`ApprovalRequest.proposed_effect` holds what the reviewer sees in the
queue. By default `create_pending_request`
(`backend/src/meho_backplane/operations/approval_queue.py`) stores an
identifier-only summary — `{op_id, connector_id, target_id}`. Some ops
can do better: they can compute a **side-effect-free preview** of what
the approved call would do, so the reviewer reads the diff in the queue
rather than only in the post-approval op result.

The per-op preview is opt-in via a builder registry in
`backend/src/meho_backplane/operations/_preview.py`:

- `register_preview_builder(op_id, builder)` registers an
  `async (PreviewContext) -> dict | None` callable for an op-id.
  `PreviewContext` carries the resolved connector instance + descriptor +
  operator + target + params.
  `register_preview_builder_switch(op_id, enabled)` (core only, not in
  the connector kit) puts the builder behind a switch for the caller's
  side only: with `enabled()` false, the preview the caller gets back
  (`preview_operation`, `PreviewContext.agent_preview` true) is the one of an
  op with no builder. The approval request a person reads always uses the
  builder. A new card for an op that agents already see goes behind a
  switch this way.
  `register_person_only_preview_keys(op_id, enabled, keys)` (core only)
  names the keys a builder adds for the person only. The MCP tools
  `meho_approvals_get` and `meho_approvals_list` read the stored request
  through `proposed_effect_for_agent`: with the switch off, an op behind
  a builder switch shows the generic params echo of its stored params,
  and an op with person-only keys shows its preview without them. The
  top-level copy of the card's `blast_radius` block (what else the call
  touches) goes too: always for an op behind a builder switch, and for an
  op with person-only keys when `blast_radius` is one of them. That holds
  for a card with no full preview next to the block, too. The REST reads
  (`GET /api/v1/approvals`, `GET /api/v1/approvals/{id}` and
  `POST /api/v1/approvals/{id}/withdraw`) give an agent, service or
  runner login the card without its `blast_radius` block, at the top and
  in the preview, while `blast_radius_hidden_for_agent` is true; the
  single read also leaves `reviewer_context.blast_radius` empty. With the
  switch on, the agent session reads the whole card. A person reads the
  whole card in every case.
  `register_agent_preview_filter(op_id, filter)` gives a caller the
  stored preview as the filter returns it, for fields deeper than the
  top-level keys; it runs after the person-only keys are gone, so an op
  can have both. So the caller gets the same answer there as from
  `preview_operation`. The console shows the stored card, and so does the
  REST approvals API for a person. For an agent, service or runner login
  the REST API leaves out the top-level person-only keys (for example
  `credential_wait`, the line that says why a credential call waits), and
  for `linux.script.run`, `k8s.apply` and each op with a text of what the
  call does (`has_effect_sentence`) it gives the same view as the MCP
  tools (`api/v1/approvals.py::_proposed_effect_for`).
- `register_platform_admin_card_filter(op_id, filter)`
  (`operations/platform_admin_card.py`, core only) names the parts of a
  card that only a platform admin who is a person reads, in a call of
  their own. Every view of a stored card passes it through
  `card_for_reader`, which first runs the op's card view when it has one
  (`register_card_view(op_id, view)`, in the same module: the view gets
  the effect and whether the reader gets the whole card). The views are
  the REST approvals API, the MCP tools
  `meho_approvals_get` and `meho_approvals_list`, and the console pages.
  Every other reader gets the card as the filter gives it back. So does
  a call that runs with an acting agent (`actor_delegation`, for example
  a hosted agent run a platform admin started), and a view that does not
  say who reads. The stored card stays whole, so the run after an
  approval is the same. The approval card of an install policy import
  (`policy.apply`, `connectors/policy/apply_card_readers.py`) uses it.
  Every reader gets the same keys as the stored card. For a reader who is
  not a platform admin, `diff.routing_floor` (only on a card that an
  older release stored) and `diff.agents_above_limit` are empty lists and the warnings that start with `Tenant <id>:` are left
  out; every other key and value is as stored. A card with no tenant data
  reads as stored for every reader.
- `register_preview_last_step(op_id, step)` runs `step(ctx, preview)` on
  every preview the builder of `op_id` returns, whatever module
  registered the builder and when. A step that raises makes the preview
  unavailable, the same as a builder that raises.
- At the park point, `dispatcher._handle_needs_approval` resolves the
  connector instance (same path the execute branch uses) and calls
  `build_proposed_effect`. A bespoke builder's result — wrapped as
  `{op_class, preview}` — becomes the base envelope; an op with no bespoke
  builder gets the **generic params-echo default**
  (`{op_class, params_echo}`, see invariant 1); when the builder declines
  (returns `None`) the dispatcher's `_build_proposed_effect` seam
  substitutes the identifier-only base. Onto whichever base it has, the
  seam stamps the catalog `descriptor.safety_level` (#1855) before handing
  the envelope to `create_pending_request` as `proposed_effect` (see
  "Catalog `safety_level` on every envelope" below). `_build_proposed_effect`
  returns `None` — and the caller stores its own bare identifier-only
  default — only when connector resolution / hook execution itself raises.

Two park points stamp through this same `_build_proposed_effect` seam: the
dispatcher's `_handle_needs_approval` (above) and the composite direct-seam
`enforce_subop_policy` (`operations/composite.py`), which re-applies the
policy gate around a direct-session write sub-op. Before #294 (security
review S06) only the dispatcher path stamped it — the composite seam parked
with the bare identifier-only default, so a parked `dangerous` sub-op's row
carried no `safety_level` and the #3290 no-self-approval-under-break-glass
carve-out silently did not fire for it (nor did the reviewer row show its
severity or blast radius). The seam now builds the same envelope and, for a
`destructive`-tier sub-op, routes through `_destructive_binding_refusal` to
**fail closed** when no `preview_hash` + blast-radius binding is present
(#3197) — identical to the dispatcher.

Three invariants make the hook safe to wire on the park path:

1. **Generic echo default, opt-in bespoke builder (#1856); safety_level
   on every envelope (#1855).** An op *without* a registered builder no
   longer yields `None` — it gets a **generic params-echo default**: the
   requested params are echoed under a `params_echo` envelope key (distinct
   from a computed `preview`), redaction-safe (see invariant 3), so every
   approval-gated op (keycloak, nsx, sddc, vcfa, …) gets param-level
   legibility for free instead of showing the approver only `{op_id,
   connector_id, target_id}`. A registered builder still wins (no
   double-echo). The identifier-only default is reached only when the op is
   credential-class *and has no bespoke builder* (the generic echo is
   suppressed — see invariant 3), its params are empty, or a registered
   builder declines. Independently, the dispatcher seam layers the catalog
   `safety_level` on top of whichever base it has (below), so the parked
   row always names its severity — the durable row is no longer
   byte-identical to the pre-#1855 identifier-only default.
2. **Fail-soft, never silent.** A builder that raises (a dry-run that
   hits the API and errors, a preview listing read that can't execute)
   never blocks the park — the safety-relevant action always proceeds.
   But the failure is visible (#1628): the hook returns
   `{op_class, preview_unavailable: true, preview_error}` and the
   dispatcher merges that marker onto the identifier fields, so the
   parked row reads "blast-radius unknown: <reason>" instead of a bare
   identifier default a reviewer can't tell from a small action. The
   reason string is the exception's type + message. The message is
   redacted with the packaged default credential policy (the same one
   the `connector_error` envelope uses), then goes through the text step
   of the answers (a connector can echo a manifest or a config file in
   its error), and is then truncated at 500 chars,
   because a builder fault can echo an upstream error body — for example
   a Kubernetes admission webhook denial that quotes a password (#3876).
   Redaction runs before the cut so a secret cannot survive as a
   fragment. A builder that *declines* (returns `None` — op not
   previewable from these params) still collapses to the identifier-only
   default with no marker, as do connector-resolution faults outside
   the hook.
3. **Redaction-safe.** `build_proposed_effect` classifies the op with
   `descriptor_op_class` (`operations/op_class_of.py`: the row first, then
   `classify_op`, the same single-sourced sensitivity classification used
   for broadcast/audit redaction, #1401) and **suppresses the generic
   params-echo default** for any credential class (`credential_read` /
   `credential_mint` / `credential_write` / `credential_use`) — the generic echo can only do
   generic key-name / value-shape redaction and is not trusted to scrub a
   connector-specific secret shape, so a credential-class op with no
   bespoke builder collapses to the identifier-only default. For an
   ingested op, the class stored on its row by a connector floor counts
   too (`resolve_op_class`): a stored `credential_read` hides the
   parameters, and the request and its audit row carry that class
   ([spec-ingestion.md](spec-ingestion.md#a-floor-sees-the-answer-and-sets-the-op-class)).
   So for an operation with a stored secret class (`credential_read`,
   `credential_mint`, `credential_write`) the approval request shows the
   operation and the target, and no body of the call. The `op_class` of
   the request is the class of the run, so a new request of a
   hand-written operation says `read` or `write`, not `other`. It is a
   label only: no rule reads it alone (the in-order check reads the op id
   class too, `is_write_reveal`). A **bespoke
   builder is the deliberate exception (#1857)**: like the
   permission-preflight hook, it is trusted to own its own field
   discipline and runs even for a credential-class op (e.g. the keycloak
   user-create preview scrubs the inline password via the connector's own
   `redact_secret_fields` before returning). Builders are themselves
   expected to return identity-only / scrubbed summaries. The generic
   params-echo default (#1856) scrubs the echoed params with **two**
   passes that reuse the existing redaction discipline:
   `_scrub_secret_param_keys` masks values keyed by a secret-shaped
   name (`password` / `admin_password` / `rootPassword` /
   `client_secret` / `api_key` / … — recursively, since the
   connector-boundary engine walks Mappings key-by-key without inspecting
   the *key*). It uses `broadcast.events.is_secret_param_name`, the same
   name check as the broadcast params scrub, so any param the broadcast
   path flags as secret is also masked in the echo (#3808). It walks the
   same containers too: every mapping and every sequence other than a
   string (a list or a tuple). A string, mapping or sequence value is
   masked. A number is masked when the name names the secret itself
   (`broadcast.events.number_name_is_secret`: `password: 4711`, an SNMP
   `community: 4711`). This is the rule that decides whether a waiting
   call keeps its params only in the one-time store, so the card and the
   stored params agree. `true` and `false` stay readable under every
   name. `null`, or a number under the name of a setting (for example
   `secret_id_ttl: 600`), stays visible too, because it is a setting,
   not a secret, and the approver needs to see it. The Keycloak cards
   (`connectors/keycloak/redaction.py`, `redact_preview_fields`) use the
   same name, SNMP and number rules. Then
   `apply_connector_boundary_redaction` (the same per-`(connector_id,
   tenant, op)` pipeline the response path and the dispatch-request
   preview run) catches secret *value* shapes (JWTs, bearer tokens,
   kubeconfig blobs, labelled `key=value` strings in a single leaf).

   Each reader runs the key-name pass again when it reads a card. The
   REST approvals routes, the MCP approval tools and the console pass a
   stored card through `card_for_reader`
   (`operations/platform_admin_card.py`). It runs
   `card_with_params_echo_hidden` (`operations/_preview.py`) over the
   card's `params_echo` and over the `params_echo` inside its `preview`.
   So a card stored under an older rule (a number under `password`)
   shows the value hidden. The stored row is not changed.

The only builder wired in #1437 is **`k8s.apply`**: it re-invokes the
`k8s_apply` handler with `dry_run="server"` forced on (the API's
`?dryRun=All`), so nothing persists and the per-document summary
(resource identity + `resourceVersion` + `uid`) is the diff-preview the
reviewer reads. The builder also adds `manifest` (the applied manifest,
one dict per document) and `subject` (the objects it touches), so the
approver sees what the apply sets, not only which objects it touches
(#3877). Secret `data` / `stringData` values, every `env` value, every
`httpHeaders` value of a probe or lifecycle hook, every `command` / `args`
list (only its size in bytes stays) and the
`kubectl.kubernetes.io/last-applied-configuration` annotation are hidden
first, at any depth (`connectors/kubernetes/ops_write_preview.py`), then
the echo goes through the same two-pass redaction as the generic params
echo. The echo keeps at most 16 KB in total, counting every entry: a
document that does not fit in full keeps only its identity, and when not
even that fits, one closing entry counts the documents left out. When the
API server rejects the dry-run (for example an
admission webhook denial), the handler raises `ApplyRejectedError` and the
row gets the `preview_unavailable` marker with the server's message in
`preview_error`, so the reviewer sees that the apply will be rejected
(#3876). The ArgoCD write ops register their own builders the same
way (#1452): `argocd.app.set` / `argocd.appproject.update` populate
`{before_spec, after_spec}` and `argocd.app.delete` populates
`{cascade_resources}` from read-only GETs against the live
Application / AppProject — wired in
`connectors/argocd/ops_write_preview.py`. The `secret.move` broker op
populates a ref-only `{action, source, sink, merge}` summary with no store
I/O (#1580, `connectors/secret/move_preview.py`). `source` and `sink` are
`{kind, ref}`; a `vault-target` side also has `target`, the name of the
Vault target whose role does that read or write. `merge` is `true` when
the sink keeps the other fields of the secret. The 8 vmware write
composites register builders in
`connectors/vmware_rest/composites/_write_preview.py` (#1608): the
fan-out composites (`vm.power.bulk`, `host.evacuate`,
`host.detach_from_vds`, `cluster.patch`) resolve their entity set via
the same read-only listing helpers the handlers use — `{..., resolved,
total_resolved}` with the list capped — and the single-entity
composites echo their params; see
`connectors-vmware-rest.md` (in the private connectors repository), section "Park-time
approval previews". The Keycloak write ops register bespoke builders in
`connectors/keycloak/ops_write_preview.py` (#1857): `keycloak.realm.create`
populates `{resource, realm, representation}`, `keycloak.user.create`
populates `{resource, username, realm, representation}` (the inline
password scrubbed to `***REDACTED***` via the connector's own
`redact_secret_fields` — and it runs *despite* `keycloak.user.create`
classifying as `credential_write`, the bespoke-builder exception to
invariant 3). `redact_secret_fields` covers the Keycloak representation
secret fields *and* the generic credential key spellings (notably
`password`, case-insensitively), so the bespoke builders are at least as
strict as the generic echo they bypass — a
`RealmRepresentation.smtpServer.password` (or any `password`-keyed field
in an `additionalProperties` representation) never reaches the durable
row. `keycloak.role_mapping.assign` populates
`{resource, username, id, realm, granted_roles}` (the granted realm role
names). Further connectors register their own builders as needed.

For a person the `k8s.apply` preview also has `run_commands`: one entry
per container (init, main and ephemeral, at any depth, and every other
object with a `command` or `args` list, under any field, such as the
`container`, `script` or `steps` of a custom kind) with the object,
the container name, the image, the `command` and `args`, and in
`exec_commands` the `exec` command of each lifecycle hook (`postStart`,
`preStop`) and exec probe (`startupProbe`, `livenessProbe`,
`readinessProbe`), with secret values hidden by the rules of the Job
preview. The list keeps at most 16 KB and always keeps room for the
name of every later container: an entry that is too large keeps
the object, the container and the image, the start of what it runs in
`command_cut`, and a `cut` note. The `manifest` echo above shows only the
size of each command line. When the dry run fails, the stored request has the
`preview_unavailable` marker and, for a person, a top-level `run_commands`
built from the manifest text (`register_preview_failure_keys` in
`operations/_preview.py`). The console card shows that list in a "What
each container runs" block under the warning that the preview failed
(`approvals/_modal.html`). An agent never reads `run_commands`: its own
preview has no such key, and the stored request it reads (MCP tools and
the REST API) leaves it out (`PERSON_ONLY_EFFECT_KEYS`).

For a person the `k8s.apply` preview also has `object_summary`: one short
entry per object of the manifest, built by
`connectors/kubernetes/ops_write_apply_summary.py`. It is information
only. It changes no approval rule. Each entry has the API group (`core`
for the old `v1` kinds), the kind, the namespace and the name, and:

- `state`: `new` or `exists`, from one read of the live object. A read that
  the cluster refuses or that fails gives `unknown` and a `state_note`; the
  card says "not known if it exists", never "new". MEHO reads the live
  object only when the login that asked has the role Operator or higher.
  A `k8s.apply` of a login with the Reader role is refused before an
  approval card is made: the code `insufficient_role` and the Reader
  sentence, and nothing is stored.
- `other_writers`: the managers in the live object's `managedFields`,
  without `meho`. `null` when the live object was not read or could not be
  read.
- `risky_fields`: found in the object as the dry run returns it, so they
  include what the workload already has and the manifest does not send.
  MEHO reads only the places that Kubernetes defines, from one list
  (`_PLACES` in `ops_write_apply_summary.py`): the pod spec of a Pod, a
  PodTemplate, a ReplicationController, a Deployment, a ReplicaSet, a
  StatefulSet, a DaemonSet, a Job and a CronJob; the `secrets` and
  `imagePullSecrets` of a ServiceAccount; the volume source of a
  PersistentVolume; the `spec` of a Service; the `spec.tls` of an Ingress;
  and the `roleRef` of a RoleBinding and a ClusterRoleBinding. In a pod
  spec these are the service account, the image pull Secrets, each volume
  that names a Secret (also a CSI, projected or other volume with a
  `secretRef`), each `secretKeyRef` and `secretRef` of a container, and
  host access: `hostPath`, `hostNetwork`, `hostPID`, `hostIPC`, `hostPort`,
  and "a container asks for full access to its host" (the flag of its
  `securityContext` that gives it that access). A Service of type `NodePort` or `LoadBalancer`
  or with external IPs is named too. No free-form field is read: not the
  `data` or `binaryData` of a ConfigMap, not the `spec` of a kind outside
  the Kubernetes groups, not the labels or annotations of a pod template.
  A Secret object is named ("a Secret object (its values are not shown)")
  and never read. `null` when the dry run returned no object.
- `built_in`: `true` only for a kind that Kubernetes itself defines in that
  API group. The group and the kind are always read together.
  `cluster_wide`: `true` for a kind that is not in a namespace.

The entries show names, and a name shows only when it passes its check;
else the card shows "(name not shown)". A role name that starts with
`system:` shows when each part between the colons passes the same check.
The kind of a `roleRef` shows only as `Role` or `ClusterRole`. On purpose
the summary also shows the path of a `hostPath` volume, a host port number
and the manager names of the other writers of the live object, because the
person needs them to decide. A manager name shows only when it has
letters, digits, `.`, `-`, `_` and `/`, at most 63 characters, and its
`operation` only as `Apply` or `Update` (else "(not shown)"). The summary
never shows a Secret value, an `env` value or a command line, and it runs
through the same redaction as the manifest echo. MEHO reads the whole live
object once, with the target's login, and uses only its `managedFields`.
Nothing else of it is kept or shown. The console card shows the list in a
"What each object is" block (`approvals/_modal.html`), with the sentence
"This is what the cluster held when the request was made. The run does not
check it again." An agent never reads `object_summary`: its own preview
has no such key and makes no extra read, and the stored request it reads
leaves it out.

When the dry run of a `k8s.apply` fails, the stored request has the
`preview_unavailable` marker and no `object_summary`. For a person, it
still has the `manifest` echo and the `subject` line, built from the
manifest text with the same hiding as on a preview that worked
(`PREVIEW_FAILURE_ECHO_KEYS` in `operations/_preview.py`). The `subject`
line and `dry_run_stop` take the names from the documents after that
hiding, in their own shape, so a redaction rule for a field path such as
`manifest.*.metadata.name` hides the name in both too. The error of the
dry run (`preview_error`, for a person and for agents) names each object
the same way: MEHO writes each object label and name in it as the card
shows it (`names_as_on_card` in `ops_write_preview.py`). Before anything is
hidden or measured, each value that YAML does not read as text becomes
plain text (`card_documents` in `ops_write_preview.py`): a date or time
becomes its ISO text, `.nan` and `.inf` become that YAML text, and
`!!binary` becomes its base64 text. A null character in a text (`"\0"` in
YAML) becomes the two characters `\0`. So each filter hides such a value
as text, and the stored request holds only values the database accepts. In
a Secret, also one inside another object, the card hides each value of
`data`, `stringData` and `binaryData`: the same fields that make the
stored request keep the manifest only in the encrypted handoff. In any
object, a number or a yes/no value under a secret name (`password:
123456`) is hidden, and so is the argument after a secret flag on a
command line (`--password 123456`), whatever type YAML gives it. The
field `automountServiceAccountToken` keeps its yes/no value. For a
manifest of more than one
document, `dry_run_stop` names the document the dry run stopped at and
says that the documents after it had no dry run. A caller that is not a
person (the agent REST view and the MCP approvals tools) reads the
`preview_unavailable` marker and the `preview_error` text, without these
keys.
The console card shows these in a "What the apply sends" block, and from
the `preview_unavailable` mark the sentence "The summary of the objects
could not be made, because the dry run failed." A key that cannot be built
(for example from a manifest that is not valid YAML) is left out; the mark
and that sentence stay.

When MEHO cannot read the manifest text (it is not valid YAML or JSON),
the call is refused before the wait: no approval request is stored and no
card is made. The refusal is "document N is not valid YAML or JSON (KIND,
line L, column C)", with one fixed phrase for KIND and no text of the
manifest or of the YAML reader (see "`k8s.apply` manifest form" in
`connectors-kubernetes.md`). The same text is in the answer of
`preview_operation`, and the audit row and the logs quote no value of the
manifest.

In every `preview_error` (of any operation), a null character becomes
the two characters `\0`, because PostgreSQL cannot store it in the row
(`preview_failure_reason` in `operations/_preview.py`).

## Credential writes: what the approver sees (#4850)

A credential write is an op that `classify_op` (`broadcast/events.py`)
calls `credential_write`; a connector declares that class in its own
`op_classes.py`. When it waits for
approval, the generic echo of params is turned off (invariant 3). So the
approver sees only what a bespoke preview builder shows. Without one,
the approver sees the op id, the target and the reason
`credential_write_redacted`, and does not know which account, secret or
host changes.

Every credential write that can wait for approval now has a builder.
Each builder shows what changes and never a secret value. These nine
got one in #4850. `k8s.secret.update` and `secret.handoff.import` came
later, each with its own builder
(`connectors/kubernetes/ops_secret_write_preview.py`,
`connectors/secret/handoff_preview.py`). So did `keycloak.realm.update`
(`connectors/keycloak/ops_write_realm_smtp.py`):

| Op | Who waits for approval | The approver sees | Never shown |
|---|---|---|---|
| `keycloak.user.reset_password` | every call | user (`username` / `id`), realm, Vault path of the new password (`password_secret_ref`, mount, field), `temporary` | the password |
| `keycloak.realm.update` | every call | realm, the requested realm fields (`representation`), the reference of the SMTP password (`smtp_password_secret_ref`) | any secret-named value; an SMTP password given inline is refused before the wait |
| `vault.auth.userpass.update_password` | every call | mount, username, `sets_password` | the password |
| `vault.auth.userpass.write` | every call | mount, username, `sets_password`, `token_policies` and whether they are replaced or kept | the password |
| `k8s.secret.create` | every call | name, namespace, type, all key names, inline key names, the `labels` and `annotations` maps, the `*_secret_ref` store paths per key, the `*_secret_mount` store mounts | any value |
| `k8s.secret.update` | every call | name, namespace, `mode`, the key names that are set, inline key names, the `*_secret_ref` store paths per key, the `*_secret_mount` store mounts, the key names the Secret has now, in `replace` mode the key names that are removed | any value |
| `k8s.job.create` | every call | name, namespace and the whole Job `spec` as it will be created: Job settings (`backoffLimit`, ...), node choice (`nodeName`, `nodeSelector`, `tolerations`, `affinity`), `hostPID` / `hostNetwork` / `hostIPC`, service account, pod and container `securityContext`, image, `command`, `args`, `volumes`, `volumeMounts`, env var names, `envFrom` and `valueFrom` references (Secret or ConfigMap name and key) | every inline `env` value and probe `httpHeaders` value (the name stays); on `command` and `args`, read as one command line: the value of a `NAME=VALUE` or `--name=value` whose name holds a secret word (`PGPASSWORD=...`, `--password=...`, any length), the argument after a secret flag (`--password x`, `-p x`; also across the end of `command`), the password in `user:password` after `-u` / `--user`, the password in a URL, tokens with a known vendor prefix (`ghp_...`). A list item is one argument of the program, so such a value runs to the end of the item, spaces and shell operators included (`PGPASSWORD=x;tail` is hidden whole); only in the item after `-c` (alone or in a short option group such as `-ec` or `-lc`), a shell command string, is the value one shell word, quotes and escapes included, and an unquoted shell operator such as `;` or `&&` ends it, so the commands after it stay visible; secret-shaped text anywhere in the spec (JWTs, bearer tokens); the value of a field with a secret-shaped name (a `secret` volume, `imagePullSecrets`). A secret on a command line with no known shape is shown. |
| `linux.script.run` | every call | target, interpreter, the script text (page 1 of the pages, 64 KiB each, with the page count) with its size and SHA-256, the reviewed copy (`script_ref`) and whether the script matches `expected_sha256`, argument byte size, each `env` name with its value and a line that secrets belong in `secret_env` (both for a person only: reads by an agent or a token get the `env` names), the `secret_env` references (`path#field`), working directory, `use_sudo`, timeout ([`connectors-linux.md`](connectors-linux.md)) | the argument values and the `secret_env` values; in the script text, values that look like secrets, with the command-line rules of `k8s.job.create` and two changes: `-p` hides its value only for `sshpass`, `mysql*`, `mariadb*`, `mongo*` (`mongosh`, `mongodump`) and a command with the word `login` (`docker login`, `podman login`, `helm registry login`), also glued (`mysql -pVALUE`), so `mkdir -p`, `cp -p`, `ssh -p 22` and `docker run -p 8080:80` stay as they are; and a password glued to `-u` (`curl -uuser:password`) is hidden too (then the SHA-256 is left out too) |
| `sddc.host.validate` | an agent's call | host count; per host: `fqdn`, `username`, `storageType`, `networkPoolId` | the ESXi password and any other spec field |
| `sddc.host.commission` | every call | the same as `sddc.host.validate` | the same |
| `holodeck.router.patch` | every call | HoloRouter version, whether the call only checks (`verify_only`, a 9.1 router), the patch ids and the module file each one edits | nothing secret exists; the op takes no params |
| `secret.handoff.import` | every call | the store target name (the other instance's Vault) and, for a person, the Vault or OpenBao target it points to now (`store`: id, name, host, port, scheme, TLS check; the approved run refuses another one before it uses the handoff; a caller's view leaves `store` out), the sink `{kind, ref}`, `expect_fingerprint`, the reason | the one-time handoff token (`connectors/secret/handoff_preview.py`) |
| `vmware.composite.vm.guest.file.read` | an agent's call | VM, guest path, whether MEHO downloads the bytes (`fetch_content`, `max_inline_bytes`), the guest login's store path (`guest_secret_ref`) | the guest login |

`k8s.secret.delete` is not a credential write (its params are only the
Secret's name and namespace). It is `destructive`, so its preview must carry
a `blast_radius` block: the approver sees the Secret (namespace, name, type,
key names) and every Pod, Deployment, StatefulSet, DaemonSet and CronJob in
the namespace that uses it, never a value. A missing Secret fails the
preview, so nothing waits for approval. See
[`connectors-kubernetes.md`](connectors-kubernetes.md).

Each builder copies the fields it shows by name. It never walks the
whole params, so a new or extra field (a password in an open
`HostCommissionSpec`, say) does not reach the stored request. All nine
read only the params (and the target's version for Holodeck) and make
no network calls. The builders live next to their connectors:
`keycloak/ops_write_preview.py`, `vault/userpass_write_preview.py`,
`kubernetes/ops_write_preview.py`, `sddc_manager/host_commission_preview.py`,
`holodeck/router_patch_preview.py`,
`vmware_rest/composites/_guest_file_read_preview.py` and
`secret/handoff_preview.py`.

**CI keeps it that way.** `tests/cross/test_credential_write_preview_conformance.py`
runs every typed-op registrar. It takes each registered op that
classifies `credential_write` and can wait for approval (`requires_approval`,
or a `safety_level` above `safe`), and fails when the op has no builder.
An op that must stay without a preview goes into
`_NO_PREVIEW_CREDENTIAL_WRITES` in that test, with the reason. The list
is empty today. Two credential writes have no builder and are not in the
sweep: `vmware.composite.vm.guest.env.read` and
`vmware.composite.vm.guest.process.list`. They are `safe`, so no call of
theirs waits for approval by default.

**Credential reads and writes: own approval and a preview.**
`tests/cross/test_credential_ops_own_approval.py` takes each built-in
`credential_read` and `credential_write` operation whose call waits. A read
that returns no secret value runs at once and is not in the sweep. Two
checks:

- The check that grant create and run approval create use
  (`cover_refusal_by_level`) must refuse every cover, so a person approves
  each call. Since release 0.50 a cover may run a fully declared credential
  call up to `dangerous`. The operations that use this today are listed in
  `_COVERED_BY_LEVEL`, each with its reason: `vault.kv.read`,
  `pfsense.config.show`, `pfsense.config.history`, `rke2.node.config.get`,
  `k8s.secret.create` and `keycloak.user.check_login`. A new one fails CI
  until its connector marks it with `declare_per_call_approval` or someone
  lists it with a reason. A listed operation that is refused now fails too,
  so the list stays short.
- It must have a preview builder. The five credential reads that wait
  (`vault.kv.read`, `k8s.secret.read_to_ref`, `pfsense.config.show`,
  `pfsense.config.history`, `rke2.node.config.get`) show a text
  (`register_effect_sentence`) that names the secret, Secret, section,
  revision or file the call reads, never a value.

## Operator overrides and the fresh sign-in check (#4711)

The `safety_level` and `requires_approval` a dispatch sees are the
*effective* values: the classification in code or in the API
description, made stricter by operator overrides
(`operation_policy_override`; see `spec-ingestion.md`, "Operator
overrides of risk level and approval"). `lookup_descriptor` applies the
overrides, so the approval gate, the preview and the parked request all
use the same values. A destructive operation always waits for approval,
whatever the overrides say.

Turning approval off for an operation is the one loosening edit. It
also ends the per-call wait of an operation that a connector marked with
`declare_per_call_approval`. After it, a person in the web console runs a
`caution` operation at once, a `dangerous` operation still waits because of its
risk level, and a standing grant or a run approval still does not cover the
operation. The edit is refused for a destructive operation
(`approval_off_destructive`), for an operation with a caller-address
parameter (`approval_off_caller_address`), and for a change of rights
(`approval_off_rights_change`).
An operation that writes or makes a credential, for example `harbor.robot.create`
or `pfsense.openvpn.user.create`, keeps its approval: the edit does not end its
wait. The edit
needs `platform_admin`, a written reason, and a person. This holds for
every edit that ends approval, also removing an override that required
it (`meho connector remove-override`, `DELETE
/api/v1/connectors/{id}/operation-overrides/{op_id}`), and also when
approval ends only for a tenant's own copy of a built-in operation that
an install-wide override reached. Such an edit, and every edit that
lowers the level in force in any scope it reaches, also needs the
**fresh sign-in check** of the person who changes it
(`operations/op_policy.py:_refuse_without_fresh_sign_in`, which calls
`auth/fresh_sign_in.py:has_fresh_sign_in`). It holds on every door: the
edit of one operation in the console (the session's login), and the run
of an approved `policy.op_edit` or `policy.op_remove_override` (the login
of the person who clicked). A REST or CLI edit waits for approval, and
the check of that ask skips the sign-in (`check_only`). A refusal has the
code `needs_fresh_sign_in`; the approved run keeps that sentence and does
not answer "The policy changed". The check:

* the caller is a human principal (`PrincipalKind.USER`); agents,
  service principals and runners always fail;
* the token's `auth_time` claim (now on `Operator.auth_time`) is at
  most `PER_ACTION_SIGN_IN_MAX_AGE_SECONDS` old (default `300`, from 30
  to 3600; `get_settings()` reads the environment variable, and the same
  value sets the check and the `max_age` in the challenge). This is the
  limit for an action that needs a fresh sign-in each time (#5515). A
  token refresh keeps `auth_time` (RFC 9470 section 6.1), so a
  long-lived refreshed CLI token does not pass; a token without
  `auth_time` fails.

A failed check over REST answers `401` with `WWW-Authenticate: Bearer
error="insufficient_user_authentication", max_age=<N>`
(`fresh_sign_in_challenge`, RFC 9470 section 3). The CLI prints the
message and says to run `meho login` again. The console shows the "Sign
in again" panel. The MCP edit tool never loosens, so this check has no
MCP path. The same limit is asked in more places: when a person removes
a block on their own login (`check_fresh_approval_sign_in`, see
`principal-block.md`), and at the approve (`fresh_sign_in_missing`) of a
person's own change of rights and of a policy edit whose card turns
approval off or lowers the level. An approve of any other request needs
no fresh sign-in. Two edits of
the same operation cannot slip past the check together: edits and
removals of one operation run one at a time, across all scopes, under
a per-operation lock (see `spec-ingestion.md`, "Edits of one operation
run one at a time").

## The plain approval mark

The plain mark is `requires_approval` from the code or the import with no
reason behind it: no credential call, no caller address, no change of
rights, no "approve each call" and no delete sign. `op_policy.has_plain_mark`
says if an operation has it. The delete names are the built-in list
`STANDING_GRANT_DELETE_PATTERNS` in `delete_names.py`.

The plain mark never counts as a level. The call gate does not read it
for an operation that declares its facts: the level in force decides
(`decide_call`, see [policy.md](policy.md), "The decision of a call").
For an open row (an operation that leaves out one of its facts), the
approval flag makes the level at least `dangerous` (`_open_row_floor` in
`operations/call_level.py`).

A step of an approved multi-step run whose operation has only the plain
mark runs under the approval of the whole run when it is on the approval
card (`_only_plain_mark` in `operations/run_step_rules.py`). A step with
another reason to wait keeps its own approval.

## The passkey touch level in Keycloak (#6213)

A later step lets MEHO ask for a passkey touch before a `dangerous` or
`destructive` approval (setting `APPROVAL_PRESENCE_TOUCH`, off by
default). This section is the Keycloak part. It is inert until MEHO
asks for the touch level. The console asks for it when the setting is
`observe` (see "Passkey touch in the console" below).

* **Realm file** (`deploy/charts/meho/charts/keycloak/files/meho-realm.json`):
  the realm attribute `acr.loa.map` maps `meho-touch` to level 3 (level 2
  is `meho-approve`, the approval sign-in level of #6281; a higher level
  also counts where a lower one is asked for). The
  login flow `meho approval touch` is the browser flow of `meho-web`
  only. Its level 1 branch has the steps of Keycloak's own browser
  flow (cookie, company login redirect, password form that also takes
  a passkey, one-time code unless a passkey was used), so the normal
  console login does not change. Its level 3 branch is
  `conditional-level-of-authentication` (level 3, maximum age 0) plus
  `webauthn-authenticator-passwordless`. The passkey step's setting has
  `default.reference.value=hwk` and `default.reference.maxAge=120`;
  without the maximum age Keycloak leaves `amr` empty. `meho-web` has
  the `amr` mapper (`oidc-amr-mapper`).
* **How MEHO asks:** `acr_values=meho-touch` and a `nonce` on the
  console's authorization request. Not `max_age=0`: that asks for the
  password again. The ID token then has `acr=meho-touch`, the same
  `nonce` and a fresh `auth_time`. MEHO must check `acr`, `nonce` and
  `auth_time`, never `amr` alone: `amr` can still name the passkey on a
  plain login shortly after a touch.
* **Running realms:** the chart's realm stage
  (`core/keycloak_flows.py`) does not make a flow whose steps need
  settings, and binds no client to it. A running realm gets the flow
  through `keycloak.authflow.ensure_approval_touch`
  (`connectors/keycloak/ops_authflow_touch.py`, risk level `dangerous`,
  waits for approval). A customer's own Keycloak gets it from
  `meho admin keycloak bootstrap-clients`
  (`cli/internal/cmd/admin/keycloak/touchflow.go`). The three keep the
  same flow; tests compare each with the realm file. The operation and
  the CLI bind the flow only when the realm's passkey policy asks for
  user verification (`webAuthnPolicyPasswordlessUserVerificationRequirement`
  is `required`): otherwise a touch could pass without a PIN or a
  fingerprint. They also turn on the token settings of an `amr` mapper
  that leaves the claim out of the ID token. They do not bind it when
  the realm's browser flow is not `browser` or `browser with passkeys`,
  when `browser with passkeys` has other steps or settings than
  `browser` plus the passkey step, or when `meho-web` has a browser flow
  of its own: level 1 is a copy of the built-in login, so binding would
  drop that login's steps. The operation binds it anyway with
  `replace_custom_login: true`. A client bound to the touch flow
  already stays bound on later runs.
* **Company login:** the realm stage sets the redirect default of the
  company login on the realm's browser flow and on `meho approval
  touch` (`core/company_login.py`), so the console still goes straight
  to the company login when `autoRedirect` is on. The operation
  `keycloak.authflow.ensure_approval_touch` and `meho admin keycloak
  bootstrap-clients` copy that default from the
  realm's browser flow onto the touch flow before they bind `meho-web`,
  so a running realm keeps the redirect before the next upgrade too.
  When the realm's flow no longer has that default, they remove it from
  the touch flow too.
* **Tests:** `tests/test_core_keycloak_realm.py` (the file),
  `tests/test_connectors_keycloak_authflow_touch.py` (the operation),
  `tests/integration/test_core_keycloak_touch_flow.py` (a real
  Keycloak with a software passkey: the touch, the `nonce`, a new touch
  each time, `max_age=0` against `acr_values`, `amr` after a touch and
  without a maximum age).

## Passkey touch: the challenge row and the binding hash (#6214)

A `dangerous` or `destructive` approval can need a passkey touch (Face
ID, Touch ID, Windows Hello or a hardware key). Keycloak checks the
touch. MEHO binds the touch to the request with a hash of what the
request will run. This part ships the row and the hash. Nothing uses
them while the `APPROVAL_PRESENCE_TOUCH` switch is off (the default).

Code: `operations/approval_presence.py`. Table:
`approval_presence_challenge` (migration `0157`).

**The row.** When a person clicks Approve, `start_touch(...)` makes one
row:

| Column | What it holds |
|---|---|
| `tenant_id`, `approver_sub` | The tenant and the person. Only this person, in this tenant, can use the row. |
| `request_ids` | The requests the touch approves, in the order the person saw them (a JSON list). |
| `card_hash` | SHA-256 over the text of the approval card. |
| `server_random` | 32 random bytes (hex), made by MEHO for this row. |
| `binding_hash` | SHA-256 over the binding encoding (below). MEHO sends it to Keycloak as the `nonce`. |
| `match_code` | 6 characters from the binding hash. |
| `created_at`, `expires_at` | `expires_at` = `created_at` + `APPROVAL_PRESENCE_TOUCH_VALID_SECONDS` (default 120, from 30 to 600). |
| `used_at` | When an approve used the row. Set once. |
| `channel` | `web`, `cli_link` or `rest_link`. |
| `session_kind` | What kind of session started the touch. |

Each request must be `pending` and in the person's tenant, or
`start_touch` refuses (`ApprovalNotFoundError`,
`ApprovalRequestAlreadyDecidedError`). Two touches for one request get
different binding hashes, because each row has its own random bytes.

**The card.** `approval_card_text(requests)` builds the card from the
stored request rows at decision time, never from what the caller sent:
for each request the operation (`connector_id`, `op_id`), the target
id, the risk level (`proposed_effect.safety_level`) and the effect
(`proposed_effect`, which holds the parameters as the card shows them).
The text is canonical JSON (sorted keys, no spaces).

**The binding hash.** `compute_binding_hash(...)` is SHA-256 over one
canonical JSON text with: the algorithm name
`sha256/meho-touch-binding-v1`, the tenant id, for each request (in
order) its `id`, `params_hash`, `preview_hash`, `target_hash` and
`release_id`, the `card_hash`, and the `server_random`. A change of the
encoding gets a new algorithm name.

**The match code.** The first 30 bits of the binding hash, as 6
characters of `23456789ABCDEFGHJKLMNPQRSTUVWXYZ` (32 characters, no 0,
1, I or O, so no two look alike). The person sees it in MEHO before the
touch.

**Using the row.** When the person comes back, `use_touch(session,
challenge_id, operator=..., nonce=...)` checks, in this order, and
refuses with `TouchChallengeError` (a `reason` and one plain sentence):

1. `not_found`: no row, or the row of another person or another tenant.
2. `used`: the row was used before.
3. `expired`: the valid time has passed.
4. `nonce_mismatch`: the `nonce` of the touch's ID token is not the
   binding hash of the row.
5. `request_changed`: MEHO builds the card hash and the binding hash
   again from the requests as they are now, with the row's random
   bytes. When any hash differs, or a request is gone: "The request
   changed after you started the passkey touch. Click Approve again to
   see it as it is now."

Then it marks the row used. Two approves can use one row at the same
moment, on two replicas. `use_touch` first takes the transaction-level
advisory lock of the row through `take_approval_lock` in
`approval_queue.py`, the same helper that guards the reuse of a sign-in.
The mark itself is a conditional `UPDATE ... WHERE used_at IS NULL`, so
exactly one approve wins also on a database without the lock. The caller
commits; a rollback leaves the row unused.

**The audit row.** `ApprovalAuth` has two optional fields:
`presence` (`TouchPresence`: `acr`, `amr`, `auth_time` from the touch's
ID token) and `binding` (`TouchBinding`: `algorithm`, `hash`,
`request_ids`, `card_hash`, `challenge_id`; `touch_binding(row)` builds
it). `audit_payload` writes `"presence"` and `"binding"` only when they
are set, so an approve without a touch writes the same block as before.

**Clean-up.** A loop that the app starts (`start_presence_challenge_cleanup`)
first runs one minute after start (`FIRST_RUN_DELAY_SECONDS`), then once a
day. So a deployment that restarts often still cleans the table. Each run
deletes rows that were never used and are older than 14 days. While the
setting is not `off`, the same run deletes the kept failed starts of
requests that no longer wait (see "A touch that could not start" below).
Used rows
stay: the audit row names them by `challenge_id`. The table has no foreign
key to the tenant, so rows of a deleted tenant stay until this clean-up
removes them (used rows stay for good). The rows hold only hashes.

## Passkey touch in the console (`APPROVAL_PRESENCE_TOUCH=observe`, #6215)

With `APPROVAL_PRESENCE_TOUCH=observe`, an approve of a `dangerous` or
`destructive` request in the approval window of the console also runs a
passkey touch. The in-order approve of a change ticket ("Approve step k
and go on") runs no touch in this step: it approves with the sign-in
check only, and its audit row has no `presence_observe`. The sign-in
check decides. The touch is only recorded: a
failed touch never blocks the approval, and the audit row says why it
failed. `safe` and `caution` approvals do not change. With the setting
`off` (the default) nothing changes for anyone. `required` is the next
section. Any other value stops the start. `/ready` shows the value as
`approval_queue.presence_touch`.

With the setting `off`, no touch starts and no touch that started before
is accepted. The card step and the start give the normal approval
window, also for a card that was open before the setting went off. The
way back answers `400`, like an unknown `state`, and approves nothing. A
plain approve records no touch.

Code, all in `ui/routes/approvals/`: `touch.py` (the card, the start and
the routes), `touch_return.py` (the way back, in two steps),
`touch_result.py` (the result page), `touch_attempts.py` (a start that
failed). Also `ui/auth/touch_token.py` (the ID token checks) and
`operations/approval_presence.py` (`touch_applies`, `open_touch`).
Templates: `approvals/_touch.html` (the card),
`approvals/touch_return.html` (the page of the return),
`approvals/touch.html` (the result page).

**What the person sees.**

1. In the approval window, the confirm step says "You will confirm with
   your passkey". Its button opens the touch card.
2. The card shows the request (operation, connector, target, risk
   level, who asked), the 6-character match code and the button "Touch
   to approve". "Who asked" is the person's name, `agent:<name>` for an
   agent, and the login id only when MEHO has no name. For one step of a
   composite operation, "Operation" is the composite operation and
   "Step" the operation of this request. The match code names this request; it is good for
   `APPROVAL_PRESENCE_TOUCH_VALID_SECONDS`. The card says what approving
   does: "Approving runs the operation at once", or, for a request that
   waits for the one who asked (`waits_for_requester`), that the
   operation does not run now. For a secret reveal it runs when the
   requester fetches the value. For a call whose answer has a field only
   the caller gets (`runs_when_called_again`, for example
   `secret.handoff.export`), the card uses the words of the approve
   answer: a hosted agent run that asked and still waits runs it in that
   wait; else it runs once, when the requester sends the call again with
   the approval id. The card after the approve (`_run_state.html`) says
   the same two ways.
3. The button sends the browser to Keycloak. The person touches the
   passkey and comes back to the result page. A person with a MEHO
   passkey touches it right on the card instead (see "Passkey touch right
   on the approvals page" below).
4. A person with no passkey reads one sentence on the card that says
   where to add one (the account page of Keycloak, and the MEHO account
   page `/ui/account` for the touch right on the card), and uses
   "Approve without a passkey". That button is the normal approve.

**Routes.** The touch routes need the `operator` role
(`require_ui_operator`), and so does the return from Keycloak. A
`read_only` session gets `403` before MEHO reads the request, makes a
challenge or saves a decision. No login group gives a `read_only` person
the right to approve, so nobody who can approve is refused.

| Route | What it does |
| --- | --- |
| `POST /ui/approvals/{id}/touch` (from the approval window) | Session, role and CSRF checked like every console POST that changes something (`ui/csrf.py`). Takes the typed `reason` from the form body. Makes the touch challenge (`start_touch`, channel `web`) and renders the card. A person who cannot approve the request now (may not approve, sign-in too old, request decided, not one of the two levels, setting off) gets the normal approval window and no challenge. |
| `GET /ui/approvals/{id}/touch` | The result page: the status of the request as stored, and one sentence about the touch from the audit row of the approve. It says "your" touch and "your" sign-in only to the person who approved (`reviewed_by`); another person of the tenant reads neutral words. It takes nothing from the address, so a changed query value changes nothing. A request with no recorded touch shows only its status. Makes no challenge. |
| `POST /ui/approvals/{id}/touch/start` | Session, role and CSRF checked like every console POST that changes something (`ui/csrf.py`). Takes the `challenge_id` and the `reason` of the card from the form body. Sends the browser to Keycloak with the console client: `acr_values=meho-touch`, `nonce` = the binding hash, PKCE. It does not send `max_age=0` (that asks for the password again). A challenge that can no longer be used gets a new card with a new match code. A start that fails is kept on the server (see "A touch that could not start"). |
| `GET /ui/auth/callback` | The return from Keycloak. It is the one return address the console client has in Keycloak, so the login and the touch share it. The server-side flow of the `state` says which one it is (`PendingFlow.touch`); a touch goes to `handle_touch_callback`. It checks the touch and saves no decision. |
| `GET /ui/approvals/{id}/touch/finish?state=...` | The step that saves the decision (`finish_touch`), for the console session that started the touch. |

**The way back has two steps.** The session cookie of the console is
`SameSite=Strict`. A browser leaves it out on the request that Keycloak
sends it to. So that request cannot prove which console session the
browser has now, and it must not save a decision.

**Step 1, the return** (`handle_touch_callback`), in this order:

1. Take the flow of the `state` and check the browser cookie of the
   flow, as the login does. A failure is a `400`.
2. Find the console session that started the touch. The flow keeps its
   id. An ended session goes to the login. A return that still carries
   the cookie of another console session is a `403`.
3. Check the role of that session. A session that is `read_only` now
   is a `403`. MEHO returns `403` before it swaps the touch code for
   tokens, and it approves nothing.
4. Swap the code for tokens and keep only the ID token. The other
   tokens are dropped. The return never makes or replaces a console
   session and stores no token.
5. Check the ID token: the signature against the realm keys, the
   issuer, the audience (the console client) and the end time
   (`read_touch_id_token`). Then, each with its own reason
   (`check_touch_claims`): `sub` is the console person; `nonce` is the
   binding hash; `auth_time` is not before the challenge was made;
   `acr` is `meho-touch`; `amr` has `hwk`. The level, the `nonce` and
   the time decide; `amr` alone never does. The times are compared in
   whole seconds, as the token carries them, with no leeway: a sign-in
   in an earlier second than the challenge is
   `auth_time_before_challenge`.
6. Keep the flow again, now with the result of the touch (`ok` or the
   reason), on the server. The limit on waiting sign-in flows
   (`MAX_PENDING_FLOWS`) holds here too: at the limit, the oldest flow
   goes. Nothing is approved, and the challenge is not marked used.
7. Answer with a small page (`approvals/touch_return.html`) that makes
   the browser load step 2 by itself. A redirect would not do: the
   browser would still count the next request as one that Keycloak
   started, and leave the session cookie out again.

**Step 2, the decision** (`finish_touch`). This request is one of the
console itself, so it carries the session cookie. With no session, the
console sends the browser to the login, as on every page, and nothing is
saved. Else, in this order:

1. Check the role of the session of this request. A `read_only`
   session is a `403`.
2. Take the checked flow of the `state` and check the browser cookie of
   the flow. An unknown or ended `state`, a flow that step 1 has not
   checked, or a flow of another request is a `400`. The flow can be
   taken once.
3. Compare the session of this request with the session that started
   the touch. Another session is a `403`: nothing is saved and nothing
   is approved, under any name.
4. Approve with the sign-in check of today (`_commit_decision`). In the
   same transaction, a good touch marks its challenge used (`use_touch`:
   unused, not ended, the request unchanged). When the approve is
   refused, the transaction rolls back and the challenge stays unused.
5. Approved: send the browser to the result page. Not approved: show
   the result page at once, with the status of the request and the
   reason. The page has the HTTP status of the refusal (`401`, `403` or
   `409`), so the audit keeps a refused approve as a refusal, also with
   `AUDIT_WRAPPER_ROWS_RETIRED=true`.

**What is recorded.** The `approval_auth` block of the
`approval.decision` audit row gets
`presence_observe: {"result": ..., "challenge_id": ...}`. `result` is
`ok` or one reason:

| Reason | Meaning |
| --- | --- |
| `keycloak_refused` | Keycloak sent an error instead of a code. |
| `code_exchange_failed`, `keycloak_unreachable` | The code could not be swapped for tokens. |
| `token_not_readable` | The answer to the token request is not a token answer: for example an HTML page with status `200`, or a JSON object with a field of the wrong type (`_TokenAnswer` in `touch_token.py` is the one shape MEHO accepts). |
| `id_token_missing`, `id_token_invalid`, `keys_unavailable` | No ID token, a token that fails the signature or standard checks, or the realm keys could not be loaded or read. |
| `other_person`, `nonce_mismatch`, `auth_time_before_challenge`, `acr_not_touch_level`, `amr_without_passkey` | One claim check failed. |
| `not_found`, `used`, `expired`, `request_changed` | The challenge row could not be used. |
| `not_started_keycloak_unavailable`, `not_started_not_configured` | The touch could not start, and the person approved without a passkey. |
| `not_started_counter_unavailable` | MEHO could not count the start of the touch for the person (the counter store could not be reached), so it started no touch. The person approved without a passkey. |
| `not_started_rate_limited` | The person was over the limit on started touches, so MEHO started no touch. The person approved without a passkey. The refusal has its own `approval.rate_limited` row. |

The `presence` and `binding` fields stay empty in `observe`: they mean
that a touch decided, and here the sign-in decided.

**A touch that could not start.** When MEHO cannot build the request to
Keycloak (Keycloak does not answer, its answer cannot be read, or the
console has no login client), the card comes back with one sentence and
the person can use "Approve without a passkey". MEHO keeps the failed
start in the database, for the console session and the request
(`touch_attempts.py`, table `approval_presence_failed_start`, migration
`0207`). So a restart of MEHO does not lose it, and every replica reads
the same one. The audit row of that approve then gets `presence_observe`
with a `not_started_...` reason and the id of the challenge. So the audit
tells an outage from a person who chose to approve without the touch. An
approve with no `presence_observe` is one of two, each with no failed
start in the same console session: "Approve without a passkey", or an
in-order approve of a change ticket. The in-order approve runs no touch
of its own, but it names a failed start of its step from the approval
window. A start that works drops the failed one.

A touch that MEHO did not start because of the limit on started touches
is kept the same way, with a reason of its own
(`not_started_counter_unavailable` or `not_started_rate_limited`, see
"Limits on approval steps per person").

The row of a failed start:

| Column | What it holds |
|---|---|
| `tenant_id`, `request_id` | The tenant and the approval request. |
| `session_mark` | A keyed hash (HMAC-SHA256 with `UI_SESSION_ENCRYPTION_KEY`) of the console session id. The id itself is the value of the session cookie, so MEHO does not store it here. |
| `challenge_id` | The touch challenge that could not start. Empty when there was none. |
| `reason` | `not_started_keycloak_unavailable`, `not_started_not_configured`, `not_started_counter_unavailable` or `not_started_rate_limited` (migration `0210` added the last two). A CHECK of the table refuses any other text. |
| `created_at` | When the start failed. |

The row holds no token, no code of the sign-in and no cookie. A new
failed start of the same console session and request replaces the old
row. The row goes in one of three ways:

- A later start of the same session and request works.
- An approve in the console commits: in the approval window, or in the
  in-order run of a change ticket. The approve reads the row of its own
  session and deletes every failed start of the request, in the same
  transaction. A refused approve rolls back and keeps the rows.
- The daily clean-up of the touch rows (`delete_unused_challenges`)
  deletes the failed starts of every request that no longer waits:
  approved over another way, rejected, withdrawn, ended, or gone. A
  request waits while its status is `pending` and its deadline has not
  passed. This is the rule of the approve path, which refuses a request
  past its deadline also while the status still says `pending` (for
  example with `APPROVAL_EXPIRY_ENABLED=false`).

A failed start and an approve of one request take turns. Keeping a
failed start, dropping it and the approve's read-and-delete each first
take the row lock of the approval request (`SELECT ... FOR UPDATE`, the
lock an approve takes). So with two tabs of one console session, or on
two replicas, an approve never deletes a failed start that was kept
after its own read: that failed start waits until the approve has
committed.

With the setting `off`, MEHO writes and reads no failed start, and the
clean-up does not touch the table. A row from before stays until the
setting is on again and the clean-up runs.

Tests: `tests/test_ui_approvals_touch.py` (a fake Keycloak that signs
ID tokens). `tests/test_ui_approvals_in_order.py` pins that the in-order
approve runs no touch. `tests/test_ui_approvals_touch_failed_start.py`
covers the kept failed start: after a restart, on the in-order approve,
what the row holds, and when it goes.
`tests/integration/test_approval_touch_failed_start_lock_pg.py` checks on
PostgreSQL that a failed start and an approve take turns.
`tests/integration/test_migration_0207_approval_presence_failed_start_pg.py`
runs the migration forward and back on PostgreSQL with rows.
`tests/integration/test_migration_0210_touch_limit_not_started_reasons_pg.py`
does the same for the two reasons of the limit on started touches.

## Passkey touch right on the approvals page

A person who added a passkey on the MEHO account page (`/ui/account`)
approves with it right on the touch card: the browser asks for Touch ID,
Face ID, Windows Hello or a security key on the same page, and the
approval window shows the outcome in place. There is no trip to
Keycloak, and the person stays in the approvals list. It works with
`observe` and with `required`.

Code: `ui/routes/approvals/passkey_touch.py` (the two routes),
`ui/static/src/app/approval-passkey-touch.js` (the button), and
`auth/webauthn_service.py` (`begin_assertion`, `verify_assertion`).

**What the card shows.**

* The person has a MEHO passkey in this tenant: "Touch to approve" asks
  the browser for it. The way through Keycloak shows only when the
  browser cannot ask for a passkey ("Use the sign-in page"). The script
  checks this when it loads too, so the card of a command-line link shows
  that way at once.
* The person has none: the card is as before, with the way through
  Keycloak, and a link to `/ui/account` to add a MEHO passkey.
* MEHO cannot tell (the database lookup of the person's passkeys failed):
  the card comes back with status `503`, one sentence and the header
  `Meho-Approval-Step-Refused`. It offers no way to approve: no touch
  here, no sign-in page, no "Approve without a passkey". A failed lookup
  never counts as "no passkey", so the card never switches to another
  way without the person seeing it. This holds with `observe` and
  `required`, and also for the card a refused touch sends back.

**Routes.** Both need the `operator` role and the CSRF token, and refuse a
login that is not a person (an agent, a service, the robot login of test
mode) with `403`. They are not in the OpenAPI document.

| Route | What it does |
| --- | --- |
| `POST /ui/approvals/{id}/passkey/begin` | Form field `challenge_id`: the touch challenge of the card. Answers the options for `navigator.credentials.get()` as JSON: user verification required, only the person's passkeys in this tenant. Counts as a touch start for the person, as on the way through Keycloak. `409` when the card's challenge is not this person's, names another request, was used or ended; `400` when the person has no passkey; `503` when `BACKPLANE_URL` cannot carry passkeys. |
| `POST /ui/approvals/{id}/passkey/finish` | Form fields `challenge_id`, `credential` (the browser's answer as JSON) and `reason`. Checks the touch and approves. The answer is the outcome card, swapped into the approval window. |

**What binds the touch to the card.** The passkey challenge carries a
hash (`passkey_binding`, `sha256/meho-passkey-approve-v1`) of the touch
challenge id, the request id, the tenant, the person, and the binding hash
and card hash of the touch challenge. A touch for one card does not count
for another request, person or tenant. The passkey challenge works once,
also after a failed answer, and ends after five minutes. The approve then
marks the touch challenge used in its own transaction (`use_touch`), which
refuses it when the request changed after the card was shown.

**Every failure approves nothing**, also with `observe`: no user
verification, a bad signature, a counter that did not go up, a used or
old challenge, a touch for another request, another person's or another
tenant's passkey, a removed passkey, a changed request. The touch card
comes back with one sentence and a new match code, with status `400`
(MEHO did not accept the answer), `409` (the challenge or the request
changed) or `503`, and the header `Meho-Passkey-Touch-Refused`, so the
script swaps it in.

**The audit row** of the approve names the touch: `touch_method`
`webauthn` and `passkey_id`, MEHO's id of the passkey (never the
credential id of the device). With `required` they are in the `presence`
block of a `passkey_touch` approve, next to the `binding` block. With
`observe` they are in `presence_observe`, with `result` `ok`.

## Passkey touch required (`APPROVAL_PRESENCE_TOUCH=required`, #6216)

With `APPROVAL_PRESENCE_TOUCH=required`, a `dangerous` or `destructive`
request is approved only with a good passkey touch that names it. A
request with no stored level, or one MEHO does not know, counts as
`destructive`. `safe` and `caution` approvals, and every reject, keep
today's check.

- **One check for every channel.** `approve_request` asks
  `touch_missing` (`operations/approval_queue.py`). The proof must be a
  passkey touch: method `passkey_touch`, the `presence` Keycloak gave,
  and a `binding` whose `request_ids` hold this request. No proof, a
  sign-in only, or a touch for another request raises
  `ApprovalTouchRequiredError`. Nothing is stored. The robot login of
  test mode cannot touch, so it is refused too.
- **Console.** The touch card works as with `observe`, with two changes:
  it has no "Approve without a passkey" button, and it says that a
  cancel on the sign-in page approves nothing. The step that saves the
  decision (`finish_touch`) records the touch as the proof: method
  `passkey_touch`, `presence` (`acr`, `amr`, `auth_time` of the ID token)
  and `binding` (the binding hash, the request ids, the card hash and the
  challenge id). A failed touch, or one that took longer than
  `APPROVAL_PRESENCE_TOUCH_VALID_SECONDS`, approves nothing: the result
  page answers `401` and names the reason, and the person clicks Approve
  again for a new match code. The plain approve route answers with the
  banner "This approval needs your passkey." The in-order list stops at
  such a step with one sentence; the steps before it stay approved and
  the steps after it stay pending.
- **REST.** `/approve` and `/decide` with `approved` answer `401` with
  `WWW-Authenticate: Bearer error="insufficient_user_authentication",
  acr_values="meho-touch", max_age=0` and the body
  `{"detail": {"detail": "touch_required", "message": ..., "touch_url":
  "/ui/approvals/{id}/touch"}}`. The approval sign-in is still checked
  first. There is no other REST way to approve these two levels. The
  command line hands over to a touch link (next section).
- **Clock.** The ID token's `auth_time` may be up to
  `TOUCH_CLOCK_LEEWAY_SECONDS` (1 second, `ui/auth/touch_token.py`)
  before the challenge was made, so a Keycloak clock a little behind
  MEHO does not fail a good touch.
- **Run approvals.** A run approval list with a `dangerous` entry needs
  the touch too, bound to the run approval id and its ordered entry list
  (#6220): see [run-approvals.md](run-approvals.md#a-list-with-a-dangerous-entry-needs-a-passkey-touch).
- **Not yet in this step.** The 24-hour wait for a new passkey (#6219).
  Rights changes, standing grants and the command line (#6217) follow
  below.

Tests: `tests/test_approval_touch_required.py` (console),
`tests/test_api_v1_approvals_touch_required.py` (REST and the service
check), and one case in `tests/test_ui_approvals_in_order.py`.

### Changes of rights need the touch at every risk level (#6220)

With `APPROVAL_PRESENCE_TOUCH=required`, a request with the rights-change
mark (`is_rights_change`) needs the passkey touch also when it is `safe`
or `caution`. `touch_needed` (`operations/approval_queue.py`) is the one
rule: a `dangerous` or `destructive` request, or a change of rights.
`touch_missing` asks it, and `touch_applies`
(`operations/approval_presence.py`) asks it too, so the console sends such
a request to the touch card. The rule that only an admin approves a change
of rights, with a click in the web console, stays: an operator's good
touch approves nothing, and REST still answers 403 for a change of rights.
With `off` and `observe` a low-level change of rights shows no touch card
and needs no touch, as before.

Tests: `tests/test_rights_change_touch_required.py` (the service check and
REST) and `tests/test_ui_rights_change_touch.py` (console).

### Standing grants need the touch too (#6220)

A standing grant is a person's approval given in advance, so with
`required` creating, raising (elevate) or revoking a service grant or an
agent grant needs a passkey touch. Only the console's Permission grants
page (`/ui/grants`) makes it; REST answers `401` `touch_required` with
`touch_url` `/ui/grants`, and the MCP tools refuse. See
`docs/codebase/service-principal-grants.md` and
`docs/codebase/agent-permission-grants.md` for each surface, and
`operations/grant_touch.py` for the binding: the touch challenge (the
same table, with no request ids) binds a hash of the grant change as the
card shows it (kind, principal, operation, target, expiry, reason or
verdict; the grant id for a revoke). A changed grant change after the
touch is refused (`grant_changed`). The audit row of the change carries
the touch in `grant_touch` (`method` `passkey_touch`, `presence`,
`binding`).

## The command line hands over to a touch link (#6217)

`POST /api/v1/approvals/{id}/touch-link` gives a person the console link
of a passkey touch: `{touch_url, match_code, expires_in_seconds}`. It
makes the challenge row (channel `cli_link`, session kind `cli`), so the
code on the command line is the code the console shows. No passkey
prompt starts and nothing is approved. Only a person gets a link
(`403` for an agent or service login, a Reader, or a person the approve
rule refuses: `may_not_approve`). A request of another tenant, or no
request, is `404`. A request that no longer waits is `409`
`approval_request_already_<status>`, and one whose deadline has passed
is `409` `approval_request_expired`, also before the expiry job has run.
A `safe` or `caution` request, or a setting other than `required`, is
`409` `touch_not_required`. Each new link counts as a started passkey
touch for the person in the tenant (`APPROVAL_TOUCH_START_LIMIT`, see
the limits below): over the limit the answer is `429` with
`Retry-After`, and when MEHO cannot count it is `503`. In both cases no
row is made. The call has its own audit row (`approval.touch_link`).

`touch_url` is `/ui/approvals/{id}/touch?challenge=<id>`
(`touch_link_page` in `operations/approval_presence.py`). That console
page shows the touch card of the challenge, open on a whole page, with a
field for the reason, to the person who made the link only, while the
challenge can be used (`open_touch`). Any other case, and the switch
`off`, shows the result page. From the card the touch runs as in the
console.

`meho approvals approve` (`cli/internal/cmd/approvals/touch_link.go`)
asks for the link before it opens the approval sign-in, for every
request that is not `safe` or `caution`. `touch_not_required`, or a 404
or 405 of an older MEHO without the route, keeps the sign-in. A `401`
`touch_required` from `/decide` also hands over, and the CLI never signs
in again for it. The CLI prints the card, the match code, the link and
a QR code (`github.com/skip2/go-qrcode`), opens the browser when it
can, and reads the request every 3 seconds until it is decided or the
link has ended plus 60 seconds. That deadline also stops a read that
hangs; when the last read did not work, the CLI says it does not know how
the request ended and exits non-zero. `--no-wait` (one id) prints the
link and exits; `--no-wait` with several ids, with `--in-order` or with
`--wait` stops before any call. With several ids and `--in-order` each
such request gets its own link. With several ids, a request that was
rejected, expired or whose link ended is `not_approved`, and the run
exits non-zero after the summary. A link that is not a console page
(`/ui/...`) on the same server, also after `..` steps, with no match
code, or with no lifetime or one over a day, stops the command, as does
every other refusal.

Tests: `tests/test_api_v1_approvals_touch_link.py` (the route),
`tests/test_ui_approvals_touch_link.py` (the console page) and
`cli/internal/cmd/approvals/touch_link_test.go`.

## Limits on approval steps per person (#6218)

MEHO counts two kinds of approval steps for each person in each tenant.
A step over its limit changes nothing and gets one plain sentence:
"Too many approval steps in a short time. Wait a minute."

| What is counted | Setting | Default | Window |
|---|---|---|---|
| Started passkey touches (`POST /ui/approvals/{id}/touch/start`) and touch links (`POST /api/v1/approvals/{id}/touch-link`) | `APPROVAL_TOUCH_START_LIMIT` (chart `config.approvalTouchStartLimit`) | 10 | `APPROVAL_TOUCH_WINDOW_SECONDS`, default 60 (from 10 to 3600) |
| Decision calls: approve, reject and decide over REST; Approve, Deny and "Approve group in order" in the console | `APPROVAL_DECIDE_LIMIT` (chart `config.approvalDecideLimit`) | 60 | 60 seconds, fixed |

A started touch sends a prompt to the person's phone or laptop. The
touch limit keeps that to a few prompts at a time.

**When the limits count.** On every install. No other setting turns them
on or off.

- The decision limit counts whatever `APPROVAL_PRESENCE_TOUCH` says, also
  with its default (`off`).
- The touch limit counts wherever a touch starts. The start route sends a
  browser to Keycloak only while `APPROVAL_PRESENCE_TOUCH` is not `off`,
  so the limit has no check of that setting of its own.
- A limit of `0` turns that one limit off.
- A value that is no whole number, also an empty one, stops the start of
  MEHO with a message that names the setting.

**Who shares a counter.** Nobody. A counter belongs to one kind of step,
one tenant and one person. Two people never share one, and a person with
the same id in two tenants has one in each. Touch starts and decision
calls are counted apart. The three REST routes and the console clicks of
one person use the same decision counter.

**What counts as a decision call.** Every call of a signed-in person on a
decision route, whatever its answer: also a call for an unknown request, a
call with a bad body, and a call that is refused for another reason. In
the console that includes a click with a reason that is too long, and a
start of "Approve group in order" with a ticket id that MEHO refuses. A
call without a login, and a call of an agent or a service (refused
before), is not counted. One click on "Approve group in order" counts
once, however many steps it approves. The step that saves the decision
after a passkey touch is not counted again: its touch start was.

**The count comes first.** The limit is checked before the request is
looked up and before the body is read. A person over the limit gets the
429 whatever the call holds:

- Over REST, also for a body that is not JSON. FastAPI reads the body of
  a request before it runs the checks of a route, so the three decision
  routes use a route class of their own (`CountedFirstRoute`). It runs the
  checks that say who the caller is, counts the call, and only then lets
  FastAPI read the body.
- In the console, also for a form that MEHO would refuse, and for an id
  that names no request of the tenant. The three decision routes (Approve,
  Deny, the in-order run) use a route class of their own
  (`CountedClickRoute`). It runs after the CSRF check, checks the
  session, counts the click, and only then lets FastAPI read the form. For
  an id that names no request, and for a ticket id that MEHO refuses, the
  answer is a small window with the same sentence, and not a 404 or 422.

**What counts as a started touch.** A start that is ready to send the
browser to Keycloak. A start that sends no prompt uses up no touch: a
card whose challenge has ended (the person gets a new card with a new
match code), and a start for which MEHO cannot build the request to
Keycloak.

**A refused touch stores no pending sign-in.** The start first builds the
redirect to Keycloak (`prepare_authorization_request`), then counts the
touch, and stores the pending sign-in only when the count allows the
touch. The store of pending sign-ins has a size limit and drops its
oldest entry when it is full. A refused start adds nothing to it, so it
never pushes out a sign-in of another person.

**A touch start over the limit is kept as a touch that did not start.**
MEHO keeps it for the console session and the request, with the reason
`not_started_rate_limited` (table `approval_presence_failed_start`, see
"A touch that could not start"). With `observe`, the audit row of a later
approve without a passkey then says that a touch was tried and that the
limit was the cause. The result page says "MEHO did not start the passkey
touch: too many passkey touches were started in a short time." The
refusal itself still writes its own `approval.rate_limited` row. A start
that works later drops the kept one.

**The answer over a limit.**

| Where | Answer |
|---|---|
| REST `approve`, `reject`, `decide` | `429` with `{"detail": "Too many approval steps in a short time. Wait a minute."}` and a `Retry-After` header (seconds until the window ends). The body is not read, and the request stays pending. |
| Console (Approve, Deny, the in-order run, the touch start) | The window of the step with the sentence, HTTP `429`, a `Retry-After` header and the header `Meho-Approval-Step-Refused: 1`. Nothing is decided and no touch starts. |

**The window keeps what the person typed.** A second try sends the same
fields as the first:

- Approve and Deny: the approval window, with the typed reason in the
  reason field.
- The in-order run: the list, with the typed reason. When the click was
  the yes to a dangerous or destructive step, the window asks about that
  step again, and its form holds the same yes and the same reason.
  The list is read again for this answer. So MEHO first compares it with
  the steps the refused click listed. When a pending step joined the
  change ticket in the meantime, the window marks it as new, keeps no
  yes, and offers a fresh Start, as the run does for a new step. A second
  try then approves no step the person did not see.
- The touch start: the same touch card, with the same match code. Both
  of its forms ("Touch to approve" and "Approve without a passkey") hold
  the typed reason.
- A small window without a form (an unknown id, a refused ticket id)
  shows the typed reason as text.

**A plain form post gets a page.** A form post without htmx replaces the
whole page, and no script opens a window there. Its answer is a full page
(`approvals/step_refused.html`) with the sentence, the typed reason and a
link back to the approvals, with the same status and headers.

htmx does not put a 4xx or 5xx answer into the page by itself. The console
script `static/src/app/approval-step-refused.js` listens for
`htmx:beforeSwap` and turns the swap on for a 429 or 503 HTML answer with
the `Meho-Approval-Step-Refused` header. So the person sees the sentence
in the approval window, as for every other refusal of an approve. Every
console page loads the script (`_head_assets.html`).

**The audit row.** Every refused call writes one audit row:
`method='APPROVAL'`, `path='approval.rate_limited'`, status `429`, class
`policy_decision`, in the person's name. Its payload holds `kind`
(`touch_start` or `decision`), `limit`, `window_seconds`,
`retry_after_seconds` and `result_status: rate_limited`. The row carries
the session id of the request (`resolve_audit_session_id`, the resolver
the other audit writers use). So a refused call of the command line, which
sends `Meho-Session-Id`, is in the replay of that login session. Each
refused call is also counted in the metric
`approval_rate_limited_total{kind=...}` and logged as
`approval_rate_limited`.

**When the audit row cannot be written.** The step stays refused: nothing
is decided and no touch starts. The answer is HTTP `500` with
`audit_write_failed`, the answer of every failed audit write, over REST
and in the console. MEHO never answers 429 for a refusal that has no
audit row. The failure is logged (`approval_rate_limited_audit_failed`).

**The counter.** A fixed window on the shared Valkey, the same store and
the same `INCR` + `EXPIRE` transaction as the announce limit
(`broadcast/rate_limit.py`, `docs/codebase/rate-limiting.md`). The key is
`meho:ratelimit:approval:<kind>:<tenant id>:<hash of the person's id>:<window number>`.
It holds a hash of the person's id, never the id itself. A new window
starts at zero, and the old key ends by itself.

**When Valkey cannot be reached.** Both cases are logged as
`approval_rate_limit_unavailable`.

- A touch **does not start**. The touch card comes back with "MEHO
  could not count this passkey touch, so it did not start. Try again in a
  moment.", HTTP `503` and the `Meho-Approval-Step-Refused` header. No
  prompt goes out that MEHO could not count. With `observe`, the person
  can still approve with the sign-in check. MEHO keeps this start with
  the reason `not_started_counter_unavailable`. So the audit row of that
  approve says that a touch was tried and that the counter store was the
  cause, and the result page says "MEHO could not count the passkey
  touch, so it did not start it."
- A decision call **goes on**, without a count. The reason: an approval
  must stay possible while the counter store is away. The limit only
  slows a person down. It is not what decides who may approve: the
  approve keeps every check of its own (the right to approve, the
  sign-in, the state of the request). A refused approve would stop every
  change that waits for a person, for as long as Valkey is away. The call
  waits for the short timeout of the Valkey client first (3 seconds to
  connect, 5 seconds to answer).

Code: `operations/approval_rate_limit.py` (`count_touch_start`,
`count_decision`), `api/v1/_approval_step_limit.py` (the REST route class
and its check), `ui/routes/approvals/step_limit.py` (the console: the
route class, the refusal answers), `ui/auth/flow.py`
(`prepare_authorization_request`),
`ui/static/src/app/approval-step-refused.js` (the console script).

Tests: `tests/test_approval_rate_limit.py` (under, at and over each
limit; two people; two tenants; a new window; one audit row for every
refusal, with the session id; an audit row that cannot be written; Valkey
down; the passkey setting off and on; a setting that is no whole number;
the three REST routes, also with a body that is not JSON),
`tests/test_ui_approvals_step_limit.py` (Approve, Deny, the in-order run
and the touch start in the console, with the passkey setting off and on;
an unknown id; a reason that is too long; a refused ticket id; the typed
fields in the refused window; a plain form post; the store of pending
sign-ins; a challenge that ended; the console script), and
`tests/test_chart_dispatch_limits.py` (the two chart values). The tests
set the clock of the counter (`approval_rate_limit._now`), so a test
never runs across the end of a window.

## Catalog `safety_level` on every envelope (#1855)

The per-op preview hook is opt-in, so before #1855 a parked op with no
registered builder carried only `{op_id, connector_id, target_id}` — a
reviewer could not tell a `dangerous` op (e.g. `keycloak.realm.create`)
from a `caution` op (e.g. `k8s.namespace.create`) on the row alone.

`dispatcher._build_proposed_effect` now stamps the catalog
`descriptor.safety_level` onto **every** parked op's `proposed_effect`,
alongside `op_class` / `preview` (and `permission_preflight` when that
hook fired). The value (`safe` / `caution` / `dangerous` /
`destructive`) is read
straight off the operation descriptor — op-identity metadata, never
recomputed — so the severity on the durable row is exactly what the
catalog declares.

It is layered at the **dispatcher seam**, not inside the per-op
`build_proposed_effect` builder, so it rides three bases uniformly: the
built `{op_class, preview}` envelope, the identifier-only default for
no-builder / declined ops, and the `preview_unavailable` fail-soft
marker. The `op_class` / `preview` / marker envelope built by
`build_proposed_effect` itself is unchanged; `safety_level` is added on
top. The only path that does **not** carry it is the bare identifier
default the caller stores when `_build_proposed_effect` returns `None`
(connector-resolution / hook fault) — that degraded path is unchanged.

**Category, labels and classification rule.** A new request carries no
`category`, `labels` or `classification_rule`: no call reads the stored
classification. A request that an older release stored with these keys
keeps them. The console modal shows them for such a request
(`data-testid="approval-classification"`).

## Destructive tier: preview-hash binding + mandatory blast-radius (#3197)

The `destructive` safety tier (the fourth `safety_level`, #3196 —
`safe < caution < dangerous < destructive`) adds two fail-closed
requirements on top of the standard park, both landing at the dispatcher
seam. They implement requirements 2 and 3 of
[`docs/decisions/governed-delete-operations.md`](../decisions/governed-delete-operations.md).
Neither applies to any lower tier; a `safe` / `caution` / `dangerous` op
parks exactly as before.

**Requirement 2 — preview-result-hash binding.** `preview_operation`
(`operations/_request_preview.py::preview_dispatch`) now emits a
`preview_hash` on its `status="ok"` envelope:
`compute_preview_hash` takes a stable SHA-256 over the canonicalised
*resolved request* projection (`connector_id` / `op_id` / `method` /
`resolved_path` / `query` / `redacted_body`) — the literal would-be
request, the same canonicalisation discipline as `compute_params_hash`.
The hash also names the caller's tenant, the target and the request
headers, none of which goes into the answer: a keyed digest of the
target's `id` and `tenant_id` plus every connection setting in
`TARGET_HASH_FIELDS` (`product`, `host`, `port`, per-call `fqdn`,
`secret_ref`, `secret_field_map`, `auth_model`, `vpn_required`, the TLS
settings and `extras`), and a keyed digest of the header params. Both are
keyed because `extras` or a header may carry a secret: a plain hash would
let anyone who sees `preview_hash` test a guess. So a preview made in another tenant, on another target, or with
other header values does not match the call (`preview_hash_mismatch`). A
call without a target still names the caller's tenant; no headers binds
an empty value. A request that waited for approval across this change
refuses to run (`preview_changed_since_approval`) and must be made again.
An agent/operator previews the destructive op, then presents that hash on
the subsequent `call_operation` (top-level `preview_hash` arg on
`CallOperationBody` / the MCP tool schema, a MEHO dispatch control like
`work_ref` — never a connector op param, so it stays out of `params_hash`
and the op's `parameter_schema`).

When such an op reaches `needs-approval`, `_handle_needs_approval` calls
`_destructive_binding_refusal` **before** it writes any row:

- no `preview_hash` presented → `denied` / `preview_binding_required`;
- the dispatcher **recomputes** the authoritative hash by resolving the
  same preview server-side (`preview_dispatch` — read-only, no egress) and
  comparing. A non-resolvable preview → `preview_binding_required`; a
  mismatch (params swapped between preview and call, or a forged/stale
  hash) → `preview_hash_mismatch`.

**Every refusal is recorded (#4647).** A `destructive` call that is
refused before it can wait for approval, with `preview_binding_required`,
`preview_hash_mismatch` or `blast_radius_required`, writes one `denied`
audit row on the op's own path through `dispatcher._audit_denied_and_return`,
the same writer a policy denial and the #3542 preflight refusal use:
`event_class=policy_decision`, synthetic status 403,
`payload.result_status=denied`, and the refusal code under
`payload.error.error_code`. No approval row is written and nothing reaches
the vendor. A refused `destructive` step inside a multi-step operation
(`composite.enforce_subop_policy`) writes the same row on the step's path,
linked to the parent operation's audit id in `parent_audit_id`. The parent
operation gets its own `denied` execution row from the dispatcher when the
handler returns the refusal (#4275).

Two system faults in `_handle_needs_approval` leave different traces:

- A missing or malformed approval encryption key
  (`ApprovalHandoffKeyError`) returns a `denied` result whose message names
  the key setting. It writes the same `denied` audit row as the refusals
  above, through `dispatcher._audit_denied_and_return`, with the keyed
  audit hash of the params and no param value. A step of a multi-step
  operation that is refused for the same reason
  (`composite.enforce_subop_policy`) writes its own `denied` row on the
  step's path too, linked to the parent operation's audit id.
- A failure while saving the approval request writes no audit row. It is
  logged as `approval_queue_create_failed` (with the op id and the
  operator) and returns a `denied` result.

The verified hash is persisted on `ApprovalRequest.preview_hash` (nullable
`Text`, migration `0086`) — **distinct** from `params_hash` (that hashes
the request *params*; this hashes the *preview result* the approver was
shown). At approve time `_load_pending_for_approval` re-verifies it
(`_check_destructive_preview_binding`): a `destructive` row
(`proposed_effect.safety_level == "destructive"`) with no `preview_hash`
raises `PreviewBindingMissingError` → HTTP 422 on every approve surface
(REST `/approve`, `/decide`, the console). This extends the existing
`params_hash` swap-defence to the preview binding. The resume path
(`dispatch(..., _approved=True)`) does not ask for the approval again. It
checks the risk level again: a raise to `destructive` refuses the run, so
a `destructive` run never starts with no preview. Right before the
run, every resume path builds the preview again and compares its hash
(`refuse_resume_if_preview_changed`, see
[An approval covers one target and one preview](#an-approval-covers-one-target-and-one-preview)).

**Requirement 3 — mandatory blast-radius statement.** A destructive op
cannot park with only the identifier-only default: its `proposed_effect`
must carry a top-level `blast_radius` block — `object` (object identity),
`children` (the enumerated child objects, a list; empty is a valid
explicit statement), and `irreversibility` (the irreversibility class).
A destructive op's preview builder returns the block inside its `preview`
dict; `dispatcher._build_proposed_effect` **promotes** it to the top level
(mirroring the `safety_level` / `op_class` stamping) so the mandatory-block
gate and the console modal read it without reaching into `preview`.
`blast_radius_missing_reason` (`operations/_preview.py`) validates it; a
missing/malformed block → `_handle_needs_approval` refuses the park with
`denied` / `blast_radius_required` (naming the missing field) rather than
falling back to the identifier-only default. When the block is missing
because the op's preview builder raised, the reason also carries the
builder's error. A builder raises on purpose to refuse a delete before it
waits for approval (the Keycloak delete guards, #3944), so the caller reads
why it was refused. `result_blast_radius_required` runs the reason through
`_sanitize_free_text` (secret-pattern redaction, then a 256-character cap),
like every other exception text a result builder emits. So a `destructive` op that
registers no blast-radius preview builder is un-parkable by construction —
fail-closed. That refusal is **runtime-only**, though: a posture sweep that
promotes an op to `destructive` without adding its builder ships an
un-parkable op that is green in CI and only breaks on first use. #3312 adds
the registry-driven CI conformance sweep
(`tests/cross/test_destructive_builder_conformance.py`) that enumerates every
registered `destructive` descriptor (every connector, both source kinds) and
fails the build if any lacks a registered proposed-effect builder — moving
the failure from first-use to CI. The console modal
(`ui/templates/approvals/_modal.html`) renders the block as an error-tinted
"what this destroys" card above the generic field table.

**Scope note.** The gate lives on the top-level dispatch park path
(`_handle_needs_approval`). The composite-subop park path
(`operations/composite.py::enforce_subop_policy`) parks via its own
`create_pending_request` call and is **not** gated here — a destructive op
reached as a composite subop is a separate governance seam (a follow-up,
not this task). That path still refuses a destructive step on its own: it
calls `_destructive_binding_refusal` with no preview hash, so the step is
refused and no approval row is written. A person's approval of the whole
multi-step run does not cover a destructive step
(`run_step_rules.run_step_wait_reason`).

## First governed delete: `vmware.composite.vm.destroy` (#3198)

Requirement 1 of
[`docs/decisions/governed-delete-operations.md`](../decisions/governed-delete-operations.md)
— one real delete family modeled into the tier end-to-end. The op is
`vmware.composite.vm.destroy` (`safety_level="destructive"`,
`requires_approval=True`; the dual-arm handler + blast-radius preview
builder are documented in
`connectors-vmware-rest.md`, in the private connectors repository). Wiring it in
surfaced — and this task closed — three gaps in the tier's *human*-side
enforcement that #3196/#3197 left, plus one machinery limitation:

- **A composite/typed op is now previewable when it is `destructive`
  (#3198) or `requires_approval` (#3312).**
  `preview_dispatch` returns `unavailable` for non-ingested ops (they have
  no single literal HTTP request), which would make the requirement-2 hash
  binding impossible on the composite surface. The gate
  (`_is_previewable` in `operations/_request_preview.py`, called from
  `_gate_and_validate`) now lets a governed-tier non-ingested op
  through to `build_composite_preview` (`operations/_composite_preview.py`),
  which binds the *logical request tuple*: the `redacted_body` slot holds a
  safe view of the params (`safe_params_view`), and a keyed digest of the
  full params rides a `params_digest` slot that `compute_preview_hash` adds
  to the hash when present. So the hash changes with every param value,
  while a `COMPOSITE` sentinel `method` + the `op_id` as
  `resolved_path` name the op. #3312 additionally extends the gate to any
  **non-credential-class** `requires_approval` op (canonical case the
  `dangerous`-tier typed `vault.kv.delete`) and layers the **reused park-time
  `proposed_effect`** onto the envelope, so the calling agent reads the same
  effect block the approver sees pre-dispatch instead of `preview_unavailable`.
  That reuse runs `build_proposed_effect` with **no connector instance**
  (egress-free): a pure builder populates, a live-read blast-radius builder
  declines. The `proposed_effect` key is outside the hashed projection, so the
  requirement-2 binding is unperturbed. A **credential-class** op (`vault.kv.put`
  / `k8s.secret.create` — `classify_op` ∈ the aggregate-only sensitivity set)
  is deliberately **excluded** and keeps its `unavailable` contract: its secret
  rides in the request params, and the synthetic preview's `redacted_body` slot
  is a safe view of the params (`safe_params_view`), not a place to carry a
  written secret at all — the same reason `build_proposed_effect` suppresses
  credential-class request detail at park time. Every op outside the two governed
  tiers likewise keeps its `unavailable` contract.
- **The USER auto-execute hole.** `_non_agent_verdict` (`operations/_validate.py`)
  previously parked a human only on `requires_approval`; the
  `safety_level→park` mapping lived on the service-principal branch alone.
  A USER dispatching a `destructive` op declared `requires_approval=False`
  would therefore auto-execute, bypassing the whole gate. The verdict now
  parks the `destructive` tier for **every** non-agent principal,
  unconditionally — and no standing grant can pre-clear it
  (`consult_and_record_grant` already refuses the tier).
- **The self-approval break-glass hole.** `_check_self_approval`
  (`operations/approval_queue.py`) honoured `APPROVAL_ALLOW_SELF_APPROVAL`
  for every tier. The break-glass switch now never reaches a `dangerous`
  **or** `destructive` row (`_HIGH_RISK_TIERS`, decision requirement 1).
  #3198 scoped this to `destructive` only, but a delete-class op can
  legitimately register on the reversible `dangerous` tier (e.g. a KV
  secret-version soft-delete) while still being the four-eyes-critical
  action the requirement protects, so #3290 widened the refusal to cover
  it. Since release 0.50 break-glass is gone: the one approve rule
  decides (see
  [Who may approve](#the-approval-groups-and-how-a-person-approves-3325)).
- **Registration fail-fast.** `_register_in_session` (`operations/typed_register.py`)
  now rejects a `destructive` descriptor declared `requires_approval=False`
  at registration time — an inconsistent row can't exist. Belt-and-suspenders
  with the runtime park guarantee above.

Conformance for the op — an agent's request waits for a person like any
other destructive request (agent verdict `NEEDS_APPROVAL`, #3980), no standing
grant (`ServicePrincipalGrant` refuses), no break-glass self-approval
(only a MEHO-Admin may approve their own), no satellite mint
(`MintRefusalCode.OP_NOT_SAFE`), dispatch
refused without a matching hash, park refused without a blast-radius block,
and the full preview→park→human-approve→audited-resume flow — is pinned in
`tests/test_connectors_vmware_rest_vm_destroy.py`.

### Second governed delete: `bind9.record.delete` (#3231)

The bind9 arm of the tier — and the **first `destructive` op on a typed SSH
connector** (the vm.destroy machinery above needed no change to reach it, so
this Task added no gate code, only the op). `bind9.record.delete` deletes
exactly one DNS record scoped by `(zone, name, type, rdata?)`, for the
DNS-retirement leg of a governed environment teardown in a shared zone. It
reuses everything above unchanged: the typed op is `destructive` +
`requires_approval=True`, so it folds into the delete-shaped classifier via
the single-source `safety_level` (`_delete_shaped_reason_by_descriptor`); the
`destructive` previewability gate already covers typed ops (not only
composites); its blast radius (`ops_record_delete_preview`) names the exact
record + its sibling values with `irreversibility="recreatable"`. Fail-closed
structured refusals mirror `vm.destroy`'s `not_powered_off`: `not_found`,
`ambiguous` (candidates named), `unmanaged_zone`. Conformance is pinned in
`tests/test_connectors_bind9_record_delete.py` — including a monkeypatch test
proving the grant refusal folds via the single source with the op-id glob
patterns blanked (the #3213 fail-open guard). See
`connectors-bind9.md` for the handler/preview layout.

## Uniform op-identity envelope (#2681)

The preview base varies by outcome — a bespoke `{op_class, preview}`, the
generic `{op_class, params_echo}`, the `preview_unavailable` marker, or the
empty base when the op declines. Before #2681 the identifier fields
(`op_id` / `connector_id` / `target_id`) rode **only** the
declines/raises paths, so the parked `proposed_effect` field-set swung with
runtime state: an `argocd.app.delete` parked against a *nonexistent* app
(cascade builder raises → identifier fields present) had a different schema
from the same op against a *live* app (builder succeeds → identifier fields
absent). A consumer could not rely on one schema per connector.

`dispatcher._build_proposed_effect` now stamps the op-identity fields
(`op_id` / `connector_id` / `target_id`) **and** `op_class` onto **every**
non-`None` envelope via `setdefault`, alongside `preview_populated` /
`safety_level`. `setdefault` never overrides a value the preview hook
already supplied (its own `op_class`, or an identifier a builder chose to
echo). The bespoke `preview` XOR generic `params_echo` **content** key
legitimately still varies and is *not* unified — so the contract is "the
op-identity + metadata field-set is uniform," not "`set(effect.keys())` is
identical." `target_id` is present only when the target carries a UUID id
(a targetless op omits it uniformly). This is verified by the park-envelope
parametrisation over all seven ArgoCD write ops plus the nonexistent-app
delete case in `tests/test_connectors_argocd_write_e2e.py`.

Relatedly, `classify_op` gained the ArgoCD write verbs so all seven ops
classify `op_class: write` rather than four of them falling through to
`other`. All four verbs that were misclassified — `argocd.app.set` /
`.sync` / `.rollback` / `.refresh` — are declared `write` by **exact op-id**
(today in `argocd/op_classes.py`) rather than added to the global write-suffix set. A `.set` /
`.sync` / `.rollback` suffix would classify the dotted argocd op-ids
correctly, but `_MEHO_FLAT_WRITE_SUFFIXES` is auto-derived from
`_WRITE_SUFFIXES` (`.` → `_`), so it would also relabel `meho_`-prefixed
MCP-tool ops such as `meho_broadcast_overrides_set` from `other` to
`write`; a `.refresh` suffix would likewise relabel the read-class
`topology.refresh` at render time. Exact-pinning the dotted argocd op-ids
avoids both collisions. See [`events.md`](events.md).

## Check before the wait for approval

A call that waits for approval is stored with its params as they are, so
a reviewer can read them and the approved call can run with them. Some
values must never be stored there, for example a secret that the caller
gave as a plain value. Name-based redaction does not know every such
field, so an op can turn on its own check.

- **Turn it on.** `_park_check.register_park_check(op_id, check)`. The
  check gets the same `PreviewContext` as a preview builder. It answers
  with the reason it refuses the call, or `None`. The reason is shown to
  the caller, so it must name no param value.
- **A call that cannot succeed.** A check can also answer with the
  `ValueError` the run of the call would raise, when a read that changes
  nothing shows the call can only fail (a malformed id, a thing that does
  not exist). The call then answers the `connector_error` of that error,
  the same answer the approved run would give, so nobody approves a call
  that can only fail. The topology writes use this
  ([topology.md](topology.md)).
- **Where it runs.** `_park_check.park_check_refusal` runs it at every
  point where a call would wait for approval, before anything else:
  - the dispatcher, first in `_handle_needs_approval`;
  - the gate of a step of a multi-step operation
    (`composite.enforce_subop_policy`);
  - `preview_operation` (`_request_preview.preview_dispatch`), when the
    params pass the schema and the policy gate says the call would wait.
    So the preview gives the same answer as the call.
- **A refusal.** The call answers `status="denied"` with
  `error_code="refused_before_approval"` and the reason under
  `extras["reason"]`. The reason goes through the free-text redaction. MEHO
  stores no approval request and runs no handler, so nothing goes to the
  vendor. The call writes one `denied` audit row through
  `_audit_denied_and_return`, like the other refusals; the row has the
  params hash, not the params. The preview returns the same `error` and
  `extras` in a `status="error"` envelope and writes nothing.
- **A call that does not wait** (it runs at once) is not checked: the
  check guards only what is stored for approval.
- **Fail-closed.** A check that raises refuses the call. The reason and
  the log line name only the exception class: a traceback could show a
  param value, a login header or a vendor text.
- **Expired login.** The check runs before the dispatcher's
  session-recovery step. So `run_park_check` takes the same step: when the
  vendor answers an auth-class status and the connector has the
  `invalidate_session(target, rejected=...)` hook, the login is dropped and
  the check runs once more. A second rejection is the fail-closed refusal.
  A connector without the hook is not retried.
- **The connector resolves first.** A connector that does not resolve
  reaches the check as `connector_instance=None`; the check decides what
  that means.

Tests: `backend/tests/test_operations_park_check.py`.

## Permission preflight hook (#1504)

The generic `proposed_effect` *preview* above is suppressed for
credential-class ops without a bespoke builder — but a credential write
(`vault.kv.put`) is precisely the op most
likely to be **denied** by Vault *after* a human spends a four-eyes
review approving it (the `meho-mcp` role grants `read` but no
`create`/`update` on the write path). To surface that at park time
without violating the redaction rule, `_preview.py` adds a **second**,
parallel registry: `register_permission_preflight(op_id, preflight)` +
`build_permission_preflight`.

A permission preflight is distinct from a preview:

- A **preview** says *what the write would do* (request/response shape) —
  so it is suppressed for credential-class ops.
- A **permission preflight** says *whether the dispatching identity is
  authorized to perform the write* — it returns only authorization
  metadata (Vault capability names, never a secret value), so it runs
  for **every** registered op regardless of sensitivity class. The
  credential-class suppression that gates previews does **not** apply.

At the park point, `dispatcher._build_proposed_effect` runs **both**
hooks and merges them: the preview (or the identifier-only default when
there is no preview) is the base, the preflight result is attached
under `proposed_effect["permission_preflight"]` when it fired, and the
catalog `safety_level` (#1855, above) is stamped on top. Both hooks are
opt-in and fail-soft — a preflight that raises degrades to no banner and
the park proceeds.

**A will-be-denied verdict refuses the park (#3542).** When the preflight
returns `will_be_denied: true`, MEHO does not write an approval row.
`dispatcher._preflight_denied_refusal` runs after `_build_proposed_effect`
and the destructive-tier checks, at both park points (`_handle_needs_approval`
and the composite sub-op seam `composite.enforce_subop_policy`). It
returns `status="denied"` with `error_code="write_capability_denied"` and
`extras` `path` / `granted` / `required` / `reason` / `doc_ref` (the write
policy, `connector-vault-policy.md#6-kv-v2-write-surface`). A preflight of
another vendor sets its own next step (`remediation`) and `doc_ref` in its
result; the text then names them instead of the Vault write policy. So no person
spends an approval on a write the identity cannot perform. The caller adds
the write grant and calls again. Both park points still write one `denied`
audit row for the attempt on the refused op's own path (the refusal details
ride under `payload["error"]`) and publish one `denied` broadcast event, the
same as an ordinary policy denial. They share one writer,
`dispatcher._audit_denied_and_return`. For a refused step inside a
multi-step operation the row is written by the sub-op gate and carries the
parent operation's audit id in `parent_audit_id`. The parent returns the
step's result as is and gets its own `denied` execution row from the
dispatcher (#4275); the step's row records the step's decision. A plain
policy "no" for a step writes the same step row. Every row the step gate writes (this
`denied` row and the `approval.request` row of a step that waits) carries
the step's own policy result in `policy_decision`, `needs-approval`, not
the parent's (#4646). The gate binds the step's result for its own call
only, so the parent operation's own audit row keeps the parent's result. Before #3542 the verdict was only a
warning and the op parked anyway; rows parked then still carry
`write_capability_warning`, which the console modal shows as a banner.

`target_warnings` is a list of plain lines about a setting of the target
that is allowed but risky, for example a Keycloak target that manages the
realm MEHO itself signs in with
(`targets/keycloak_realm_warnings.py`). The dispatcher stamps it onto the
card when there is at least one line, and the console modal shows it as a
"Check the target" box. For `targets.register` and `targets.update` the lines
come from the target as it will be after the write: an op registers a
builder with `register_card_warnings` (`operations/_preview.py`), and the
dispatcher adds its lines (`build_card_warnings`, fail-soft). So the approver
sees the warning before approving.

The KV-v2 write ops (`vault.kv.put` / `vault.kv.patch` /
`vault.kv.delete`) register a preflight that probes
`POST sys/capabilities-self` on the target `<mount>/data/<path>` and
returns `{check, path, required, granted, will_be_denied, principal_sub}`
— see
[`docs/codebase/connectors-vault.md`](connectors-vault.md) "Park-time
write-capability preflight" and
[`docs/cross-repo/connector-vault-policy.md`](../cross-repo/connector-vault-policy.md)
§6 for the write policy + verify command. **Whose token:** the preflight
runs under the dispatching operator's token, but the approved re-dispatch
runs under the **reviewing** operator's token
(`resume_dispatch_after_approval`); both share the `meho-mcp` role policy,
so the preflight is the right early signal while the reviewer must carry
the same grant.

The audit row of the approved call names the reviewing operator in
`secret_read_as` (the login the secret store accepted), and `operator_sub` is
the reviewer too. The person who asked stays on the approval request row.

`k8s.secret.read_to_ref` (#3844) also registers a preflight. The op reads
a Kubernetes Secret and writes the value to Vault through the
`vault.kv.put` handler, so it gets the same `vault.kv.put` check on the
path it writes to: `secret/data/tenants/<tenant_id>/<register_as>`. Its
preview stays hidden (it is a credential op), but the check still runs,
so a write Vault would refuse is refused at park time instead of after
approval. See
[`docs/codebase/connectors-kubernetes.md`](connectors-kubernetes.md).

### The requester's policy on a second target (#3898)

Some ops write to a second target that the caller names in the params.
`vcfa.provider.api_token.create` is the first: it writes the minted token
through `vault.kv.patch` on the caller-named `vault_target`. The handler
calls the Vault handler directly, so the dispatcher's policy gate never
sees that write. One shared module checks it:
`operations/secondary_target_policy.py`.

**Execution runs as the reviewer. The requester's policy on the second
target is still enforced.** The operator approval surfaces (REST
`/approve` and `/decide`, the console approve) run the approved call as
the reviewer. Without this module, only the reviewer's policy would be
checked, and an agent's `deny` on the Vault target would be skipped.

How it works:

1. **At park time** the op's permission preflight calls
   `requester_policy_preflight`. It runs the policy gate for the requester
   on the second target and adds three keys to
   `proposed_effect["permission_preflight"]`:
   - `requester_denied` — `true` when the requester's policy says `deny`.
   - `requester_reason` — the `policy_denied: …` reason, or `null`.
   - `requester` — who asked: `sub`, `principal_kind`, `client_id`,
     `tenant_role`, `act`. The resume uses this to check them again.

   `needs-approval` counts as allowed: the approval being asked for
   satisfies it. A `requester_denied: true` does **not** refuse the park.
   The reviewer sees it on the card and should reject.
2. **On a reviewer's resume** `_dispatch_resume_with_bound_context` binds
   the requester for the run (`bind_approved_requester`). Who asked comes
   from the approval row (`principal_sub` / `principal_act`). The card's
   `requester` record supplies the rest (kind, role, client id), and only
   when its `sub` matches the row.
3. **In the handler** `secondary_target_refusal` checks the caller (the
   reviewer) as before, then the bound requester, **live**, with
   `decide_only=True` (no standing grant is marked used). A requester
   `deny` refuses before any appliance call:
   `policy_denied: requester '<sub>': <op> on <target label> '<name>': …`.
   A deny added while the request waited still stops it.

The agent's own resume (`call_operation_with_approval`) runs as the agent,
so the agent is the caller and the requester check adds nothing. Its audit row names the agent's own login id in
`secret_read_as`. When a
reviewer runs an opted-in op and the card has no `requester` record, or
its `sub` does not match the row, the run is refused before any appliance
call: `policy_denied: the requester's policy … cannot be checked … -- ask
again`. This covers a park whose preflight failed and a request parked
before #3898. Ops that do not opt in never read the binding.

**To opt an op in:** describe its second-target write as a
`SecondaryTargetWrite(connector_id, op_ids, target_label)`. Call
`requester_policy_preflight` from its registered permission preflight and
`secondary_target_refusal` from its handler, with the same value.

## Transports

### REST (`backend/src/meho_backplane/api/v1/approvals.py`)

**Access model — approve-only, decoupled from dispatch (#3243).** Every
row below except `/result` is gated by `require_approvals_access`
(`auth/rbac.py`), which admits a principal that is **either**
`operator`-or-higher on the linear tenant-role lattice **or** carries the
orthogonal `approver` capability (`Operator.approver`; MEHO does not read an
`approver` claim). MEHO keeps the flag in the code. No role gives it today;
roles that customers define come later. A `read_only` principal with
`approver=true` would clear a four-eyes gate here yet is denied
`POST /api/v1/operations/call` (still `require_role(TenantRole.OPERATOR)`,
and `read_only` ranks below `operator`), so "approve but never operate"
stays a rule of the role layer. The gate has a
service-layer twin (`_check_reviewer_role`) applying the same rule for
direct queue callers, and the `sub`-keyed self-approval refusal (#1401) is
unchanged — an approver cannot approve a request it parked. A refused
attempt is 403 `insufficient_role` + an `insufficient_approvals_access` log
line. The `/result` read is deliberately **not** on this gate: it is
principal-scoped on `principal_sub`, so an approver deciding a request it
did not park gains no result-read rights.

**Human-only on every transport.** `require_approvals_access`
gates on *role/capability*, not on *what authenticated the request* — and an
agent principal is minted with the `operator` role and the REST audience
(`auth/agent_principals.py`), so its client-credentials token clears that gate.
The three decision verbs (`approve` / `reject` / `decide`) therefore carry a
second, transport-independent dependency — `require_human_principal`
(`auth/rbac.py`) — evaluated **before** the role floor: it refuses any machine
`principal_kind` (`agent` / `service` / `runner`, the `MACHINE_PRINCIPAL_KINDS`
frozenset in `auth/operator.py`, via the shared `is_human_principal` split) with
403 `human_principal_required` and a remediation naming the console / CLI human
path. This is the REST peer of the MCP transport's human-only block
(`mcp/human_only.py`): removing the decision verbs from the agent surface there
and refusing the machine kind here are **one** policy — approval is a human
decision (v0.1-spec §7) — not two per-transport rules, and both consult the same
`is_human_principal` split. The service-layer twin `_check_reviewer_role`
enforces the same refusal for direct queue callers, raising `NonHumanApprovalError`
(a `UnauthorizedApprovalError` subclass, so the routes still map it to 403), so
the guard holds even for a caller that reaches the queue below the REST
dependency. The **read** plane is deliberately unchanged — `GET` list/show stay
on `require_approvals_access` alone — so a `service` principal (for
example an add-on's approval bridge) still lists the tenant queue. The gate removes
only machine kinds: the `approver` capability model (#3243) and the seniority
self-approval rules are preserved unchanged for **human** principals.

**A passkey touch for dangerous and destructive approvals (#6216).** With
`APPROVAL_PRESENCE_TOUCH=required`, REST approves no `dangerous` or
`destructive` request: `/approve` and `/decide` answer `401`
`touch_required` with the console link of the touch in `touch_url`. See
"Passkey touch required" above. A change of rights keeps its 403: only
the web console approves it, and there it needs the touch at every risk
level (#6220).

**Approve needs a person's token of the approval client (#3979, #5515).**
An approval is a person's decision. A normal session is enough for it. On
REST (and so on the CLI) the token must show that it is a person's
session made for approvals:

- `POST /approve`, and `POST /decide` with `decision=approved`, run
  `approval_sign_in_auth` (`auth/approval_sign_in.py`; on `/approve`
  through the `require_approval_sign_in` dependency in `auth/rbac.py`).
  It runs after `require_human_principal`, so a machine principal (agent,
  service, runner) still gets its 403 first.
- **Only the approval client.** The token's `azp` claim
  (`Operator.azp`) must be the approval client,
  `KEYCLOAK_CLI_APPROVE_CLIENT_ID` (default `meho-cli-approve`, chart
  `config.keycloakCliApproveClientId`; the built-in realm has it), and
  the principal must be a person (`is_approval_sign_in`). Every other
  token gets 401 `approval_sign_in_required: <text>`: a stored
  `meho login` token (`meho-cli`), a person's MCP token (`meho-mcp`), an
  API token, or any token without `azp`. The text says: approve with
  `meho approvals approve`, which opens the browser, or in the web
  console. The answer carries
  `WWW-Authenticate: Bearer error="insufficient_user_authentication",
  max_age=<N>` (the shared `fresh_sign_in_challenge`, RFC 9470 §3), so an
  older command line still opens its browser sign-in. The request stays
  pending. An empty setting means no token approves; only the console can.
- **Nothing else about the sign-in is asked.** Not how old it is
  (`auth_time`), not its `acr`, not a sign-in level, and not what else
  the sign-in approved. One sign-in approves any number of requests,
  also `destructive` ones. Each approval is still bound to one request
  id, so to its stored operation, parameters, target and version; the
  parameter hash check (when `params` are sent) and the destructive
  preview binding stay.
- **The one approve that needs a fresh sign-in.** A person who approves
  their own change of rights (`is_rights_change` and `is_self_approval`)
  needs a sign-in at most `PER_ACTION_SIGN_IN_MAX_AGE_SECONDS` old
  (default 300), the limit of the dangerous settings (see
  [Operator overrides and the fresh sign-in check](#operator-overrides-and-the-fresh-sign-in-check-4711)).
  `approve_request` asks `fresh_sign_in_missing`
  (`operations/approval_queue.py`) after the role checks; a sign-in that
  is too old raises `ApprovalSignInTooOldError`, mapped to 401
  `fresh_sign_in_required: <text>` with that limit as `max_age`. A
  refreshed token keeps the time of the first sign-in (RFC 9470 §6.1). No
  sign-in level is asked. When another Admin approves the change, a
  normal session is enough. The robot login of test mode is not asked.
  A change of rights is approved only in the web console (the command
  line and REST get 403 from the role checks first), so today only the
  console reaches this check. The REST routes keep the mapping to 401
  as a safety net.
- A token whose `acr` is in `APPROVAL_ONE_TIME_CODE_ACR_VALUES` (empty =
  off) is recorded as a one-time code approval. The value only changes
  what the row records.
- **In the web interface the console session's own sign-in is the
  proof.** `POST /ui/approvals/{id}/approve` takes `web_approval_auth`
  (`ui/routes/approvals/sign_in.py`): the session's own sign-in, with no
  check of its age or its `acr`. A signed-in person with the right role
  approves with one click, also a `destructive` request, and the approve
  page of a change ticket asks for no new sign-in between steps. Only
  the approve of the person's own change of rights is checked as above
  (`ApprovalSignInTooOldError`, mapped to 401 in
  `ui/routes/approvals/routes.py`). That refusal re-renders the detail
  modal with the banner "Sign in again to approve" and a link to
  `/ui/auth/login?return_to=/ui/approvals&fresh_sign_in=1`. That login
  carries `prompt=login` and `max_age=0` (`build_authorization_request`
  in `ui/auth/flow.py`), so Keycloak asks for the credentials also in a
  remembered browser; the new console session's token then has a fresh
  `auth_time`. When the session's sign-in is already too old for that
  approve, the modal shows "Sign in to approve" (the same link) in place
  of the Approve button (`approve_needs_sign_in` in
  `_render_detail_modal`); the POST checks again either way. Deny needs
  no new sign-in. The console session itself is unchanged: it ends after
  its own limits, and a plain console login still sends no `prompt`.
- Every approve writes `payload["approval_auth"]` on its
  `approval.decision` row: `{"channel": "rest" | "web", "method":
  "approval_sign_in" | "session" | "one_time_code" |
  "test_mode_robot_session", "auth_time": <int>, "acr": <str|null>,
  "sign_in_key": <hash>}`. `sign_in_key` is a hash of `sub`, `sid` and
  `auth_time`; the row keeps the hash, not the session id. `auth_time` is
  `0` when the token has none. Rows written by older releases can carry
  `"method": "fresh_sign_in"` or `"web_click"`, and `"single_use"`,
  `"level_in_force"` or `"level_missing"`; nothing reads those three any
  more. An approve with a passkey touch also has `"presence"` and
  `"binding"` (see "Passkey touch: the challenge row and the binding
  hash"). Without a touch the block is exactly as above.
- Reject and `/decide` with `decision=rejected` need no approval sign-in:
  a reject never runs anything.
- `/ready` shows the settings under `features.approval_queue`
  (`per_action_sign_in_max_age_seconds`, `one_time_code_acr_values`).
  `GET /api/v1/auth-config` names the approval client as
  `cli_approve_client_id`.

MEHO does not read an `approver` claim from the token, so the realm needs
no claim recipe for approval.

| Verb | Path | Access | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/approvals` | operator **or** approver | List, newest first, filtered by `status` (default: `pending`; `all` = every state). Optional `limit` (1..500, default 500) and `offset`; when more requests match than the page holds, the answer carries the header `X-Meho-More-Results: true` (the CLI prints the next `--offset`; `approve --in-order` refuses a cut list). Optional `order=oldest\|newest` (default `newest`): `oldest` lists `created_at ASC`. |
| `GET` | `/api/v1/approvals/{id}` | operator **or** approver | **Inspect one request** (T5). 404 on cross-tenant. |
| `GET` | `/api/v1/approvals/{id}/result` | **request owner** (any role) | **Read the approved dispatch's result** (#3209). Principal-scoped: only `principal_sub` reads it; any other principal gets 403 `not_request_owner`. Writes an `approval.result` audit row. |
| `POST` | `/api/v1/approvals/{id}/approve` | **human** operator **or** approver, **approval client token** | Approve. 401 `approval_sign_in_required` for a token that is not a person's token of the approval client. Requires `params` (hash-verified). Re-hydrates the target by id, then re-dispatches with `dispatch(..., _approved=True)`. 403 `self_approval_forbidden` when the one approve rule refuses the approver's own request or their own agent's; 403 `approval_group_required` when it refuses any other request (by default a Reader, or an Operator for a `destructive` change; the `approvals` part of the policy file can ask for a higher role); 403 `human_principal_required` for a machine `principal_kind`. |
| `POST` | `/api/v1/approvals/{id}/decide` | **human** operator **or** approver; **approval client token** for `approved` | Decide (`approved` / `rejected`) by id alone. `approved` needs a person's token of the approval client like `/approve` (#3979, #5515). On every approval it runs the op with the **stored** params (#1503) and returns the outcome in `dispatch_*`. This is the same for a direct op and an agent-run request (#2293): `claim_resume` lets only one caller run it, so when the waiting agent ran it first, `dispatch_status` is `already_resumed`. 403 `human_principal_required` for a machine `principal_kind`. |
| `POST` | `/api/v1/approvals/{id}/reject` | **human** operator **or** approver | Reject. The op never executes. 403 `approval_group_required` or `self_approval_forbidden` when the one approve rule does not let the person decide the request; it stays pending. 403 `human_principal_required` for a machine `principal_kind`. |
| `POST` | `/api/v1/approvals/{id}/withdraw` | **request sender** (any role, any principal kind) | The sender takes back its own pending request (#4987). Not a decision. 403 `not_request_sender` for anyone else; 409 on a closed request. Writes an `approval.withdraw` audit row. |
| `POST` | `/api/v1/approvals/{id}/outcome-check` | **human** operator **or** approver | Record what a person found on the target of an approved run whose outcome MEHO does not know (#5026): `verdict` `happened` / `did_not_happen` and a `note`. Runs nothing; writes an `approval.outcome_check` audit row. 409 `outcome_not_unknown` / `outcome_already_checked`. `GET /api/v1/approvals?outcome_unknown=true` lists these requests. |

### MCP (`backend/src/meho_backplane/mcp/tools/approvals.py`)

Two **read** `meho_approvals_*` tools (both `TenantRole.OPERATOR`-gated):

- `meho_approvals_list` — `status` filter (`pending` default), `limit`/`offset`,
  `work_ref`, and `outcome_unknown` (#5026: approved changes whose outcome
  MEHO does not know).
- `meho_approvals_get` — full detail by id.

The decision verbs — `approve` and `reject` — have **no MCP path under
any claim set** (#3155, Initiative #3153). Approving or rejecting a
parked operation is a *human* decision (v0.1-spec §7); a model session
that parked an op must not hold the button that clears its own gate (the
self-approval hole `#3143` F4 surfaced). They stay on the REST / CLI /
console surfaces above, unchanged. Their wire names are pinned in
`backend/src/meho_backplane/mcp/human_only.py`, so a `tools/call` on
`meho_approvals_approve` / `meho_approvals_reject` is denied before the
registry lookup with a remediation naming `meho approvals approve|reject`
and the operator console.

RBAC on the surviving read tools is enforced at two layers: the MCP
registry filter hides them from non-operators in `tools/list`, and the
dispatcher re-checks `required_role` at `tools/call`.

### CLI (`cli/internal/cmd/approvals/`)

`meho approvals list / show <id> / approve <id> / reject <id> [--reason]`
verbs that hit the REST surface via the generated typed client.
`meho approvals withdraw <id> [--reason]` lets the sender take back its own
pending request (#4987). `meho approvals list --outcome-unknown` and
`meho approvals mark-checked <id>` are the outcome-unknown list and its
check (#5026, see above). `meho approvals result <id> [--json]` lets the
sender read the output of its approved run from the owner-only `/result`
read (#5313). It prints the stored result the way `meho operation call`
does (with the `meho operation result-query` command for a result
handle), says in plain words when there is no result yet, and shows the
403 `not_request_owner` answer as `insufficient_role` (exit 5). `show`
adds a `Run output:` line naming that command once the run is done, and
the parked hint of every call that waits for approval names it too.

Before any sign-in, a one-id `approve` reads the request
(`beforeApprove` in `approve.go`). When the request is not pending
(approved, rejected, withdrawn or expired), it names the status and
stops with `unexpected_response` (exit 4, the same as the 409 that MEHO
would send). No browser opens, no passkey link is made and no decision
is sent. `reject` still sends its decision and shows MEHO's answer.

`approve` uses the approval sign-in (#3979, #5515,
`approval_signin.go`). The stored `meho login` token never approves, so
the CLI does not try it. Before the first approve of a run it asks
`GET /api/v1/auth-config` for `cli_approve_client_id` (a MEHO that does
not send the field gets the client of the stored login; an empty value
stops with "approve in the web interface"). It then runs
`auth.RunFreshSignIn` (`cli/internal/auth/freshsignin.go`): OIDC
authorization code + PKCE S256 against the issuer of the stored login and
that client, scope `openid` only (no `offline_access`), with a loopback
redirect on `127.0.0.1` and a random port (RFC 8252 §7.3), and
`prompt=login` + `max_age=0` so Keycloak asks for the credentials again.
The token goes on `/decide` through a per-request editor. It stays in
memory for this one run (`approvalSignIn`): it is never written to the
token store, a file, an environment variable or the output.
The approval client gives no refresh token, and its access token lasts
900 seconds. When the token runs out,
`auth.FreshSignInTokenSource` returns `auth.ErrFreshSignInExpired`;
`approvalSignIn.bearer` then prints "The approval sign-in has run out.
Sign in again in the browser." (several-ids and in-order runs) and opens
a new sign-in. Where an identity provider does give a refresh token, the
source renews the token in memory with it; the renewal keeps
`auth_time`. One run uses one
sign-in for every approve, also for several destructive requests. When
`/decide` answers 401 with `error="insufficient_user_authentication"`
(an older MEHO asks this way for a sign-in that is too old or used up),
it opens one new sign-in and tries once more. When no browser can be opened (no `DISPLAY` /
`WAYLAND_DISPLAY` on Linux, or the opener fails to start or ends with an
error within 3 seconds) it prints the sign-in link and says to approve in
the web interface, and exits non-zero (auth_expired).

`approve <id> <id> ...` approves several requests with one sign-in
(`approve_many.go`). For each id it shows the request on stderr (what it
does, operation, connector with its version, target, risk level,
requester, and the parameters and preview from `proposed_effect`) and
asks for `yes`; anything else skips that request. A request that is not
pending is skipped. It stops at the first refusal. `--json` prints one
`{id, outcome, detail, request}` entry per id. An id given twice stops
the command with a usage error (exit 1) before any request is read.

One id asks no question, except when the request runs a script (#6630,
`approve_script_check.go`). A `linux.script.run` request whose preview
MEHO could not build also counts as a script; its block says that no
SHA-256 is available, and why. Then `approve` reads the request first and
prints a short block on stderr: the script size, the SHA-256 (or one line
saying why there is none: `script_values_hidden` or `script_unavailable`),
the reviewed copy and the check result, and where to read the whole
script (`meho approvals show <id>` and the approvals page of the console).
It asks: "Type yes, or the script's SHA-256, to approve. Anything else
stops." From a terminal, `yes` approves. The full SHA-256 approves when it
matches the script's SHA-256 (any case, spaces around it ignored). When
input is not a terminal, only the matching SHA-256 approves; `yes` from a
pipe does not. A wrong SHA-256, any other answer, or no answer approves
nothing: no decision call is sent and the command ends with a usage error
(exit 1). When there is no SHA-256, only `yes` from a terminal approves. This also
holds when there is no preview; with no terminal, no decision is sent.
There is no `--yes` flag. A person's own wrapper script passes the SHA-256
of the copy it reviewed: `printf '%s\n' "$REVIEWED_SHA256" | meho approvals
approve <id>`. The browser sign-in still asks the person. A request
without a script, and `reject`, ask nothing. If the read of the request
fails, or MEHO answers with something that is not a request (for example
an HTML page), the command stops with an error and sends no decision. The
same holds when the answer does not carry the asked id or a known status
(for example `{}`).

**A script request is approved on its own.** One function,
`scriptRequest` in `approve_script_check.go`, decides on every approve
path (one id, several ids, `--in-order`) whether a request runs a script:
its operation is `linux.script.run`, or its preview holds a script. With
`--in-order` the list row or the read of the step can say so. Only the
one-id path asks about a script request. With several ids and with
`--in-order`, the CLI never asks about it and never sends a decision for
it. It prints "request <id> runs a script. Approve this request on its
own, with `meho approvals approve <id>`" (`onItsOwn`). `--in-order`
stops at that step, as at a refusal. With several ids from a terminal the
CLI goes on with the other ids, and also after a request that is not
pending. When the input is not a terminal (a pipe or a file), a run with
several ids stops at the first request it cannot ask: a script request
(pending or not), a request that is not pending, or a read that fails
(`manyPipeStop`). The CLI prints every result so far (also with `--json`)
and sends no decision for that request or the ids after it. Answers on a
pipe come in a fixed order, so going on would give the line meant for the
skipped request to the next request.
A request that is not a script still takes a plain `yes`, also from a
pipe.

On these two paths a read of a request counts only when it gives the
asked id and a known status. A read that fails, or that gives no request,
another id or an unknown status (for example `{}`), sends no decision for
that id. With several ids the CLI stops there: it prints every result so
far (also with `--json`), says that no decision was sent for that id and
the ids after it, and exits with the error of the read (a connection
failure exits as `unreachable`). With `--in-order` the run stops at that
step and prints the steps it already approved, also with `--json`.

The Keycloak side — the public client `meho-cli-approve` with standard
flow, PKCE and `http://127.0.0.1:*` only, no device flow, no
`offline_access`, no refresh token (`use.refresh.tokens` `false`) and an
access token that lasts 900 seconds (`access.token.lifespan`), the claim
mappers of `meho-cli` without the MCP
audience, and its own login flow `meho approval sign-in level`
(`authenticationFlowBindingOverrides.browser`) — is set by `meho admin keycloak bootstrap-clients`, the
bundled realm `deploy/charts/meho/charts/keycloak/files/meho-realm.json`
(new installs; the realm stage adds the flow to a running realm when it
may change login flows, else `keycloak.authflow.ensure_approval_flow`
does), and `docs-site/install/keycloak-realm.md` Step 2. The flow holds
also when the realm's login goes straight to a company login: a
command-line approval always signs in through its own flow
(`tests/integration/test_core_company_login_keycloak.py`). `list`
has a `RUN` column and `show` / `approve` print how the run of an approved
request ended (#3543, see "Approved, but the run failed" above).
`list` shows only pending requests unless `--status` is set; `--status all`
shows every state. An empty list names the state it filtered on and points
to `--status all` (#5129). `--limit` / `--offset` go to the server as
`limit` / `offset`. When `--offset` skips every match, the empty message
says the page is empty and points to a smaller `--offset`, so it does not
claim the tenant has no requests. When `--filter-work-ref` matches nothing, the
empty message names the change ticket and points to removing the filter,
for the same reason. `--order oldest|newest` picks the sort (#3596). It
defaults to newest first, but to **oldest first when `--filter-work-ref` is
set**, so the steps of one change ticket read in the order they were sent.
`approve --filter-work-ref REF --in-order [--reason]` approves the requests of one
change ticket oldest first and stops at the first step that fails (#3597,
see "Approve a change ticket's requests in order" below).

`approve <id>` answers at once (#5110, `approve_wait.go`). It sends
`/decide` with `"async": true`: MEHO saves the decision, starts the
operation in the background and answers HTTP 202 with the run id. The CLI
then reads the request once and prints its state, the `Run:` line
(`started` while it runs) and "Approved. The operation is running. Check
it with `meho approvals show <id>`." With `--wait` it reads
`GET /api/v1/approvals/{id}` every 3 seconds until `result_state` is
`executed`, `failed` or `uncertain`, and then prints the run lines as
before. The "outcome unknown" list does not end the wait: a run longer
than that age limit is still waited for. When the CLI cannot check the
run, it prints once that the run takes longer than usual and that Ctrl-C
stops the wait (the run goes on). Each read is a
short call, so a proxy time limit cannot cut the wait; up to 5 failed
reads in a row are tried again. When the person may read runs (operator
role), each read also checks the run (`GET /api/v1/operations/runs/{id}`):
a run that ended without storing a result on the request ends the wait
with "The run ended, but MEHO stored no result." A run that only found
that another caller runs the operation (`succeeded` with result status
`already_resumed`) does not end the wait: the CLI stops reading that run
and waits on the request alone. `--json` prints the
request view (`ApprovalRequestView`) after the approve, or with `--wait`
after the run ended. When the answer to `/decide` is lost on the network
(a transport error, not an HTTP answer), the CLI reads the request again:
when it is no longer pending it prints that state after "The answer to
this call was lost on the network.", else the `unreachable` error as
before. A MEHO from before #5110 refuses the unknown `async` field with
422 before it saves anything; the CLI then approves again without it.
`reject`, `approve <id> <id> ...` and `--in-order` do not send `async`:
`--in-order` needs each run's result before the next step.

### Operator console (`backend/src/meho_backplane/ui/routes/approvals/`)

A session-BFF surface (cookie session + CSRF double-submit, not the
Bearer REST routes — a browser carrying only the BFF cookie cannot auth
those). Every read + decision derives `tenant_id` from the validated
`UISessionContext` only, and calls the `approval_queue` service
in-process (same in-process-audit binding the REST routes get).

**Access model — operator-or-approver flag, parity with REST (#3243 / #3270 /
#3282).** The console decide path carries the **same** access model the
Bearer REST plane adopted in #3243/#3270, reached through the *same*
shared service gate rather than a console-local role check. The BFF
reconstructs the full `Operator` via `_resolve_operator` →
`verify_access_token_with_refresh` → `_operator_from_claims` (which lifts
the orthogonal `approver` flag, `Operator.approver`; MEHO does not read an
`approver` claim, and no role gives the flag today), then calls
`approve_request` / `reject_request`; their `_check_reviewer_role` admits
a principal that is `operator`-or-higher **or** carries `approver`, and
refuses only a `read_only` principal *without* the flag (403, re-rendered
in the modal banner, which says only that the role is too low to decide
approval requests). A `read_only` principal
with `approver=true` passes this first check only: the approve rule then
refuses it, for an approve and for a reject, because a Reader decides
nothing. MEHO keeps the flag in the code; no role gives
it today, and roles that customers define come later. Every
`/ui/approvals*` page and decision POST asks
`require_ui_approvals_access` (`ui/routes/approvals/access.py`), which
runs the REST check `require_approvals_access` on the session's login: a
Reader without the flag gets `403 insufficient_role` on the console pages
and on a decide click, the same answer as `/api/v1/approvals`. The click
limit of a decide click (`CountedClickRoute` in `step_limit.py`) runs the
same check before it counts, so a Reader over the limit still gets `403`
and never the refused window. The audit row of that attempt still names
`approve:reader_never` as `approval_rule`, as REST does. The bell badge is the one route that does
not refuse a Reader: every console page loads it, so it shows a count
only when `may_read_approvals` holds. When the login cannot be checked
(the sign-in service does not answer), the badge is an error, never a
count of 0 that looks like an empty queue. Pinned in
`test_reader_approval_pages_parity.py`. Two invariants are preserved and pinned in
`test_ui_approvals.py`: the `sub`-keyed self-approval refusal (#1401) is
orthogonal to the capability (an approver still cannot decide a request it
parked), and the capability grants **no other console surface** —
`operator.approver` is consulted only by `require_approvals_access` (REST)
and `_check_reviewer_role` (service), never by dispatch or any
`require_role`-gated admin plane, so `read_only + approver` remains denied
the operations/dispatch console and every operator plane. This is a
verify-and-pin of parity #3270 already established at the service layer —
no new gate, service call, route, or migration.

| Verb | Path | Purpose |
|---|---|---|
| `GET` | `/ui/approvals/badge` | Live **pending** count for the app-shell bell. Always `status='pending'` — it counts actionable work, not history. |
| `GET` | `/ui/approvals` | Content-negotiated. A normal navigation (no `HX-Request`) → the **full-page console**: status tabs (Pending / Approved / Rejected / Expired / All, plus an "Outcome unknown" tab, #5026), a `work_ref` filter, an oldest/newest toggle (`order`, #3596), and the decision-history list. The bell's `hx-get` (`HX-Request: true`) → the pending **panel** modal fragment, oldest first with step numbers when a change ticket has two or more pending requests (#3596). (G10.8-T #1827) |
| `GET` | `/ui/approvals/list` | Decision-history partial — the HTMX swap target for the status tabs / `work_ref` filter / oldest-newest toggle / "Load more" offset pager. Reuses `list_pending(status=…, work_ref=…, offset=…, order=…)`; `tab=all` passes `status=None`. `order` is `oldest`, `newest`, or empty (the default rule in "Chains of requests under one change ticket" below); any other value is a 422. Pages with a real offset, not the badge's 50-row glance cap. (G10.8-T #1827) |
| `GET` | `/ui/approvals/{id}` | Request-detail modal. A pending row offers Approve/Deny; a **decided** row renders read-only with a decision banner ("Approved/Rejected by X at T"). An approved row also shows how its run ended; a failed run turns the banner red (#3543). The `proposed_effect` envelope renders **structurally** (#2447), not as raw JSON (below). |
| `POST` | `/ui/approvals/{id}/approve` | Approve in-process + start the parked op in the background + the fail-open `approval.approved` add-on step event. Answers within about a second, however long the op runs (#5110, below). The session's own sign-in is enough. The approve of the person's own change of rights, and of an edit that turns approval off or lowers a risk level, needs a fresh sign-in, also from the robot login of test mode for such an edit; then the modal re-renders with the sign-in link. |
| `GET` | `/ui/approvals/{id}/run` | The run part of the outcome card, as it is now (#5110). Asks again every 3 seconds while the run goes on. |
| `GET` | `/ui/approvals/{id}/row` | One row of the history list, as it is now (#5110). Asks again every 3 seconds while the run goes on. |
| `GET` | `/ui/runs/notices?run_id=` | The "the run has ended" notices for up to 20 runs this person started (#5110, below). |
| `POST` | `/ui/approvals/{id}/reject` | Reject in-process + the `approval.rejected` add-on step event; the op never runs. |
| `GET` | `/ui/approvals/in-order?work_ref=` | The "Approve group in order" modal: the change ticket's requests oldest first and a Start button (#3597). |
| `POST` | `/ui/approvals/in-order` | Runs the steps in order (form: `work_ref`, `reason`, `confirm_id`, one `step_id` per step shown); renders what happened to each step (#3597). Approves nothing when a pending request of the ticket is not among the posted `step_id`s. |
| `POST` | `/ui/approvals/{id}/outcome-check` | "Mark as checked" in the modal of a request on the "Outcome unknown" tab (#5026): form `verdict` and `note`. Runs nothing; the modal shows the recorded check. |

**Pending order.** The bell panel and the unfiltered Pending tab always
list newest first, so a new request shows at the top. The panel row above
keeps its step numbers but no longer flips to oldest first. Only the
Pending tab filtered to one change ticket with two or more pending
requests lists oldest first when no `order` is given.

**Approve answers at once; the page follows the run (#5110).** Approving
used to run the whole operation inside the web request, so the dialog
stayed open, without progress, until the operation ended (a content
library deploy can take hours), and a proxy could cut the request.
`run_watch.start_approved_run` now starts the run with
`OperationRunService.submit_approval_resume` — the same run claim, policy
bypass and audit as before, so the operation still runs exactly once and
writes its audit row — and waits at most `ANSWER_WAIT_SECONDS` (1 second).
A quick run shows its result on the card at once. A longer one shows
"Approved. The operation is running." with a spinner and says that closing
the window is safe: closing never stops the run.

`run_watch.live_run(request, run)` says where the run is. It reads the
stored request and its latest background run (`operation_run` rows with
`approval_request_id`), so it works on every MEHO server process:

- A result stored on the request wins: `executed`, `failed` or `uncertain`,
  with the summary and the audit link.
- Else the background run decides: still going is `running`; ended with a
  result is that result; ended without one (a crash, a server restart that
  the reaper turned into `uncertain`, a cancel) is `ended_no_result` ("no
  result: check it"). So nothing shows "running" forever.
- When another caller (usually the waiting requester) runs the operation,
  the request is `started` until its result is stored. Once the run is
  older than the "outcome unknown" time
  (`approval_outcome_unknown_after_minutes`), the asking stops and the
  state is `started_no_result` ("Approved, but MEHO has no result", with
  the advice to check the target). Only the age counts, so a request that
  someone marked as checked does not start asking again.
- A re-run (#5417) clears the stored result but makes no background run.
  So a background run made before `rerun_started_at` belongs to an earlier
  attempt and is left out: the re-run shows `started`, not the old
  attempt's result.

The card part (`_run_state.html`) and each list row (`_history_row.html`)
carry `hx-get` + `hx-trigger="every 3s"` + `hx-swap="outerHTML"` while
`polling` is true and drop them at a final state, the pattern of the
connector import job card.

**The "the run has ended" notice (#5110).** Not tied to approvals, so the
operations page can use it too. A page marks a background run whose state
is not final yet (`polling`) with `data-meho-watch-run="<run id>"`, also
when another caller runs the operation.
`static/src/app/run-notices.js` keeps those ids for the browser tab
(sessionStorage, so they survive a move to another page) and, on the
5-second `meho:approval-badge-poll` timer of `approvals-bell.js` (only
while the page is visible), asks `GET /ui/runs/notices?run_id=...`
(`ui/routes/run_notices.py`). The answer has one notice
(`runs/_ended_notices.html`) per ended run, added to `#meho-run-notices`
in the corner of every page (`base.html`). Each notice says how the run
ended and, for an approval run, has a "View request" button that opens the
request. The route reads all asked runs in one query. Only the person who started a run gets its notice: a run of
another person or tenant, or an unknown id, gets a hidden marker, and the
script stops asking for it. A final state shown in an open dialog carries
`data-meho-run-seen`, so the notice does not repeat it. The Close button
is handled in the script, not in the template.

The console is **read-only over substrate that already exists** — it adds
no new service call, no `api/v1` Bearer route, no CLI verb, and no
migration. It does, however, register its `/ui/*` routes into the FastAPI
OpenAPI document (the UI routers are not `include_in_schema=False`), so a
new or changed `/ui/approvals*` route — e.g. the `partial=rows` query the
"Load more" pager added — DOES enter `cli/api/openapi.json` and the
generated client. Re-snapshot the OpenAPI doc (`cd cli && make
snapshot-openapi && make generate`) whenever a `/ui/approvals*` route is
added or its signature changes, or the "CLI API snapshot freshness" check
goes red. The internal `params` / `params_hash`
columns are **never** projected onto any UI view, the badge, or a
broadcast frame: the `render.project_request_to_view` projection omits
them by construction. Live updates ride the app-shell bell's body-wide
`meho:approval-bump` / `meho:approval-decided` events — the history list
re-fetches its active tab on them, so a decision made in the open page
drops out of its Pending tab without a reload. A new request, or a
decision made by another person, does not re-fetch the list (that would
drop its "Load more" pages). The Pending list has a
new-requests line (`data-approvals-new-notice`, `_history.html`). Every
answer that draws one of these lists (the full page and each list fetch)
takes the bell's count with `_badge_count`, the function the bell badge
uses, before it reads the rows, and draws it as `data-baseline`. A request
that arrives between the count and the rows can show the line once too
often, never too seldom. This costs one count query per list draw; the
"Load more" rows send none and have no line. When a later bell badge swap
brings another count, `approvals-bell.js` shows "N new requests." or "The
waiting list changed." with a "Show" button that re-fetches the list like
a tab. The script keeps no count of its own and sends no request of its
own. The decision **reason** lives on
the `audit_log` decision row, not the `ApprovalRequest` row, so the
history view shows who/when (`reviewed_by` / `decided_at`) but not the
free-text reason (an `audit_log` read deferred to a follow-up).

### Chains of requests under one change ticket: oldest first and step numbers (#3596)

Approving runs the operation at once. When an agent sends several requests
that depend on each other (step 2 needs step 1 to have run), approving them
newest first runs them in the wrong order, and the later steps fail. The
requests of such a chain share one change ticket (`work_ref`). MEHO now
shows that order on the surfaces an approver uses. Nothing here changes what
"approve" runs, and nothing stores an order on the row.

- **Step numbers.** `approval_queue.pending_chain_positions(session,
  tenant_id=…, work_ref=None)` reads the pending requests that have a
  `work_ref`, groups them by `work_ref`, and numbers each group oldest
  first (`created_at`, then `id`). It returns a `ChainPosition(work_ref,
  step, total)` per request, only for groups with **two or more** pending
  requests. The numbers count pending requests only: once step 1 is
  decided, the old step 2 becomes step 1 of the rest. That is the right
  answer for "which waiting step comes first" and no answer for "may I
  approve this one" -- a decided step leaves the numbering whether it ran
  or not. The next section covers the second question.
- **Sort order.** `list_pending(order="oldest"|"newest")` (default
  `newest`) and `GET /api/v1/approvals?order=` (default `newest`, so a
  client that does not send it gets the same answer as before). `oldest`
  sorts on `created_at ASC, id ASC`, the same order the step numbers use.
- **Bell panel.** The panel always lists newest first, so a new request
  shows at the top. When a change ticket has two or more pending requests,
  each of its rows shows "Step k of N in change ticket `<work_ref>`".
- **Full-page console.** With no `order` given, the Pending tab lists
  oldest first only when it is filtered to one change ticket that has two
  or more pending requests. The unfiltered Pending tab stays newest first,
  so one waiting chain does not turn the whole queue upside down. Every
  other tab is newest first by default. The "Oldest first" /
  "Newest first" toggle sets `order` explicitly; the live refresh and the
  `work_ref` box keep that choice, a tab switch drops it, and "Load more"
  carries the order the first page used. Pending rows in a group show the
  "Step k of N" badge.
- **Detail modal.** A pending request in a group shows "Step k of N
  waiting in this change ticket" and a link to the Pending tab filtered to
  that ticket, oldest first. When k > 1, an earlier step still waits, so
  the consequence banner says so and the Approve armer opens **one more
  confirm** first (`data-approval-confirm="out-of-order"`): "You are
  approving step k of N before the earlier steps. This runs at once and
  cannot be un-approved." Only after "Approve step k anyway" does the
  normal approve confirm appear. The route computes the step for every way
  the modal opens (bell, history row, or a deep link from a "waiting for
  approval" result), so the link used cannot skip it. This is a console
  prompt, not a server rule: REST and CLI approve a later step without
  asking.
- **"Waiting for approval" result in the console.** When an operator runs
  an operation (`operations/_result.html`) or a Vault write
  (`vault/_write_result.html`) and it waits for approval, the result
  fragment calls `render.parked_request_chain(tenant_id, envelope)`. It
  loads the parked request named by `extras.approval_request_id` and
  numbers it among the pending requests of its `work_ref`. When the ticket
  has two or more pending requests, the fragment says "Step k of N waiting
  in change ticket `<work_ref>`" and its first link opens the Pending tab
  filtered to that ticket, oldest first; the per-request modal link stays
  as the second link. A lone request, a request with no `work_ref`, or an
  id outside the tenant keeps the plain per-request link.
- **Step event for the requesting add-on.** The `approval.pending` add-on
  step event (`record_approval_step_event`) adds `chain_step` and
  `chain_total` to its payload when the new request is one of two or more
  pending requests under its `work_ref`. A read error only drops the two
  fields (fail-open, like the event itself).
- **CLI.** `meho approvals list --order oldest|newest`; oldest is the
  default when `--filter-work-ref` is set (see the CLI section above).

### An earlier step of the change ticket did not run

Step numbers say which waiting step comes first. They cannot say that a
step is missing its prerequisite, because a step that was refused,
withdrawn, expired, or approved with a run that did not end OK is no
longer pending: it leaves the numbering, and the step after it is
numbered step 1 -- the one number that reads as "nothing earlier to worry
about". A ticket left with one waiting step gets no numbers at all, since
they are drawn only from two or more pending requests. So on the plain
list an approver could approve a dependant right after its prerequisite
was refused, with nothing said, and the dispatch is immediate.

`operations/approval_chain_blocks.py` answers that second question.
`pending_chain_blocks(session, tenant_id=…, work_ref=None)` reads every
request of the tenant that has a `work_ref`, groups them by `work_ref`,
walks each group oldest first (`created_at`, then `id` -- the order the
step numbers use) and returns, per **pending** request, the earlier
requests of the same ticket that are finished and did not run OK, oldest
first. A request with no such earlier step is not in the answer.

A finished step is fine only when it was approved **and** its run ended
`executed`. That is the same test the in-order run uses to skip a step
instead of stopping on it, so the group button and the plain list give
the approver the same advice about the same chain:

| The earlier request is | `ChainBlockReason` |
|---|---|
| `rejected` | `rejected` |
| `expired`, no reviewer on the row | `expired` |
| `expired` with a reviewer (approved, then nobody started the run in time) | `expired_after_approval` |
| `withdrawn` (#4987) | `withdrawn` |
| `approved`, stored result `awaiting_approval` | `waits_for_approval` |
| `approved`, run `failed` | `failed` |
| `approved`, run `uncertain` (#5025) | `uncertain` |
| `approved`, run `started` (claimed, no stored result) | `not_ended` |
| `approved`, run `not_started` | `not_run_yet` |
| `approved`, run `executed` | *(none -- it ran)* |
| `pending` | *(none -- the step numbers cover it)* |

Two of those rows are why the run state alone is not enough. An
`expired` row carries its reviewer when
`expire_unclaimed_approved_requests` ended it, so it *was* decided and
must not read as "nobody decided it". And a stored result of
`awaiting_approval` is not an error: a step of that run asked for its own
approval, so the message says so and names the new request when the run
recorded its id -- the same reading the in-order run does.

`CHAIN_BLOCK_REASON_TEXT` holds one sentence per reason, and
`chain_block_message` builds the line each surface prints, so the panel,
the list row and the modal cannot drift apart. The projection puts them
on `request.chain_blocked` (`{id, op_id, reason, message}`, oldest
first, empty when there are none).

- **Bell panel and list row.** A pending row whose ticket has such a step
  carries a warning badge; the panel also prints the sentence. The badge
  has two forms, from `chain_block_headline`: "Earlier step did not run"
  when every earlier step certainly never ran, and "Check earlier step"
  when any of them is in `MAY_HAVE_RUN` (`failed`, `uncertain`,
  `not_ended`, `waits_for_approval`) -- in all four the run started, so it
  may already have changed something, and telling an approver such a step
  "did not run" is what sends them to make the change a second time. A
  parked run counts: it ran far enough for one of its own steps to ask for
  an approval. The reasons left out are the ones where no run was ever
  claimed -- refused, withdrawn, expired (either kind), and approved with
  nothing claimed yet. Every reason belongs to exactly one of the two
  sides, and a test fails when a new one belongs to neither. The row the live refresh re-renders
  (`GET /ui/approvals/{id}/row`) carries the step number and the warning
  too, so a refresh does not take them off the screen.
- **One ticket, two stored forms.** Rows are grouped by the cleaned ticket
  id and selected on the trimmed stored text, so a ticket whose rows were
  stored with and without surrounding spaces is one chain on every
  surface. Otherwise the filtered list would warn about a step that the
  bell panel and the request's own dialog -- which look the ticket up by
  one stored text -- would not.
- **Detail modal.** The consequence banner names each earlier step and
  what happened to it, and the Approve armer opens the same extra confirm
  the out-of-order step opens (`data-approval-confirm="blocked-step"`
  beside `data-approval-confirm="out-of-order"`; both arm `approve-early`,
  so one gate covers both and neither can be clicked past). The button
  then reads "Approve step k anyway", or "Approve anyway" when the ticket
  has no step numbers to quote. Both the banner and the confirm take the
  timing from the request: a `reveal_secret` request does not run when it
  is approved -- it runs when the requester fetches the values -- so they
  say that instead of "runs at once".
- **Still a console prompt, not a server rule.** Nothing is refused, no
  permission is added and no order is stored. A change ticket groups the
  parks one ticket authorised; it is not proof that the steps depend on
  each other, which is why the console speaks and the approver still
  decides. REST and CLI are unchanged.

### Approve a change ticket's requests in order (#3597)

Step numbers (#3596) show the order, and the section above warns an
approver who is about to approve a step whose earlier step did not run.
Approving still runs one step at a time, though, so a long chain is a long
row of single decisions. The in-order action approves the steps for the
approver, oldest first, and stops at the first failure. It exists on the CLI and in the
console. Each step is still an ordinary single approval: its own
`approval.decision` audit row, its own self-approval (#1401), role and
approver (#3243) checks. There is no bulk-approve endpoint and no new
permission.

For each request of the `work_ref`, oldest first (`status=all`,
`order=oldest`):

| The request is | The run |
|---|---|
| `approved` and its run is `executed` (ran OK) | skips it; this makes a second run after a stop safe |
| `approved` and its run is `started` (claimed, no stored result yet) | stops: the outcome is not known yet; run the action again when the step has ended |
| `approved` and its run is `uncertain` (MEHO does not know if the change happened) | stops: do not run it again, check the target first (#5025) |
| `approved` and its run is `failed` or `not_started` | stops: an approval is used once, so the step cannot run again from here; the requester must send it again |
| `rejected`, `expired` or `withdrawn` | stops: the steps after it may need it |
| `pending`, risk level `dangerous` or `destructive` | waits for a yes for this one step, then approves it |
| `pending`, any other risk level | approves it (the CLI waits for a yes here too, #5515) |

After an approval the run reads how the run of the operation ended. It
goes on for `ok`. `already_resumed` means the waiting requester (the
in-process agent waiter) won the claim, not that its run ended, so the
action then reads the request until the stored result
(`persist_resume_result`, read as `result_state`) is there: `executed`
goes on, `failed` stops. No stored result within the wait (30 s in the
console, 2 min on the CLI) stops the run too, because the outcome is not
known and the next step may depend on it. Any other dispatch status, a
refusal (403 self-approval or role, 409 already decided or expired, 422),
or an answer that is not a finished 200 stops it. The steps after a stop
stay pending. The run is not one transaction: if it stops or is killed,
the steps it already approved stay approved.

Before it starts, the run warns when the requests come from more than one
`principal_sub`, or when two requests have the same `created_at`. Oldest
first is the dependency order only for one chain sent in order by one
requester.

- **CLI** (`cli/internal/cmd/approvals/approve_in_order.go`). Lists the
  group through `GET /api/v1/approvals` (no `limit`, so the whole group),
  then posts `/decide` per step and reads
  `DecideResponseBody.dispatch_status` / `dispatch_error` /
  `dispatch_execution_outcome` (the single-id `approve` only checks the HTTP
  status). A step whose own run ends `uncertain` stops the run with the
  target-check advice, never with "send it again". After `already_resumed` it polls
  `GET /api/v1/approvals/{id}` for `result_state`. At every pending step
  (#5515) it prints what the step does (`reviewer_context` and
  `proposed_effect` from `GET /api/v1/approvals/{id}`: operation,
  connector with its version, target, risk level, parameters) on stderr
  and reads a line from stdin; only `yes` goes on. All steps share one
  approval sign-in, also the destructive ones (see
  "Approve needs a person's token of the approval client"). On a stop it exits non-zero and names the step and the
  steps it did not run. A refusal returns the same error and exit code the
  single-id `approve` returns. `--json` prints `{work_ref, completed,
  stopped_at, warnings, steps[]}`.
- **Console** (`ui/routes/approvals/in_order.py`, `_in_order.html`). The
  Pending tab shows **Approve group in order** when the `work_ref` filter
  names a ticket with two or more pending requests. The route reads the
  group page by page (`list_pending`, 500 rows a page) until a short
  page, so a ticket with more than 500 requests is complete. The steps
  run on the server, through the same `_commit_decision` +
  `resume_dispatch_after_approval` calls the single Approve button uses;
  after `already_resumed` it re-reads the row until `resume_result` is
  stored. Every step is approved on the session's own sign-in, like a
  single approve (see "Approve needs a person's token of the approval
  client"): the page asks for no new sign-in between steps, also not for
  a `destructive` step. Only a step that is the operator's own change of
  rights needs a fresh sign-in. When that step's approval is refused for
  its sign-in (`fresh_sign_in_required`), the run
  stops there and the modal shows **Sign in again**: the console login
  with `fresh_sign_in=1`, which comes back to the Pending tab filtered to
  the ticket. The operator then starts the run again; the steps that ran
  OK are skipped. A
  server-side loop was picked over re-opening the detail modal for each
  step: the server reads each step's run result before it goes on, with no
  round trip per step. At a dangerous or destructive step the POST returns
  the modal with that step's context and an **Approve step k and go on**
  button. That button posts `confirm_id` = the id of that one request, so a
  yes never covers another step. Every form also carries one hidden
  `step_id` for each step it lists. Before anything is approved, the POST
  reads the ticket again: when a pending request is not among the posted
  ids (it joined the ticket after the modal was rendered), the run
  approves nothing and shows the list again with a banner that names the
  new steps and marks them "new". The operator starts again from that
  list. So a run covers only the requests the operator saw. Every form in the modal carries a CSRF
  token minted for that render, and the response re-sets the cookie. The
  response fires `meho:approval-bump`, not `meho:approval-decided`, so the
  bell and the history refresh but the modal stays open.

### Structured `proposed_effect` render in the modal (#2447)

`approvals/_modal.html` renders the parked `proposed_effect` envelope
**structurally** rather than as one opaque JSON `<pre>`: a `safety_level`
badge (mirroring the ops-launcher `safety_badge` mold — error for
`dangerous`, warning for `caution`) + an `op_class` chip in the header;
a `role="alert"` warning banner when `write_capability_warning` is set
(#2331; new parks with that verdict are refused since #3542, so only older
rows carry it); an error banner when `preview_unavailable` is true, carrying
`preview_error` (#1628); a reason-keyed notice when `preview_populated`
is false (`credential_write_redacted` → elevated-risk redaction copy,
`credential_use_redacted` → the same copy, which says the call uses a credential,
`connector_did_not_populate` → a neutral "no preview" note, #2332); and a
key-value table of the operation-specific fields (the bespoke `preview`,
else the generic redaction-safe `params_echo`, #1856). The full envelope
stays available behind a default-closed `Show raw JSON` `<details>`. The
render is **generic** — no per-`op_id` branching; op semantics already
live in the server-side preview builders (`operations/_preview.py`), so
the modal just projects whatever keys the dispatcher stamped. Every key
is read via `.get` on the real dict, so a missing key degrades cleanly
under `StrictUndefined`. Template-only: no route, projection, or schema
change (`render.project_request_to_view` already passes `proposed_effect`
through verbatim).

### The approvals page on a phone (#6000)

The page works on a phone screen (about 390 px wide) and still looks the
same on a laptop. It uses the existing Tailwind and DaisyUI classes, with
the `sm:` width (640 px) as the switch point.

- **Waiting for you first.** On the Pending tab, the requests the
  signed-in person may approve come first, each with a "Waiting for you"
  badge (`data-waiting-for-me` on the row). The check is
  `approval_rights.approve_right_on_list`: the one the modal and the
  approve use, and no approve for a request that cannot run any more (a
  stale policy import, see "`policy.apply`" above). `ui/routes/approvals/waiting.py` (`WaitingFirstPager`) does the
  split; each group keeps the order the database returned (a change
  ticket's steps stay oldest first). The split runs over all pending
  requests before the page is cut (`routes._list_pending_waiting_first`),
  so a request waiting for you is on page one even behind hundreds of
  newer ones, and "Load more" goes on in the same order. The route reads
  the queue in batches of 500 (`_WAITING_SCAN_BATCH`), and the pager keeps
  only the rows the page can need, so a long queue does not fill memory.
  Each batch starts right after the last row of the batch before
  (`list_pending(after=…)`, sorted by time and then request id), not at a
  counted offset. So a request that someone decides during the scan does
  not move the rest of the queue, and the scan skips no row. The other tabs do not check the person and keep their
  order.
- **The person check can fail.** The list pages are open with the session
  alone. To know who may approve, the Pending tab also checks the
  session's sign-in (`routes._operator_or_none`, the same check the modal
  makes). When that check fails for any reason (a session that ended, a
  tenant switched in another tab, the sign-in service not reachable), the
  list shows its plain order with no badge, and logs
  `ui_approvals_waiting_order_skipped`. It never shows the badge without a
  real check.
- **Rows.** Below `sm` a row stacks: the text wraps instead of being cut
  (`[overflow-wrap:anywhere] sm:truncate`), so the person sees who asks
  for what, and the Review / View button fills the row as a large touch
  target. The status tabs wrap to a second line. The bell panel rows do
  the same.
- **Decision window.** The modal, the bell panel, the "decision recorded"
  window and the in-order window open as a sheet from the bottom on a
  phone (`modal-bottom sm:modal-middle`). In the request modal the
  decision bar (Deny / Approve and their confirm steps,
  `data-approval-decision-bar`) sticks to the bottom of the window while
  the detail scrolls, so the buttons are in reach without scrolling, also
  on a laptop for a long request. The reason field sits above the bar;
  the confirm forms still read it by id (`hx-include`). On a phone the
  two buttons are larger and share the row.

The console has no browser test harness. `test_ui_approvals_phone_layout.py`
pins the order and the markup; the look was checked in a real browser at
390 px and 1366 px wide (no sideways scroll, decision buttons in view).

## Ordered and dependent approvals (#3598)

This section is for a sender (an agent, an add-on or a script) that sends
several requests where a later step needs an earlier step to have run.
For example: write a secret, then run a build that reads it.

### What approve does

- **Approve runs the operation at once.** This is true on every human
  surface: REST `/approve` and `/decide`, the CLI, and the console. There
  is no "approve now, run later". One kind of request is different: a
  request that waits for the person who asked (it shows secret values, or
  its answer has a field only the caller gets). Approving it runs
  nothing; see "An approved secret reveal runs when the person who asked
  fetches it" above.
- **Each request stands alone.** The queue has no idea that one request
  depends on another. No order is stored on the row. Nothing stops a
  person from approving step 3 before step 1. Step 3 then runs first and
  fails, for example because its secret or folder does not exist yet.
- **A failed run stays failed.** When the run after an approval fails, the
  request stays `approved` (`result_state` is `failed`). Approving it again
  returns `409`. MEHO does not try the run again by itself.

The oldest-first views and step numbers (#3596, "Chains of requests under
one change ticket" above) help the approver see the order. They do not
enforce it. So the **sender** must make the order safe. Use one of the two
patterns below.

### Pattern 1 (preferred): send the next step only after the last one ran

Send step N+1 only after step N was approved **and** ran without error.
Then the queue never holds two steps of the chain at the same time. Nobody
can approve them in the wrong order, because the later step does not exist
yet. This is the strongest guarantee.

How to wait for step N:

1. Poll `GET /api/v1/approvals/{id}/result`. Only the sender of the
   request can read it ("Surfacing the approved dispatch's result" above).
2. Wait until `status` is `approved` **and** `result` is not `null`.
   `result` stays `null` until the run has stored its result.
3. Check `result.status`. Only `ok` means the step worked. A stored result
   can also carry a failure (`error`, `denied`, ...). Then stop the chain.
4. Stop the chain also when `status` is `rejected`, `expired` or
   `withdrawn`.

Do not treat the `approval.approved` step event as proof that the step
worked. It only says that a person approved. Use it to know when to read
`/result`, then check the result.

An agent run does **not** give this guarantee by itself. It waits at each
approval for the decision, not for the run. Only one caller may run an
approved request (`claim_resume`, #2293). When the waiting agent wins, it
runs the step itself and gets the result. When an operator surface such as
`/decide` wins, the agent gets `already_resumed` at once
(`agent/approval_wait.py`), while the operator's run may still be going.
So an agent that sees `already_resumed` must still poll `/result` and
check `result.status` is `ok` before it sends the next step.

### Pattern 2: one change ticket, sent in order, approved with the ordered group action

Send all steps of the chain with the **same `work_ref`** (the change
ticket; the `work_ref` argument of `call_operation`, or `--work-ref` on
`meho operation call`). Send them **in dependency order**, one chain per
`work_ref`. Then "oldest first" is the same as "dependency order", and
the step numbers ("step k of N") are right.

Then tell the approver to use the ordered group action. It ships with
#3597: the CLI verb `meho approvals approve --filter-work-ref <ref> --in-order`
(`--filter-work-ref` picks the group; the global `--work-ref` flag only
tags new requests with a change ticket)
and an "Approve group in order" action in the console. It approves the
group oldest first, one request at a time. It stops at the first step that
fails, is refused, or was rejected or expired. Each request still gets its
own decision, its own audit row and its own checks; it is not a bulk
approval. #3597 also warns when oldest first may not be the right order:
when the group has requests from more than one requester, or when two
requests have the same creation time (MEHO then cannot tell which comes
first).

Rules for pattern 2:

- One chain per `work_ref`. Two chains in one ticket mix their steps.
- Send the steps in dependency order. If you send them in another order,
  "oldest first" is the wrong order.
- Never hand the approver an unordered set of requests whose order lives
  only in a chat message. A surface with a different sort order defeats it.

### When a step fails after approval

Pattern 1 never sent the later steps, so there is nothing to undo. With
pattern 2 the ordered group action stops at the failed step and leaves the
later steps pending.

The failed request itself cannot run again: approving it again returns
`409`, and its one run is used up. Fix the cause, then send a new request
for that step. It needs a new approval. Running an approved request again
after a failed run is tracked in #5417.

## Approval step events (no Broadcast events)

Approvals publish **no Broadcast events** any more (#3758). The old
`approval_queue.publish_approval_event` is gone. Waiters, the approvals
bell and the console read the stored approval row instead.

What is left is one **add-on step event** per lifecycle step (#3027). It
goes only to the paired add-on that sent the request: the owner is the
request's `principal_sub`. `approval_queue.record_approval_step_event`
writes it. It is fail-open (a failed write never blocks the decision), and
every call site writes it **after** its transaction commits, so an event
never outlives a failed transaction. When the requester is not a paired
add-on, nothing is written. The add-on reads its events from `GET
/api/v1/addons/pairings/{name}/events?after=<seq>` (see
[addon-step-events.md](addon-step-events.md)).

| Stage | Event kind | Call site |
|---|---|---|
| Create | `approval.pending` | `operations/dispatcher.py::_handle_needs_approval`; `operations/composite.py::enforce_subop_policy` (a step of a multi-step operation waits for approval) |
| Approve | `approval.approved` | `api/v1/approvals.py` (`/approve`, and `/decide` through `_capture_operator_decision`); `ui/routes/approvals/routes.py` (console) |
| Reject | `approval.rejected` | `api/v1/approvals.py` (`/reject`, `/decide`); `ui/routes/approvals/routes.py` (console) |
| Expire | `approval.expired` | `operations/approval_expiry.py::_sweep_one_tenant` (the periodic sweeper) and `::expire_approvals_from_older_release`; `operations/dispatcher.py::_handle_needs_approval` (a late retry with the same idempotency key finds its request still `pending` past the deadline) |
| Withdraw | `approval.withdrawn` | `api/v1/approvals.py` (the sender takes the request back, #4987) |

Payload: `approval_request_id`, `decision`, `connector_id`,
`approval_op_id`, `work_ref`. An `approval.pending` event of a request
that shares its `work_ref` with other pending requests also carries
`chain_step` / `chain_total` (#3596). The event's `audit_id` is the
decision row's primary key (FK to `audit_log.id`).

`approval.approved` says that a person approved. It does **not** say that
the run worked. To learn that, read `result_state` / `resume_outcome` on
the request, or the result on `/result` (see "Ordered and dependent
approvals" above).

## Notifications

When a request waits for approval, MEHO sends a push message to the phones
and laptops of the people who may approve it. When the request is decided,
a second message with the result replaces the first. A person switches the
messages on per browser on the account page
([ui.md, "Approval notifications"](ui.md#approval-notifications)). The
whole feature is off until an admin sets `WEB_PUSH_ENABLED`.

**When.** `record_approval_step_event` calls
`web_push.send.notify_approval_step`. Every caller runs that function only
after the transaction with the audit row has committed (table in
[Approval step events](#approval-step-events-no-broadcast-events)). So a
message never goes out for a request whose audit row did not commit. The
call only starts a background task and returns at once: the request never
waits for a push service, and a failed send never changes the request.

| Step | Message |
|---|---|
| `pending` | "An approval waits" |
| `approved` / `rejected` / `expired` / `withdrawn` | "Approval approved" (and so on), with the same tag, so it replaces the first message on the device |

**Who gets it.** The login groups are in the login token, not in the
database. So each subscription keeps the person's login facts in its tenant:
`tenant_role`, `approver`, `self_approver`, `platform_admin`, and when they
were read (`facts_read_at`). MEHO reads them from the login when the person
switches the messages on, at each console sign-in (also when they pick a
tenant), and each time they open the account page. No default group sets
`approver` or `self_approver`: a login in MEHO-Approvers or
MEHO-SA-Operators stores both as false. MEHO does not read the `approver`
claim of the token. No role gives the flag today; roles that customers
define come later. Migration `0177` set
both flags to false on the rows that existed at the upgrade; the next
sign-in stores the person's current flags.

For each request, `web_push/recipients.py` builds a person from each row's
facts and asks `approve_right_any_status` (`operations/approval_rights.py`)
whether that person may approve the request. That is the same rule as the
approve: the group rule for `dangerous` and `destructive` changes, the
own-change rules, the rule for a change of rights (only an admin, in the web
console), and
the role an operation needs from its approver (for example `tenant_admin`
for `targets.register`). It only leaves out the "still pending" check, so
the decision message goes to the same people as the first message.

Only subscriptions of the request's tenant count. A row whose facts are
more than 7 days old gets no message, because the person's groups may have
changed since. Rows made before the facts columns (migration `0161`) get no
message until the person signs in again. This is only the list of who gets
a message: the approve itself checks the person again, as always.

**What the message holds.** A JSON object with `title`, `body` (the tenant
name and the request id), `tag` (`approval-<request id>`) and `url`
(`/ui/approvals`). Never the operation, the parameters or the target. It is
encrypted for each browser (RFC 8291, `aes128gcm`; `web_push/encryption.py`),
so the push service cannot read it. The request carries a token signed with
the push key (RFC 8292, `Authorization: vapid t=..., k=...`), whose `sub` is
`BACKPLANE_URL` when that is an `https://` address. Other headers: `TTL`
(one day), `Urgency: high`, and `Topic` (the request id), so the result
also replaces a first message that the push service has not delivered yet.
The service worker shows the notification; a click opens the approvals page
of this MEHO, never another address.

**Rate limit.** A person gets at most one "An approval waits" message per
tenant per 30 seconds (`RATE_LIMIT_SECONDS`). The messages held back in that
time become one summary at its end, sent only to the person's browsers of
that tenant: "N more approval messages. Open the
approvals page." (tag `approval-summary`). A decision goes out at once only
to a person who got the "An approval waits" message of that request, because
it replaces that message. For everyone else a decision counts against the
same limit, so a burst of decisions (for example many requests expiring at
once) gives one message and one summary, not one message per request. MEHO
remembers up to 1,000 such requests per person and tenant (the oldest are
forgotten first). The limit is kept in memory, per process.

**Order.** The steps of one request go out in the order they happened. Each
step waits until the step before it of the same request was sent. So a
first message that was slow can never arrive after the result and replace
it. The order is kept in memory, per process. So with `replicaCount`
above 1 the rate limit and the order hold only inside one copy; the
user guide (`docs-site/guides/phone-and-laptop.md`) and
`docs/deploying.md` (`webPush.*`) say so where the feature is turned on.

**Network.** MEHO needs outbound HTTPS to the hosts of the allow-list
(`web_push/endpoints.py`). The install docs list them for firewall teams:
`docs-site/install/index.md`, "Push services for approval notifications".
Why web push, and what leaves the network:
[the decision record](../decisions/2026-11-15-approval-notifications-through-web-push.md).

**Where messages go.** Only to the browser makers' push services: the
endpoint is checked again before each send, not only when it was stored.
Redirects are not followed, and each send has a 10 second timeout. A push
service that answers 404 or 410 (the browser dropped the subscription)
gets the row deleted. When that delete fails (the database is down),
MEHO logs `web_push_gone_not_removed` and the other sends of the step go
on; the row goes at the next 404 or 410. Other errors are logged and the
row stays. Logs name
the row id, the person, the push service and the status or the error type.
Never the endpoint or a key.

Tests: `tests/test_web_push_send.py` (a fake push service that decrypts
each message), `tests/test_web_push_service_worker.py`.

## Audit rows

Two rows per request lifecycle (the synchronous-audit invariant). A
withdrawn request has a withdraw row instead of a decision row:

| Row | `path` | `status_code` | Written by |
|---|---|---|---|
| Request | `approval.request` | `202` | `create_pending_request` |
| Decision | `approval.decision` | `200` (approved) / `403` (rejected) / `410` (expired) | `approve_request` / `reject_request` / `expire_stale_requests` |
| Withdraw | `approval.withdraw` | `200` | `withdraw_request` (#4987) |

### Who the payload names

`_write_audit_row` writes the people of a row in clear pairs. Each id
stands next to the name of the same person:

| Payload keys | Person |
|---|---|
| `principal_sub` / `principal_name` | The person who acted on this row. The same person as the row's `operator_sub` column: the requester on a request, withdraw or result row; the reviewer on an approve or reject row; the expiry login on an expiry row. |
| `requester_sub` / `requester_name` | The person who asked for the operation (`approval_request.principal_sub` / `principal_name`). `requester_name` is left out when the request has no name. |
| `reviewed_by` / `reviewed_by_name` | Only on an approve or reject row: the reviewer. `reviewed_by_name` is left out when the reviewer has no name. |

The other rows that `_write_audit_row` writes (refused resume, re-run,
outcome check, reveal fetch, restart recovery) follow the same rule. The
standing-grant row (`service_grants._record_grant_use`) and the run
approval row (`run_approval_gate`) name only the caller, in
`principal_sub`.

**Rows in the older form.** Older rows have no `requester_sub`: their
`payload.principal_sub` is the requester, while `payload.principal_name`
is the person who acted. The audit log is append-only, so these rows stay
as they are. The readers show them through
`audit_query/approval_payload.py:approval_payload_view`: every such row
with an `approval_request_id` shows the requester's id in
`requester_sub`, and `principal_sub` shows the row's `operator_sub`. This
holds also when the requester acted on the row (a request, withdraw or
result row, or a self-approval), so every reader finds the requester in
`requester_sub`. Two readers use it: `audit_query/query.py:_build_audit_entry`
(the audit REST API, `meho audit query` / `show` / `replay`, the MCP audit
tools and the session replay) and the console's audit row drawer
(`ui/routes/audit/routes.py:_build_drawer_context`). A row with a
`requester_sub` key is never read as the older form, also when its value
is `null`.

### Session-replay lineage (#2086)

The park → decide → execute chain reconstructs as **one subtree** on the
G8.2 replay surface (`GET /api/v1/audit/sessions/{id}/replay`), which
anchors on `audit_log.agent_session_id` and walks `parent_audit_id`.
Before #2086 every row in the chain carried NULLs for both, so an
approval-gated dispatch was invisible to replay (`{root: [],
row_count: 0}`) even with `MCP_REQUIRE_SESSION_ID=true` — the
approve/resume surfaces run on a *different task* (the approver's
request) than the parking dispatch, so the session contextvars bound at
the parking boundary are gone by decision time.

The fix follows the `work_ref` durability mold (#1659): persist at park,
re-hydrate later. Two columns on `approval_request` (migration `0053`):

- `agent_session_id` — the parking session, resolved at
  `create_pending_request` time by
  `operations/_audit.py::resolve_agent_session_id()`:
  `agent_session_id_var` (agent-run loop) first, then the MCP
  transport's `mcp_session_id` structlog contextvar (a direct operator
  dispatch over MCP). NULL outside any session.
- `request_audit_id` — the `approval.request` audit row's id
  (pre-generated so it can land on the row in the same transaction).

`approval_queue._write_audit_row` reads both off the row (never the
approver's contextvars): the request row anchors on the session with no
parent (chain root); decision rows anchor on the same session and
parent-link to `request_audit_id`.

The executed-dispatch row must also carry `parent_audit_id` for the
chain to replay as one subtree, and both resume paths bind it:

- **Operator surfaces** (REST `/approve` + `/decide`, UI) —
  `resume_dispatch_after_approval` →
  `_dispatch_resume_with_bound_context` re-binds `agent_session_id_var`
  \+ `parent_audit_id_var` (token-scoped, alongside `work_ref_var`)
  around the `dispatch(..., _approved=True)`, because the approver runs
  on a fresh task whose contextvars are unset.
- **In-process agent-run resume** (#2323, completing #2086) — the
  agent waiter
  (`agent/approval_wait.py::_resume_approved_or_already_resumed`)
  re-dispatches on the agent's *own* task, where `agent_session_id_var`
  is still bound but `parent_audit_id_var` holds the original top-level
  value (`None` for a plain tool call). It loads the parked row's
  `request_audit_id` (tenant-isolated `get_request`) and binds
  `parent_audit_id_var` around `call_operation_with_approval`, so the
  agent-run chain no longer orphans its executed dispatch as a second
  root.

Net result on either path: >= 3 session-anchored rows per approved
chain, tree shape `approval.request` → {`approval.decision`, `<op_id>`}.
Pre-0053 rows keep NULLs and simply stay out of replay (the pre-fix
behaviour).

### Composite-child park lineage (#3348)

A **composite** that fans out to a governed write can park a *child*
sub-op rather than itself. Two seams reach the park:

- the recursive `dispatch_child` seam (`get_dispatch_child`), which
  re-dispatches the child through `dispatch()` and hits
  `_handle_needs_approval`; and
- the direct-session `enforce_subop_policy` seam
  (`operations/composite.py`, #2254), which a write composite migrated
  off `dispatch_child` calls **before** each governed sub-call and which
  parks via its own `create_pending_request`.

On either seam the parked child's `approval.request` audit row must
carry `parent_audit_id` = the **composite dispatch's own `audit_id`**, so
the G8.2 replay walk can attribute the fanned-out write to the composite
that issued it — the same linkage the approval entry surfaces through its
`request_audit_id` anchor. `create_pending_request`'s audit writer reads
that value from `parent_audit_id_var` (the row being written *is* the
`request_audit_id` row, so it takes the contextvar rather than
self-parenting — see the `stored_parent`/`else` branch in
`approval_queue._write_audit_row`).

The contextvar is bound for the **whole composite handler body** in
`operations/_branches.py::dispatch_composite` (bound to the composite's
`audit_id`, token-reset in `finally` before the dispatcher writes the
composite's own DISPATCH row, so the composite never self-parents). The
recursive seam additionally binds it internally per child dispatch;
binding at the handler-body boundary is what extends the same linkage to
the **direct** seam. Before #3348 only the recursive seam bound it, so a
service principal whose composite parked a child on the direct seam wrote
`parent_audit_id = NULL` — an orphan approval the replay walk could not
tie back to its composite.

A composite which returns the child's `awaiting_approval` result
**verbatim** (the usual write-composite shape) gets its own DISPATCH row
from the dispatcher since #4275: an `operation_execution` row with
`result_status="awaiting_approval"` under the composite's `audit_id`,
saved last, after the handler returns. The child's `approval.request` row
records that id as its parent, so the parent row exists once the call
returns. The composite's row keeps `awaiting_approval` forever; the
approved work gets the second run's row, whose parent is the
`approval.request` row. See "Results a handler returns" in
[`audit_query.md`](audit_query.md). Reproducing the whole composite step
on approve is a separate concern (#3351, below).

### Composite-child resume: re-enter the parent, not the child key (#3351)

A parked composite **child** cannot be resumed by re-dispatching its own
stored `op_id`. `enforce_subop_policy` records the sub-op's *governance
key* + identity-only gate params, and that pair is not a dispatchable
descriptor call:

- a VI-JSON vim child (`POST:/Folder/{moId}/CreateVM_Task`,
  `POST:/VirtualMachine/{moId}/ReconfigVM_Task`, …) requires a `{moId}`
  path var the gate params omit and carries no assembled `ConfigSpec`
  body (the composite builds the wire body separately, after the gate),
  so the generic re-dispatch fails `invalid_params` / `connector_error`;
- a REST `?action=` child (`POST:/vcenter/vm/{vm}/power?action=start`)
  bakes the action verb into the `op_id`, and that keyed form has **no
  ingested descriptor**, so the generic re-dispatch returns `unknown_op`.

Before #3351 the resume re-dispatched the stored key regardless, so the
approve produced a red resume row that executed nothing and still burned
the exactly-one-resumer claim (`resumed_at`), leaving the op
un-resumable. The only thing that "worked" was an out-of-band orchestrator
re-running the whole blueprint step after the decision — and even that
re-parked, because the approval did not clear the sub-op gate.

The fix re-enters the **parent composite** on resume:

- `dispatch_composite` binds `composite_dispatch_var` = the composite's
  `(op_id, params)` for the handler body (co-located with the
  `parent_audit_id_var` bind above). `enforce_subop_policy` reads it and
  stores it on `ApprovalRequest.resume_parent`
  (`{"op_id": …, "params": …}`, migration `0099`) at park time. NULL for a
  direct-op park.
- `resume_dispatch_after_approval` sees `resume_parent` and re-dispatches
  the **parent composite** (`_approved=True`, so its top-level gate is
  skipped) instead of the sub-op key, with `composite_resume_var` set to
  the approved sub-op's `(op_id, params_hash)` **and**
  `composite_resume_scope_var` set to the same pair (the scope var is not
  consumed on the match, so the guard below can still see it is inside a
  resume after the approved sub-op has cleared).
- On that re-run, `enforce_subop_policy` matches `composite_resume_var`
  and clears the one approved sub-op (auto-executes) instead of
  re-parking — reproducing the whole governed step through the normal
  dispatch path. The match is on `(op_id, params_hash)`, so the clear pins
  to the exact entity approved and consumes the var.

#### The actual contract: one resume completes the composite (#3351 review B1, #3980)

The resume does **not** re-park "one gate at a time". A person approved
the run, so its remaining internal steps on the approval card go ahead
under that approval (`run_step_rules.run_step_wait_reason`). A run counts
as approved while the dispatcher runs it with `_approved=True` (it binds
`approved_run_var`) or while `composite_resume_scope_var` is set (the
re-entry of an approved step). Then a step on the card whose gate says
`NEEDS_APPROVAL` goes ahead, unless it keeps its own approval by the rules
in [Steps of an approved multi-step operation](#steps-of-an-approved-multi-step-operation).
A step that is not on the card waits for its own approval. A `DENY` stays
a deny. The same holds for a child operation the composite runs through
`dispatch_child`: the child's own `dispatch()` asks the same rule right
after its policy gate. A credential step or child waits for its own
approval, also when the rights of the person who approved the run would let
it run: the step's gate and the child's `dispatch()` turn an
`AUTO_EXECUTE` into a wait. This holds whoever runs the
resume and however the approval was given: a web click, or the command
line with a fresh sign-in (#3979). It matters since #3980: a reviewer's
token, and a `dangerous` step in the web interface, would otherwise wait
again. So a multi-step composite (e.g. `vm.create` with
`power_on_after_create=True`, which parks at create then powers on)
completes in a **single** resume, each step running exactly once. The
invariant is explicit: **every governed sub-op of a composite that must
finish in one resume is a step on the approval card that does not keep its
own approval** (the rules above).

A later step that keeps its own approval waits for it, also during a
resume. The steps the run already did are
stored with that new request, so its resume sends none of them again. See
the next section. A child call that waits is its own request: its approval
runs only the child, and the multi-step run does not go on.

#### How a multi-step run goes on after an approval

MEHO never sends a step of a multi-step operation twice. The approval of
a step runs the operation again from its first step, so MEHO keeps a record
of the steps each run went through (`operations/composite_steps.py`):

- **Recording.** `dispatch_composite` binds one `StepJournal` for each run
  of a composite handler (`composite_step_journal`). Each step gets an
  entry with its connector, op id, target and params hash. The target is
  kept as its id (`step_target_key`), or its name when it has no id.
  Its status:
  - a `dispatch_child` call: `started` before it runs, then `done` with
    the `OperationResult` the composite got back;
  - a `run_governed_subop(..., call=...)` call: `started` after the gate
    lets it go ahead, then `done` with what `call` returned;
  - a step that only `enforce_subop_policy` checks: `started`. The seam
    does not see the handler's own call, so this step never has a stored
    end.
  A result is kept only when the step's operation does not read, write,
  make or use a credential (its class from `classify_op` is not
  `credential_read`, `credential_mint`, `credential_write` or
  `credential_use`, and its
  answer does not hide its values, `hides_secret_values`), and the result
  is JSON and holds no secret-named value, also no number under a secret
  name (`scrub_secret_fields` with `hide_numbers=True`); otherwise the
  entry stays `started`. A `call`
  that raises leaves its entry `started` too.
- **Credential steps.** MEHO never stores the result of a credential step,
  and never a credential value. The entry holds only the connector, op id,
  target and the keyed params hash. The rule:
  - A step that **writes, makes or uses** a credential (`credential_write`,
    `credential_mint`, `credential_use`) and ended well becomes
    `done_no_result`. "Ended
    well": the `call` of `run_governed_subop` returned, or the
    `dispatch_child` result is `ok` and not `execution_outcome:
    "uncertain"`. The entry says only that the step is finished.
  - A step that **reads** a credential (`credential_read`, or an answer
    that hides its values) is `run_again` only when both hold:
    - the read is on the short list of reads that only read, and change and
      store nothing on any system (`_READS_SAFE_TO_SEND_AGAIN`:
      `vault.kv.read`, `vault.kv.list`, `vault.kv.compare`,
      `vault.kv.read_hidden`);
    - its policy let it go ahead with no person: the verdict was "go
      ahead", and no person's approval cleared it (its own, or the approval
      of the run). For a `dispatch_child` read the dispatcher tells the
      record when the approval of the run let it go ahead
      (`mark_child_cleared_by_person`).
  - Every other credential read stays `started`, like a change with no
    stored result: a read that is not on the list (some reads also store a
    value, for example `k8s.secret.read_to_ref` writes the value it reads
    to Vault), and a read that a person approved. Its result is not stored
    either. A resume does not send it again.
  - A credential write whose end MEHO does not know (the call raised, a
    timeout after it was sent, an error or `uncertain` result) stays
    `started`, like any other step.
- **Storing.** When a step waits, the record goes on the new request as
  `resume_parent["steps"]` (left out when it is empty). Like the rest of
  `resume_parent` it is internal and never shown. For a credential write
  it is inside the encrypted copy of the run input.
- **Replaying.** `composite_resume_binding` hands the stored steps to the
  first run of that composite (`composite_resume_steps`). For each step,
  `StepJournal.take` looks for the first entry in the rest of the record
  with the same connector, op id, target and params hash. A step with such
  an entry is not sent again. The step gets a copy of the stored entry,
  so a handler that changes the result does not change what a later wait
  stores:
  - `done`: it returns the stored result (`run_governed_subop` gives
    `SubopStep(value=<stored>, replayed=True)`, `dispatch_child` gives the
    stored `OperationResult`);
  - `done_no_result`: the step is not sent again and gives back no result
    (`run_governed_subop` gives `SubopStep(value=None, replayed=True)`,
    `dispatch_child` gives an `ok` `OperationResult` with `result=None`
    and `extras["result_kept"] = False`). A later step does not get the
    credential step's answer on a resume;
  - `run_again`: `run_governed_subop` and `enforce_subop_policy` first
    check the read's policy again (`apply_step_policy` and `policy_gate`,
    the same check as a first send). Only when the answer is "go ahead"
    with no person is the read sent again, with the same target and params.
    An approval of the run does not count here. Any other answer (it must
    wait, or it is denied) stops the run with
    `composite_resume_read_not_sent`, which names the read, and the read is
    not sent. A `dispatch_child` read runs through the dispatcher again,
    with its normal checks, but the approval of the run does not cover it
    (`child_read_sent_again`): when its policy now needs a person, the
    dispatcher refuses it with a `denied` result that names
    `composite_resume_read_not_sent`. The new answer goes to the handler
    and is not stored. A stored `run_again` entry whose operation is not on
    the list is taken as `started`;
  - `started`: the run stops with `composite_resume_step_outcome_unknown`
    (`execution_outcome: "uncertain"`, `retry: false`). MEHO does not know
    if that change happened. For a credential read a person approved, the
    run stops with `composite_resume_read_not_sent` (`retry: false`), which
    names the read: MEHO does not send it again under another approval.

  **What the approver's card shows when a read runs again.** The card of
  the waiting step shows that step and its params. The read is
  not on the card. On the run after the approval MEHO reads again, and the
  approved step goes ahead only when its params are exactly the ones on the
  card (the params hash). When the new answer of the read changes those
  params, the approved step does not match: the run stops with
  `composite_resume_repeats_write` and the step is not sent. So the
  approved step runs only with the values on its card. A later step of the
  run, after the approved one, may use the new answer of the read.
- **Before the approved step.** Until the approved step has run, every step
  must come from the record. A governed step that is not in it, and is not
  `after_main_effect`, is refused before it runs
  (`composite_resume_repeats_write`). So is a `dispatch_child` step, unless
  the approved step is `after_main_effect` (that composite continues there
  on its own and may read on the way).
- **A wait after a step with no stored end.** When a step would wait and
  the record already holds a step with no stored end (`started`), the run
  after that approval could only stop at that step. So MEHO asks no person
  and stops at once with `composite_resume_step_outcome_unknown`. Not for an
  `after_main_effect` step: its run after the approval continues at that
  step and does not reach the earlier one. A finished credential write
  (`done_no_result`) and a listed credential read that needed no person
  (`run_again`) do not stop a later wait; a credential write with no known
  end does. Every other credential read (not on the list, or a person
  approved it) also stops a later wait at once, with
  `composite_resume_read_not_sent`: the error names the read and the step
  that would wait, and no approval request is made. So such a read reaches
  the target once in the whole run.
- **A second wait.** A step that needs its own approval during a resume
  waits again. Its request stores the whole record so far: the replayed
  steps, the approved step and the steps after it. Two, three or more
  waits in one run each send every change once.
- **A rejected approval** runs nothing: no resume starts.
- **No re-run.** A request of a step of a multi-step operation
  (`resume_parent` set) never runs again through
  `POST /api/v1/approvals/{id}/rerun`: it is refused with
  `multi_step_run`, and the requester starts a new run of the operation.

What a composite author does: run each change of a composite that can go on
after an approval through `run_governed_subop`, and use the `value` it
gives back (it is the stored result on a resume). A composite that keeps
`enforce_subop_policy` plus its own call still never sends a step twice,
but a later step of it that needs approval stops the run at once, with no
approval request.

The same holds on every resume path: the person's approval in the console,
REST, MCP or CLI, the agent that waited (`agent/approval_wait.py`), and a
scheduled run (its request is approved and run on the person's path). Tests:
`test_operations_composite_steps_resume.py` and
`test_operations_composite_credential_steps_resume.py` (through the real
dispatcher, counting each request that reached the target).

#### Continuing where it stopped (#4217)

Some steps run after the composite's main change already exists: the
rename or power-on of a VM that was just deployed, the delete that cleans
up a failed deploy, or `vm.create`'s rollback delete. Running the whole
composite again for such a step repeats the main change (it deploys a
second VM). So these steps tell the seam two things:

- `resume_state`: JSON the composite saves on the approval row, under
  `resume_parent["state"]`. During the re-run, `composite_resume_binding`
  binds it on `composite_resume_state_var`, and the composite reads it with
  `composite_resume_state(op_id)` (only the parent composite gets it). The
  composite uses it to continue at the step that waited, with the same
  parameters, so the approved sub-op still matches its stored parameter
  hash. The state must pin what the step acts on: the object id, or the
  resolved parameters. It must not hold a name the re-run would look up
  again, because by then the name may point at something else, and the
  step would no longer be the one the person approved.
- `after_main_effect=True`: this step runs after the main change. The row
  stores `resume_parent["after_main_effect"] = true`.

**Waiting again.** Such a step may wait for approval during a re-run, like
any other step (see "How a multi-step run goes on after an approval"). Its
own re-run continues at that step.

**Who the new request belongs to.** A step that waits again during a
re-run gets a new approval request. So does a child call (`dispatch_child`)
that waits for its own approval. That request names the requester of
the request being re-run (`principal_sub`, `principal_act`,
`principal_name`), not the reviewer who runs the re-run. Both resume paths
pass that requester to `composite_resume_binding`, which binds
`resume_requester_var` for every approved re-run: the re-run of a step's
request and the re-run of a call approved as a whole.
`enforce_subop_policy` (a step) and the dispatcher's own wait
(`_handle_needs_approval`, a child call) hand it to
`create_pending_request(requester=...)`. So the reviewer path and the agent
path save the same requester.

Because the request names the caller who started the run:

- only that caller reads its result (`GET /approvals/{id}/result`); the
  person who approved an earlier step does not;
- the rule "a second person must approve" checks the caller who started
  the run. That caller may not approve the waiting child call of their own
  run, unless an Admin's self-approval rule covers it. The person who
  approved an earlier step may approve it like any other approver of that
  risk level;
- the card's requester record (`permission_preflight["requester"]`, the
  check of a write on a second target) is the record of the caller who
  started the run. `requester_policy_preflight` rebuilds that caller from
  the run's requester record and checks their policy, not the policy of the
  login that runs the re-run. An agent's request keeps its record under
  `agent_requester_record`; a person's or a service login's request, and
  the child request of a run they started, keep it only under
  `requester_record`. `requester_of` reads only these two keys, so a
  `requester` block that an operation puts on the card itself (for example
  the policy operations) is never the record of who asked. Both keys are
  internal: the REST and MCP approval tools leave them out.

**The risk, and the two checks that limit it.** With the guard relaxed, safety
depends on the composite: its re-run must really skip every earlier write.
Two checks in `enforce_subop_policy` stop a composite that gets this wrong:

- `after_main_effect=True` without `resume_state` is refused
  (`composite_resume_state_missing`), in every run, before the policy
  check. Without state the re-run could only start from the beginning.
- During a re-run, until the approved sub-op has cleared, any other
  governed step that is not a stored step of the earlier run and not itself
  `after_main_effect` is refused before it runs, whatever the policy
  verdict (`composite_resume_repeats_write`).

An earlier step that is itself marked `after_main_effect` (for example a
second removal in the same cleanup) and is in the stored record is not sent
again. One that is not in the record may run, so only mark steps that are
safe to run again. Reads a composite makes on its own connector session are
not checked.

Steps that use the switch today: in `vm.deploy_from_library` the rename,
the power-on, the cleanup VM delete and the vApp destroy; in `vm.create`
the rollback delete; in `vm.import_from_library` the power-on. Tests:
`test_operations_subop_policy_gate.py` (the seam checks, on their own) and
the `#4217` tests in `test_connectors_vmware_rest_composites_write_e2e.py`
(through the real dispatcher, including three approvals in a row where
each write runs once).

A direct (non-composite) park is unchanged — `resume_parent` is NULL, so
the resume keeps the generic re-dispatch of the stored `op_id`.

#### The approved run acts on what the approver saw (#5202)

A park stores the request's parameters (hash-pinned) and the preview its
builder computed (`proposed_effect.preview`). The re-run gets only the
parameters. When a parameter is a *name* that the preview resolved to an
id, a re-run that looks the name up again may act on another object than
the one the approver saw (a rename, or a deleted and re-created item).

So `composite_resume_binding` also binds, for every park (direct or
sub-op) and for the whole re-run, `approved_preview_var`
(`operations/_preview.py`) with the parked op id and the stored computed
preview (`{}` when the park stored none). A handler reads it with
`approved_preview(op_id)`:

- `None`: an ordinary dispatch, or the re-run of a different op (a sub-op
  park re-runs its parent composite, which must not read the sub-op's
  preview as its own). The handler resolves live.
- a dict: the approved run of this op. The handler must act on what the
  preview shows, and refuse (send nothing) when the preview shows no id,
  because the approver then saw no object at all.

First user: `vmware.composite.vm.cdrom.mount_library_iso`, whose mount by
item name reads the pinned `library_item` from its preview and answers
`item_not_pinned` without it. Tests:
`test_resume_binding_hands_the_approved_preview_to_the_parked_op` in
`test_operations_subop_policy_gate.py` and the `after_approval` tests in
`test_connectors_vmware_rest_composites_cdrom_library_iso.py`.

#### Both resume surfaces read `resume_parent` (#3421)

Two code paths can resume a request that waits for approval, and both
handle a composite (multi-step operation) sub-op the same way:

- the operator surface, `resume_dispatch_after_approval`
  (`operations/approval_queue.py`);
- the in-process agent waiter, `_resume_approved_or_already_resumed`
  (`agent/approval_wait.py`).

Both call one helper, `composite_resume_binding` in
`operations/approval_queue.py`. When the row has a `resume_parent`, the
helper returns the parent composite's `(op_id, params)` and sets
`composite_resume_var` and `composite_resume_scope_var` to the approved
sub-op while the parent runs again. When `resume_parent` is NULL it returns
`None` and sets nothing. Because both paths share it, they cannot drift
apart. `test_operator_and_agent_surfaces_resume_the_same_row_identically`
checks that both paths run the same row the same way.

What the agent waiter does:

- **Composite sub-op waiting for approval.** It runs the parent composite
  again (`_approved=True`) with the row's `connector_id`, the parent `op_id`
  and the parent params. It keeps the rest of the agent's original call
  (`work_ref`, …). The approved sub-op clears its gate and runs once. Before
  #3421 the waiter re-sent the agent's call without clearing the sub-op, so
  the sub-op created a second request and nothing ran.
- **Target check.** The re-run uses the target the row saved by id
  (`rehydrate_resume_target`, the same check the operator surface runs), not
  the target name from the agent's original call. This holds for a composite
  sub-op and for a direct request. While the request waited,
  that name may have moved to another target: the target was renamed, or
  deleted and a new one created with the same name. Loading by id means the
  approved write can only run against the original target. If the saved
  target no longer resolves (soft-deleted or revoked), or its connection
  settings changed since the request was made (`target_changed_since_approval`
  or `target_gone_since_approval`,
  see [An approval covers one target and one preview](#an-approval-covers-one-target-and-one-preview)),
  the waiter returns a `denied` envelope and runs nothing. The refusal
  takes the one-resumer claim, deletes the stored run input, writes one
  audit row and is stored as the run result, like the release refusal.
  When another caller (usually the console) took the claim first, the
  waiter reads the request again and returns the stored result of that
  caller's run: its refusal, or the result of the run. No stored result
  yet gives an `already_resumed` envelope that says the outcome is not
  known; the waiter never answers that the operation ran.
  Covered by `test_composite_resume_uses_saved_target_when_name_was_reassigned`
  and `test_composite_resume_fails_closed_when_saved_target_deleted_and_name_reused`
  (unit) and the two `test_agent_waiter_composite_resume_*` tests (end to
  end).
- **Per-call `fqdn`.** The agent's call may name a `fqdn` in its `target`
  dict: the virtual host the connector sends as the HTTP Host header and
  the TLS server name. It must be a plain host name: labels of letters,
  digits and hyphens (an IPv4 address is one), or an IPv6 address with no scope suffix in
  brackets (`is_plain_host_name` in `targets/host_name.py`, checked
  where every call, preview and check takes the target). Any other value,
  also one with a port, a user part, a path or a query, is refused with
  `target_host_invalid` before anything runs; the audit row says
  `target_host: refused`, and the value is stored nowhere. A call that
  waits for approval records the host.
  - Every request records its target's host on its card
    (`call_target: {"fqdn": <the host the call named, or null>}`; the host
    is recorded also when it is the stored one), and the target hash of the
    request (`target_hash`) is made with that host. The card shows it as
    "Host".
  - A step's request also records the target of its parent
    (`resume_parent["target"]`: its id, the host its call named or null,
    and its hash), inside the check value of the parent.
  - THE ONE RULE (the module text of `operations/approval_resume_checks.py`):
    every run after the approval (the agent's wait, the console resume, the
    re-run, and a step) loads each target by its recorded id, gives it the
    recorded host only when the call named one, and runs only when the
    hash of that target is the recorded hash. A step is checked with its
    own record and runs its checks on its own target; its parent runs again
    on the parent's own recorded target. When the call named no host, the
    stored host at the run is compared, so a changed stored host is refused
    (`target_changed_since_approval`). The check of the approved call itself
    (`_is_the_call` in `operations/approved_run_rights.py`) compares the
    same hash, so the same target with another host is not the call.
  - A waiting request is given back to a new call (the same-call reuse and
    the retry key) only when the call names the same host, or none as it
    did.
  - The agent's wait compares no names. A host in the agent's call that is
    not the recorded one is refused with `not_the_approved_call`.
  - A request whose record is missing or not of its shape (`call_target`
    that is not exactly `{"fqdn": host or null}`, or a step whose parent
    `target` is missing or not exactly `{id, fqdn, hash}` or null) does not
    run: every run refuses it with `target_not_recorded`, and the answer
    asks for a new request. A re-run answers 409 with the same reason. A
    request made on an older release is refused first, on every path, for
    its release: `release_changed_while_waiting` (the agent's wait and the
    console), `release_changed` (the re-run, 409).
  - A step's request (`composite_step`) with no recorded parent is not the
    agent's own call. The waiter refuses it with `not_the_approved_call`,
    and nothing runs.
  - A stored check that runs on a remote runner gets the same host rule:
    a stored `fqdn` that is not a plain host name is not sent to the
    runner (`target_host_invalid`).
  Covered by the tests in `test_run_steps_card_grid.py` and
  `test_agent_approval_resume.py` that name the host.
- **Direct request (no `resume_parent`).** It runs the agent's original
  `call_arguments` again with two changes: the target is the one the row
  saved by id (the target name is not looked up again), and the
  `connector_id` is the catalog the request row stored. The park may have
  run on a sibling catalog of the one the agent named (for example the agent
  named `vmware-rest-9.0` for an 8.0.3 vCenter, so the park stored
  `vmware-rest-8.0`). That stored catalog is the one policy checked and the
  approver saw. An approved call never switches catalogs, so the resume runs
  on the stored catalog or is refused with `unqualified_target_version` when
  the target's detected version no longer fits it. Covered by
  `test_agent_resume_runs_on_the_stored_sibling_catalog` and
  `test_agent_resume_is_refused_when_the_target_version_moved`.
- **Sub-op of a `credential_write` or `credential_use` operation.** The row
  stores only the parent `op_id`; the
  parent params live in the encrypted custody copy. For a composite sub-op
  the claim winner consumes that copy to get the parent params. For a direct
  request it still discards the copy.

One difference stays on purpose: the agent waiter re-enters the composite
as the **agent**, not as the reviewer. So every other governed sub-op is
checked against the agent's own grants. If one would need its own approval,
it waits for it, with the steps already done stored on the new request. If
the agent has no grant for it, that sub-op is denied.

Note: every shipped governed composite is `requires_approval=True` at the
top level, so an agent's first call makes the composite itself wait for
approval (`resume_parent` NULL). A sub-op request with `resume_parent` set
happens later, inside the resumed composite. Today the agent waiter does not
wait on that second request; an operator surface resumes it. The waiter's
composite branch makes the agent path correct whenever it does resume such
a row.

## MCP elicitation URL-mode (forward-looking)

When an in-loop agent hits a `needs-approval` verdict, the agent
runtime can use the row's `id` (returned from `meho_approvals_get`) to
construct an elicitation URL of the form
`meho://approvals/{request_id}/decide`. MCP-2025-11-25 hosts that
support elicitation URL-mode can open this URL in the operator's
decision UI; until that lands, the operator approves or rejects in the
web interface or with `meho approvals approve|reject`. There are no MCP
approve or reject tools (`mcp/human_only.py`).

## Agent-runtime resume on `approval.{approved,rejected}` (T9 #1117)

The operator/agent split, keyed on whether the parked request belongs to
an **agent run** (`run_id` set) or a **direct operator op** (`run_id IS
NULL`):

| Path | Decision capture | Re-dispatch (agent run) | Re-dispatch (direct op) |
|---|---|---|---|
| REST `/approve` with `params` | inline | inline (`_approved=True`, the human-driven express lane) | inline (caller params, hash-verified) |
| REST `/decide`, CLI, console | durable row | **whoever wins `claim_resume`** (#2293): the waiting agent (the wrapped `call_operation` in `meho_backplane/agent/toolset.py` + `meho_backplane/agent/run.py` reads the row through `meho_backplane.agent.approval_wait.wait_for_approval_decision` and re-invokes the dispatcher via `call_operation_with_approval`), or the decide surface itself through `resume_dispatch_after_approval` with the **stored** params. The loser runs nothing (`already_resumed`). | **inline** (#1503): the decision drives `resume_dispatch_after_approval` with the **stored** params. |

For an agent-run request, the waiting agent and the decide surface both
try to run the approved op. Only the winner of `claim_resume` runs it, so
it runs once. If the agent is no longer waiting, the decide surface runs
it. On a rejection, the agent tells the model. For a direct operator op
(#1503), the decide surface runs it inline with the stored params. See
[agent-runtime.md § Awaiting-approval resume](agent-runtime.md#awaiting-approval-resume-t9-1117)
for the agent-run side, including the wait timeout
(`Settings.agent_approval_wait_timeout_seconds`, default 30 min). The wait
reads the stored row every few seconds; it no longer listens to Broadcast
(#3758).

## An add-on proposes a governed destroy (#3478)

A paired add-on signs in as a **service principal** (client credentials,
`principal_kind=service`). It **can** drive a destructive op. It cannot run
the op alone: a human must approve it. It needs no standing grant. This is
the supported way for an add-on to do two-person deletes without a person
typing each delete on the CLI.

Since #3980 the destructive tier waits for a person's approval for every
principal kind, agents included. What differs is who may approve: an agent
never approves. The rule is recorded in
[`governed-delete-operations.md`](../decisions/governed-delete-operations.md)
("Who may propose").

| Principal kind | Destructive op | Code |
|---|---|---|
| `agent` | Waits for a person's approval. It needs a matching preview hash first. No grant lets it run without a person: the grant limit is `needs-approval`. With no matching grant, it is refused (`agent_no_grant`). Agents never approve. | `auth/permissions.py:134` `_SAFETY_DEFAULT` + `:150` `_SAFETY_CEILING`; agent branch of `operations/_validate.py:825` `policy_gate` |
| `service` | Waits for approval. No grant can approve it in advance (see [service-principal-grants.md](service-principal-grants.md)). | `operations/_validate.py` `_non_agent_park_reason` (the `destructive` branch, called by `_non_agent_verdict`); `operations/service_grants.py:1272` `consult_and_record_grant` refuses the tier before any grant lookup |
| `user` | Waits for approval. | `operations/_validate.py:724` `_non_agent_verdict` |

### The round trip

The add-on needs the `operator` role to call `POST /api/v1/operations/call`
and `/preview`. Paths are under `backend/src/meho_backplane/`.

1. **Preview.** The add-on calls `preview_operation` (REST
   `POST /api/v1/operations/preview`) with the exact
   `(connector_id, op_id, target, params)`. The reply carries a
   `preview_hash`. The reply does **not** carry the blast-radius statement.
2. **Call with the hash.** The add-on calls `call_operation` with the same
   values plus `preview_hash` (`operations/meta_tools.py`
   `CallOperationBody.preview_hash`, passed on to `dispatch`).
3. **Park.** The policy gate returns `NEEDS_APPROVAL`, so the dispatcher
   reaches `_handle_needs_approval` (`operations/dispatcher.py`). For a
   destructive op it runs `_destructive_binding_refusal` before it writes
   any row. That check recomputes the preview hash
   on the server and needs a valid blast-radius block on `proposed_effect`.
   A missing or wrong hash, or a missing block, is refused, and no row is
   written. On success the row stores `preview_hash`, and the blast radius
   lives on the row's `proposed_effect`. The add-on gets
   `status="awaiting_approval"` and `extras.approval_request_id`. It should
   store that id.
4. **A human approves.** An Admin or a Platform Admin approves a
   `destructive` delete, also their own; an Operator never does
   (`check_may_decide` in `operations/approval_queue.py`, the one
   approve rule). The approve
   step checks the preview hash again
   (`_check_destructive_preview_binding` in `operations/approval_queue.py`). The decision verbs are human-only
   on every surface, so the add-on cannot approve its own request.
5. **The op runs under the approver.**
   `resume_dispatch_after_approval` (`operations/approval_queue.py`)
   re-runs the dispatch with the **approver's** `Operator`. So the approver's
   role is what counts when the op runs, and the audit row for the delete
   names the approver. The result is saved on the row
   (`persist_resume_result`). A large result goes into a result
   handle that the add-on owns (see "Who owns a result handle" above).
6. **The add-on reads the result.** The add-on polls
   `GET /api/v1/approvals/{id}/result` (`api/v1/approvals.py`,
   `read_approval_result` in `operations/approval_queue.py`). Only the
   principal that parked the op may read it; anyone else gets 403
   `not_request_owner`, even the approver. The reply has `result: null`
   until the op has run.

A paired add-on can also read the approval outcome from its durable
step-event stream ([`addon-step-events.md`](addon-step-events.md), #3027).
That says *whether* the op was approved; `/result` says *what the run
returned*.

**Pinned by tests:**

- `tests/test_connectors_harbor_robot_delete.py::test_service_principal_proposes_destroy_and_adopts_result`
  — the full round trip for a service principal, including the `/result`
  read by the parker and the 403 for the approver.
- `tests/test_service_principal_grant_gate.py::test_service_principal_destructive_refused_and_grant_never_satisfies`
  — a destructive step without a preview hash is refused for a service
  principal (`preview_binding_required`), even with a live matching grant,
  and no grant-use row is written.
- `tests/test_connectors_harbor_robot_delete.py::test_agent_principal_is_denied`
  — the same op is refused for an agent principal.

## Service-principal standing grants + safety_level gate (#3151 / #3152)

Since release 0.50 `_non_agent_verdict` is gone: `decide_call` decides,
and a standing grant covers a waiting call by level only, up to
`dangerous` (see [service-principal-grants.md](service-principal-grants.md)).
The text below is the history of the gate.

The non-agent gate (`_non_agent_verdict`, `operations/_validate.py`) gained
two paired behaviours for **service** principals (`principal_kind =
service`). A person's call follows its own rule (`_person_park_reason`,
#3980; see the overview at the top of this page):

- **`safety_level` is now consulted** (#3152, resolved as option 1): a
  mutating `caution` op — and any `dangerous` op — parks even without
  `requires_approval`. Previously only `requires_approval` parked a
  non-agent op, so a `caution` mutation (`POST:/vcenter/vm/{vm}/hardware/disk`)
  executed ungated for a service principal.
- **Standing scoped auto-approval grants** (#3151): an operator issues a
  `(principal_sub, op_id, connector_id, target_id)` grant — the persistent
  form of an approve decision — so a service principal's repeated parks
  during an unattended run auto-approve instead. Each use writes an
  `approval.decision` / `auto-approved` audit row (this section's shape),
  carrying `grant_id` — same ledger visibility as a human decision.
- **Lineage ids on the auto-approval row** (#3695): the grant-use row is
  written at decision time with the same ids the parked path keeps, so an
  auto-approval links to the call it cleared:
  - `request_id` — the request's correlation id. The call's `DISPATCH` row
    now carries the same `request_id` (it was always NULL before), so you
    can find the call an auto-approval cleared, and its flight-recorder
    trace, by matching `request_id`. In a multi-step operation all child
    rows share the request id; use `parent_audit_id` to tell them apart.
  - `agent_session_id` — the agent-run or MCP session
    (`resolve_agent_session_id()`). NULL for a plain REST call, which has
    no session.
  - `parent_audit_id` — the multi-step parent's audit id
    (`parent_audit_id_var`) when the cleared call is a child step. NULL for
    a top-level call.

  There is still no row while a call runs; a call only gets its `DISPATCH`
  row when it ends. For long calls use async mode (`async: true` on REST
  `/call` or on MCP `call_operation`): the `operation_run` row shows the
  call as `running` with `started_at` for its whole run. See
  [`async-governed-dispatch.md`](async-governed-dispatch.md).

Grants are operator-role REST at `/api/v1/service-principals/grants`;
delete-shaped ops are refused at creation (the grant list is the *floor*
of what runs unattended, never a bypass of a modeled destructive gate).
The delete names are the built-in list `STANDING_GRANT_DELETE_PATTERNS`
in `delete_names.py`; an install cannot change it. So a call by a service
login of an operation with a built-in delete name waits for a person: a
standing grant does not cover it.
Full design: [`service-principal-grants.md`](service-principal-grants.md).

## No delete grant

MEHO makes, reads, renews and uses no delete grant, on every install. A
`destructive` call of a service login always waits for a person. The table
`sandbox_delete_grant` stays in the database as data; nothing reads it.
Test mode (`YOLO_MODE`, see [test-mode.md](test-mode.md)) is the one
switch for a test install. The audit column `audit_log.sandbox_mode`
records whether test mode was on when the row was written (rows written
since release 0.50; an older row says whether sandbox mode was on). Details:
[service-principal-grants.md](service-principal-grants.md).

## The approval table

The table holds, for every operation of the core: its class, its risk
level, whether it needs approval, and why no grant can cover it (the kind
from `never_covered_reason`, or `null`). That answer has two columns:

- `never_covered`: the kind, or `null`.

It also holds ten facts that the operation declares in its code (see
"What a call does" in [policy-classification.md](policy-classification.md)):

- `effect`: `read`, `change` or `null` (not declared).
- `deletes`: `true`, `false` or `null` (not declared).
- `credential`: `read`, `mint`, `write`, `use` or `null`. It comes from the
  operation's class. A `credential_read` operation shows `read` only when
  its answer can hold a secret value (`has_credential_read_floor` with
  `reveal_secret=True`), so `vault.kv.list` shows `null`.
- `changes_rights`: `true` or `false`.
- `caller_address`: `true` when a parameter is a host or web address that
  MEHO or the target then connects to (`has_caller_address`).
- `hard_to_undo`: `deletes`, `stops`, `overwrites` or `null`.
- `cannot_be_undone`, `runs_caller_code`, `turns_off_safeguard` and
  `interrupts_service`: each `true`, `false` or `null` (not declared).

Two columns show the levels of the policy model. Since release 0.50 the
decision of every call reads the level in force (`decide_call`):

- `level_by_table`: the level the rule table gives for the declared facts
  (`lowest_level`, see "The rule table" in
  [policy-classification.md](policy-classification.md)).
- `level_in_force`: the level in force (`level_in_force` in
  `policy/level.py`), with the operation's preview mark
  (`has_blast_radius_preview`) and the declared steps of a multi-step
  operation. `normal` is the level for a normal target, `high_risk` the
  level for a high-risk target, and `every_call_waits` is `true` when every
  call waits for a person.

A change of one of these shows in the diff of this file. The file is
`backend/tests/snapshots/approval_table.json`. A row is one typed operation
of one connector, with its operation id and connector id, sorted by
operation id and then connector id. It is the built-in default only: no
install override, no tenant policy row, no connector package outside this
repository, no operation made from an API file at run time.

- **The test.** `backend/tests/cross/test_approval_table_snapshot.py` registers all
  typed operations (as `test_credential_calls_always_wait.py` does), builds
  the table with `backend/tests/approval_table.py` and compares it with the
  file. On a difference it names the new, removed and changed rows, and in
  a changed row each key that is new or gone. It runs
  a fresh registration pass, so the policy operations are in the table. A
  second test sets the removed variable `SERVICE_GRANT_DELETE_SHAPED_PATTERNS`
  and checks that the table does not change. The short test run of a one-connector pull request runs it too.
- **Write the file again.** From `backend/`:
  `MEHO_WRITE_APPROVAL_TABLE=1 uv run pytest -o tmp_path_retention_policy=failed tests/cross/test_approval_table_snapshot.py`.
  Only the value `1` writes. Commit the file.
- **The CI job.** The step "Judge the approval table against the base
  branch" of the job "Secret hiding compared with the base branch" runs
  `scripts/ci/approval_table_judge.py` on the table of the base branch and
  the table of the pull request. Both the script and the base table are read
  from the base branch, so a pull request cannot weaken the rule that
  judges it. It runs no code of the pull request. When the base has no
  script or no table yet, it prints so and passes. The job is not a required
  check.
- **What fails.** An operation that gets a lower risk level (`destructive` >
  `dangerous` > `caution` > `safe`); loses "needs approval"; loses "no grant
  can cover it"; moves from `credential_read`, `credential_write`,
  `credential_mint` or `credential_use` to another class; or is removed. A new row passes, and
  so does a change to more approval or a higher level.
- **The levels of the model.** A lower `level_by_table`
  (`lowered_level_by_table`), a lower `level_in_force` for a normal or a
  high-risk target (`lowered_level_in_force`), and an `every_call_waits`
  that goes from `true` to `false` (`lost_every_call_waits`) fail. A head row
  without the column counts as lower. A column that the base row does not
  have is not compared.
- **A caller that runs more (`runs_more`).** A row may hold `answer`: each
  caller column (`person`, `personal_agent`, `service_agent`) with `run`,
  `wait` or `refuse`, and `rule`: each caller column with the id of the rule
  that gave the answer. A caller column whose answer goes from `wait` or
  `refuse` to `run` fails, and so does a caller column that is new in the
  head with `run`. A new caller column with `wait` or `refuse` passes, like
  a new row. A base row with no `answer` key does not count. The
  snapshot has no `answer` key yet, so today nothing is found.
- **A caller that loses its answer (`lost_answer`).** A caller column that
  has an answer in the base row and none in the head row fails: the head row
  has no `answer`, or not that column. Any answer other than `run`, `wait` or
  `refuse`, in any row of either table, stops the judge.
- **List a wanted change.** Add one entry for each change, with a one-line
  reason, to `backend/tests/snapshots/approval_table_approved.yaml`:
  `op_id`, `connector_id`, `change` (`lowered_level`, `lost_approval`,
  `lost_never`, `left_credential`, `lowered_level_by_table`,
  `lowered_level_in_force`, `lost_every_call_waits`, `removed` or
  `lost_answer`) and `reason`. A `runs_more`
  entry has `change: runs_more`, `rule` (the rule id) and `reason`, and no
  `op_id`: one entry approves every `runs_more` change whose head row names
  that rule for that caller column. One `lost_answer` entry covers every
  caller column that its row loses; a second entry for the same row is
  stale. Only entries
  that the pull request adds count. An entry that matches no change is
  stale and fails the job. An entry already on the base branch approves
  nothing and never fails; when it is the only entry that would approve a
  change, the judge says so under that change, and a new entry with a
  different reason is needed. Write each value on one line: plain text, or
  text in quotes. The judge stops on an empty reason and on any other YAML
  form (for example a block that starts with `|` or `>`). A `#` after a
  space or a tab starts a comment, which is not part of the value.
- **The judge tests.** `backend/tests/test_approval_table_judge.py` runs the
  judge on hand-made table pairs.

## References

- `backend/src/meho_backplane/operations/approval_queue.py` — queue lifecycle (T4) + read helpers + add-on step events (`record_approval_step_event`) + park-time `expires_at` stamping and `expire_stale_requests` coalesce (#2322).
- `backend/src/meho_backplane/operations/service_grants.py` — service-principal standing grants + the grant-use `approval.decision` audit row (#3151 / #3152); see [`service-principal-grants.md`](service-principal-grants.md).
- `backend/src/meho_backplane/operations/approval_expiry.py` — periodic per-tenant approval-TTL sweeper (#2322).
- `backend/src/meho_backplane/api/v1/approvals.py` — REST routes.
- `backend/src/meho_backplane/mcp/tools/approvals.py` — MCP tools.
- `cli/internal/cmd/approvals/` — CLI verbs.
- `backend/alembic/versions/0023_create_approval_request.py` — schema.
- `backend/alembic/versions/0036_add_approval_request_params.py` — `params` column for direct-op approve re-dispatch (#1503).
- `backend/alembic/versions/0053_add_approval_request_session_lineage.py` — `agent_session_id` + `request_audit_id` lineage columns for session replay (#2086).
- `backend/alembic/versions/0096_add_approval_request_resume_result.py` — `resume_result` column: the reduced result envelope of the approved re-dispatch, surfaced to the originating consumer (#3209).
- `backend/src/meho_backplane/operations/approval_queue.py::read_approval_result` — principal-scoped result read + `approval.result` audit row (#3209).
- `backend/src/meho_backplane/api/v1/approvals.py::get_approval_result` — `GET /api/v1/approvals/{id}/result` (#3209).
- `backend/src/meho_backplane/operations/approval_queue.py::resume_dispatch_after_approval` — the single execute-after-approve entry point shared by every operator surface (#1503).
- `backend/src/meho_backplane/agent/approval_wait.py` — agent-runtime resume substrate (T9 #1117): reads the stored row until it is decided + re-dispatch on approval.
- `backend/src/meho_backplane/operations/meta_tools.py` — `call_operation_with_approval` (the re-dispatch entry point of the agent's own wait; the dispatcher checks the agent's rights again).
