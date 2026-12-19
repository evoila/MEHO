# Reflex advisory + opt-in announce gate (dispatch-time)

## Overview

The **third** in-band `extras` fragment on successful dispatch responses
(#3133, Initiative #3128), beside the #2550 `target_activity_advisory`
and the #2718 `checks_alert_advisory`. It makes the backplane's
coordination levers a *default reflex* rather than an on-request
behavior: it nudges an agent session toward the discipline the backplane
exposes but does not otherwise enforce — read the feed before acting,
announce before mutating.

`#3133` ships two pieces on the shared `dispatch()` path, so an agent
`call_operation` and an operator CLI dispatch exercise the same code:

1. **Reflex advisory** (default ON, advisory-only) — a
   `build_reflex_advisory(...)` fragment merged into the same `extras`
   dict. Returns `{"reflex_advisory": "<one line>"}` or `{}`.
2. **Announce gate** (default OFF, opt-in per tenant) — a pre-execution
   dispatch gate that *rejects* a caution-or-higher write-class op
   dispatched without an active announce claim, in a tenant that opted
   in. It never asks a person.

The advisory *nudges*; the gate *enforces*. Both copy the established
#2550 / #2718 advisory mould: fail-open, bounded, Valkey `SET NX EX`
dedupe where a dedupe applies.

**Only a person skips the gate.** Only agents can publish an
announcement, so a person can never make the claim the gate asks
for. A person is a caller that `is_human_principal` (`auth/operator.py`)
names a person and that is not inside a hosted agent run
(`is_agent_caller`, `auth/agent_admission.py`). An AI tool that works
with a person's own login counts as that person. Every other caller is
asked: agents, hosted agent runs, service logins and runner logins. In a
tenant with the gate on, a caution-or-higher write that would run at
once is refused when the caller holds no active claim. A write that
waits for approval is not asked. A claim counts only when it is trusted,
not completed, and its TTL has not run out. A service login and a runner
login cannot make a claim, so their `caution`-or-higher writes that would
run at once are refused. `announce_gate_enabled` turns the gate on or off.
See
[the decision record](../decisions/2026-11-08-broadcast-people-read-agents-publish.md).

## Key types

- `meho_backplane.broadcast.reflex.build_reflex_advisory(operator, *, op_class, target_name)`
  — the advisory builder; returns `{"reflex_advisory": "<line>"}` or `{}`.
- `REFLEX_ADVISORY_EXTRAS_KEY = "reflex_advisory"` — the extras key,
  sibling of `ADVISORY_EXTRAS_KEY` (`target_activity_advisory`) and
  `CHECKS_ADVISORY_EXTRAS_KEY` (`checks_alert_advisory`).
- `settings.reflex_advisory_window_minutes` — dedupe window, default
  `30`, `ge=0`; `0` disables the advisory before any I/O.
- `meho_backplane.broadcast.announce_gate.announce_gate_blocks(operator, *, op_class, safety_level, target_name)`
  — the gate decision; returns a remediation string (block) or `None`.
  Always `None` for a person (`_is_person(operator)`: `is_human_principal`
  and not `is_agent_caller`).
- `announce_gate_enabled(tenant_id) -> bool` — the cache-aware, fail-open
  per-tenant enablement resolver.
- `tenant.announce_gate_enabled` — the structured per-tenant policy flag
  (Boolean, default `False`), migration `0077`.
- `announce_claim_gap(operator, *, op_class, target_name)`
  (`broadcast/announce_claim_lookup.py`) — the shared active-claim lookup. Returns
  `None` when an active claim of the caller covers the op, else the
  reason (`ClaimGap`): `no_claim`, `expired`, `other_target` or
  `other_op_class`. The advisory uses the reason in its message.
- `caller_has_active_announce_claim(operator, *, op_class, target_name)` —
  the yes/no form of the same lookup, used by the gate.
- `result_announce_required(op_id, remediation, duration_ms)`
  (`operations/_errors.py`) — the `denied` envelope the gate returns,
  `extras.error_code = "announce_required"`.

## Control flow

### Advisory (success path, after the audit commit)

```text
dispatcher._reduce_and_audit_success(...)   # after the audit commit
  → build_target_activity_advisory(...)     # #2550 fragment (write-gated)
  → build_checks_alert_advisory(...)        # #2718 fragment (all classes)
  → build_reflex_advisory(operator, op_class, target_name)   # this fragment
      [gate — returns {} without any I/O when:]
        · settings.reflex_advisory_window_minutes == 0
        · resolve_agent_session_id() is None   # no MCP session (CLI etc.)
      [otherwise, heuristics in priority order, first winner returns:]
        · read-before-act:  no audit_log row (or usage event) with
            agent_session_id IN (session, MCP session*) AND
            path == "/mcp/tools/call/meho_broadcast_recent"
          → claim (session, "read_before_act") via SET NX EX → _READ_NUDGE
        · announce-before-mutate:  op_class is write-class AND
            the caller may publish (_may_announce) AND
            gap = announce_claim_gap(...) is not None
          → claim (session, "announce_before_mutate") → _ANNOUNCE_NUDGES[gap]

  * the MCP session id is added only outside a hosted agent run
  → wrap_ok_result(..., extras={**activity, **checks, **reflex})
```

The fragment is a single line. When more than one heuristic qualifies the
builder returns the first (read, then announce) whose per-`(session,
heuristic)` dedupe claim it wins, and leaves the other heuristic's claim
untouched so a later response can still carry it — a deduped read on one
response falls through to announce on the next.

### Who gets each nudge (#5489)

| Caller | Read nudge | Announce nudge |
|---|---|---|
| Live MEHO-hosted agent run | yes, until the run itself reads the feed | yes |
| Registered agent principal | yes, until its MCP session reads the feed | yes |
| Service login (client credentials) | yes, until its MCP session reads the feed | no |
| Person over MCP | yes, until its MCP session reads the feed | no |
| CLI / REST call without a session | no | no |

- **Read nudge.** A service login that sends a `work_ref` runs each
  dispatch under the session of its orchestration run
  (`operations/addon_orchestration.py`), but its feed read is stored
  under its MCP session. The read check looks under both ids. A hosted
  agent run counts only reads of the run itself: a read by the outer MCP
  session does not tell the agent inside the run what is in the feed.
- **Announce nudge.** Only a caller that may publish gets it: a live
  hosted agent run or a registered, not revoked agent principal. The
  check is the one `meho_broadcast_announce` uses
  (`auth/agent_admission.py::resolve_agent_admission`). A caller outside
  a hosted run whose token is not an agent token is answered without a
  lookup. Anyone else would be refused with `agent_identity_required`,
  so MEHO does not tell them to announce.

### Gate (pre-execution, after the policy gate's AUTO_EXECUTE)

```text
dispatch(...)   # Step 4, verdict == AUTO_EXECUTE, not the _approved resume
  → announce_gate_blocks(operator, op_class, safety_level, target_name)
      [returns None — no block — in order, cheapest first:]
        · _is_person(operator)                          # a person
        · op_class not in WRITE_OP_CLASSES
        · _SAFETY_RANK[safety_level] < _SAFETY_RANK["caution"]
        · not announce_gate_enabled(tenant_id)        # cached, fail-open
        · caller_has_active_announce_claim(...)         # active claim covers it
      [otherwise:]
        → remediation string naming meho_broadcast_announce
  → if blocked: write a "denied" audit row + return result_announce_required(...)
```

## Design contract

- **Advisory only / gate is a plain denial.** The advisory never blocks;
  it rides an already-successful response, built after the synchronous
  audit commit — never on a denied / error / awaiting-approval envelope.
  The gate is a policy rejection (`status="denied"`), **not** a
  NEEDS_APPROVAL path: no durable approval row, no four-eyes queue. The
  caller self-remediates by announcing intent and retrying.
- **Session-scoped advisory.** The nudge targets an agent session, keyed
  on `resolve_agent_session_id()`. A dispatch with no session id — an
  operator CLI / REST call, a system sweep — is not an agent session and
  gets no nudge (returns `{}` before any I/O). This is a data-driven
  no-op on the shared dispatch path, not a surface branch: an MCP
  `call_operation` carries a session and an operator `meho operation
  call` does not, so the same code nudges the former and stays silent for
  the latter.
- **Surface-agnostic gate; a person is never asked.** The gate keys on
  announce-*state* and on who calls, not the surface, so an agent's
  enabled-tenant caution write with no claim is rejected identically over
  MCP and CLI. A person's write is never rejected; every other
  caller is asked. It composes with the rate limit on the announce
  *call*: announce once, then the write passes.
- **Deduped advisory.** At most one nudge per `(agent_session_id,
  heuristic)` per window, via an atomic Valkey `SET NX EX` — the #2718
  dedupe primitive, one key per heuristic.
- **Fail-open throughout.** Any advisory error (DB / Valkey teardown,
  parse bug) is swallowed, warn-logged `reflex_advisory_failed`, and
  yields `{}`. Any gate error — an unreadable enablement policy
  (`announce_gate_enablement_read_failed`), an unreachable claim scan
  (`announce_gate_check_failed`) — resolves to *no block*. The gate only
  ever *adds* a rejection when it can positively determine a caller that
  is not a person called, the tenant opted in AND the claim is absent.
- **Bounded.** The read heuristic is one indexed `EXISTS` probe on
  `audit_log` (the `audit_log_agent_session_id_idx` b-tree). The announce
  heuristic and the gate share one archive query (`announce_claim_gap`):
  the caller's own `agent_announcement` rows of the last 1440 minutes,
  newest first, at most 500 rows. The index
  `agent_announcement_tenant_principal_created_at_idx` on `(tenant_id,
  principal_sub, created_at DESC)` (migration `0135`, #5005) matches this
  query, so it reads only the caller's rows, already in order. The
  enablement flag is read through a
  60s per-tenant TTL cache. A person, a read-class dispatch or a disabled
  tenant pays nothing on the gate.
- **`0` disables the advisory.** `REFLEX_ADVISORY_WINDOW_MINUTES` (default
  30) short-circuits before session resolution or I/O when `0`. The gate
  has no global knob — it is OFF unless a tenant opts in.

## Which claims count (#4091)

The claim lookup reads the `agent_announcement` archive, the same record
`meho_broadcast_recent` reads. So a claim that `meho_broadcast_recent`
shows as active (`filter.active_only=true`) also silences the advisory
and passes the gate.

Before #4091 the lookup read the newest 100 entries of the tenant's
Valkey stream. Those entries belong to every principal of the tenant (and
before #3758 to every audited operation, sensor runs included). On a busy
tenant the caller's claim dropped out of those 100 entries within
minutes, and the advisory told the agent to announce again although its
claim was still active. The stream is now only a wake-up signal for live
watchers, and its write is allowed to fail, so it cannot be the record.

Only trusted claims count (#3762): rows without a `claim_id` and
`owner_sub` are history from before trusted admission. Each claim is
judged by its newest step (`broadcast/claim_state.py`); a claim with a
stored `completion` is finished and counts as no claim. A
claim covers the op when it was published for the caller's principal,
its finite TTL has not run out (a step without a TTL counts as expired),
it declared the op's class (or no class), and its newest step names the
op's target in `target` or `targets` (or names no target). Matching runs
on the stored values, not on the untrusted-text wrap the read tools add.

When no claim covers the op, the advisory says why, so the agent knows
what to fix. If several reasons apply, the one closest to a covering
claim wins:

| Reason | What the agent has | What the message asks |
|---|---|---|
| `expired` | a claim for this op whose TTL ran out | announce again |
| `other_op_class` | an active claim for this target, another `planned_op_class` | announce with the op's class |
| `other_target` | active claims, none naming this target | announce with this target |
| `no_claim` | no active claim at all | announce first |

## Enablement store — why a `tenant` column

The gate's per-tenant enablement is a **structured per-tenant policy
field** — `tenant.announce_gate_enabled` (Boolean, default `False`) —
deliberately **not** `tenant_conventions` (free-form Markdown, unsuitable
for a machine-read boolean). A typed column on the canonical per-tenant
row is the minimum structured store for a single boolean, read through a
cache-aware fail-open resolver that mirrors the `broadcast_override`
resolver pattern (`broadcast/overrides.py`: 60s per-tenant TTL cache,
fail-open-to-default). A dedicated rules table + CRUD/REST/MCP/UI surface
(the full `broadcast_override` shape) is more than a one-flag policy
warrants. The flag has no REST route of its own. A tenant opts in through
the settings file: `spec.tenants[].policies.announce_gate_enabled`, applied
by `POST /api/v1/settings/import` (see [settings.md](settings.md)).
Turning the gate on applies with a token. Turning it off applies only for
a person in the web console, on the settings file page (`/ui/settings`). The
write goes through `tenancy/policies.set_announce_gate_enabled`, which is
audited and clears the 60s cache for that tenant.

## Known issues / limitations

- **`meho_broadcast_watch` not counted.** The read-before-act heuristic
  keys on `meho_broadcast_recent` only (the discipline's read step the
  issue names). A session that only tailed the feed via
  `meho_broadcast_watch` still gets the read nudge.
- **Adoption numbers and service logins.** The adoption report
  (`reflex/adoption.py`) groups rows by `agent_session_id` alone. For a
  service login with a `work_ref` the feed read and the operations have
  different session ids, so that report can count such a session as
  "acted without reading". The advisory itself looks under both ids.
- **Coarse claim coverage (v1).** A claim covers an op when its declared
  `planned_op_class` matches the op's class (or the claim declared no
  class) and its target attribution covers the op (or either is
  target-agnostic). The op's class is the class its audit row stores
  (`descriptor_op_class`, see [broadcast.md](broadcast.md)). A claim declared for a different write-class (e.g.
  `write` vs `credential_write`) does not cover — a deliberate, documented
  v1 strictness.
- **Bounded claim lookup.** `announce_claim_gap` reads at most the
  caller's newest 500 announcements of the last 1440 minutes. Other
  principals' announcements never count toward that cap. Only a principal
  that announces close to the rate limit all day can miss a claim it made
  more than 500 announcements ago.
- **Session identity.** Both the dedupe key and the read query use
  `resolve_agent_session_id()`, which prefers the agent-run id and falls
  back to the MCP header session. A direct MCP agent session (the primary
  target) correlates cleanly; a nested agent-run-over-MCP may correlate
  imperfectly. The header fallback is the shape a standalone MCP client
  exercises — it has no in-process agent loop, so `agent_session_id_var`
  is unset and the whole nudge hinges on the `Mcp-Session-Id` header
  being present (see "When the advisory does *not* fire" below).

## When the advisory does *not* fire (qualifying shape)

The fragment is present on a response only when **all** of these hold.
Any one absent is a silent, correct `{}` — never a defect:

1. **The window is non-zero.** `REFLEX_ADVISORY_WINDOW_MINUTES=0`
   short-circuits to `{}` before any session resolution or I/O.
2. **The dispatch has an agent session.** `resolve_agent_session_id()`
   is non-`None` — an agent-run id (`agent_session_id_var`) *or* a
   direct MCP session's `Mcp-Session-Id` header. An operator CLI / REST
   call, a system sweep, **and a header-less MCP client that POSTed
   `tools/call` without completing `initialize`** all resolve to `None`
   and get no nudge (`audit_log.agent_session_id` lands NULL for that
   same header-less call — see `mcp_session_id_capture_mode`).
3. **The dispatch succeeded.** The fragment rides an already-ok
   response, built after the audit commit — never a denied / error /
   awaiting-approval envelope.
4. **A heuristic both qualifies and wins its dedupe claim.** Read: no
   prior `meho_broadcast_recent` row for the session. Announce:
   write-class op with no covering active claim. And the
   `(session, heuristic)` key must be unclaimed this window — a second
   `call_operation` in the same session+window is silent by design.

## Operator reach (JSON only today)

Same as the #2718 fragment: the backend sets `extras` on the response for
every front, but the human CLI render prints `extras` only on non-ok
statuses. An agent (MCP `call_operation`) sees `reflex_advisory`
unprompted; an operator sees it through `meho operation call --json`. A
gate rejection is a non-ok (`denied`) status, so its remediation *does*
surface on the human render.

## References

- Task #3133, Initiative #3128 (parent goal #2661).
- Precedents: `docs/codebase/broadcast.md` "Read path (dispatch-time
  target-activity advisory)" (#2550); `docs/codebase/checks-advisory.md`
  (#2718, per-caller Valkey dedupe).
- Data read: #2544 (structured announce claims: `planned_op_class`, TTL,
  `run_id`), `audit_log.agent_session_id` (`db/models/`, MCP-session
  correlation, migration `0014`). Boundary: #2546 (announce rate limit).
- Code: `backend/src/meho_backplane/broadcast/reflex.py`,
  `backend/src/meho_backplane/broadcast/announce_gate.py`,
  `announce_claim_gap` and `caller_has_active_announce_claim` in
  `backend/src/meho_backplane/broadcast/announce_claim_lookup.py`
  (moved out of `broadcast/history.py` in #5005),
  the claim rules in `backend/src/meho_backplane/broadcast/claim_state.py`
  (#3762), the claim lookup's index (migration `0135`),
  the merge seam + gate in
  `backend/src/meho_backplane/operations/dispatcher.py`,
  `result_announce_required` in
  `backend/src/meho_backplane/operations/_errors.py`,
  `tenant.announce_gate_enabled` (migration `0077`).
- Tests: `backend/tests/test_reflex_advisory.py`,
  `backend/tests/test_announce_gate.py`,
  `backend/tests/test_broadcast_human_writes_not_gated.py` (a person's
  write runs without any claim, #3762),
  `backend/tests/test_announce_claim_lookup.py` (the archive claim lookup,
  #4091),
  `backend/tests/integration/test_announce_claim_lookup_pg.py` (on a real
  PostgreSQL, `EXPLAIN` shows the lookup uses its index, #5005).
