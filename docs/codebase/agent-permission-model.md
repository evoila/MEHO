# Agent Permission Model (G11.2-T3)

## Overview

Task #820 (G11.2-T3, Initiative #803) wires a per-(principal, op, target)
permission model into the dispatcher's policy gate. When the calling principal
is an **agent**, every dispatch call resolves an **effective verdict** —
`auto-execute`, `needs-approval`, or `deny` — before a connector is touched.
The verdict is the intersection of three independent gates:

```text
effective = user-role-allows ∩ agent-permission ∩ op-requirement
```

Since release 0.50 this resolver only refuses: a `deny` of an agent grant
refuses the call. Whether a call runs or waits, for every kind of caller,
comes from the policy model (`decide_call`); see
[Principal-kind branch](#principal-kind-branch).

The full resolution lives in `meho_backplane/auth/permissions.py`; the gate is
called from `meho_backplane/operations/_validate.py`; the dispatcher branches
on the result in `meho_backplane/operations/dispatcher.py`.

## Safety levels at a glance

Since release 0.50, MEHO decides every call with the policy model
(`decide_call` in `operations/decide_call.py`), with no switch. See
[policy.md](policy.md), "The decision of a call" and "The default policy".
The kinds of caller (`auth/caller_kind.py`):

- **Person** is a person working in the web console
  (`Operator.web_session`).
- **Personal agent** is a person's call made with a token: MCP (for
  example an AI tool), the `meho` command line or REST. MEHO does not try
  to tell who is behind a token.
- **Service agent** is an agent login, a service login (fixed automation
  with a client secret) or a hosted agent run.

The answer by the risk level in force, with the default policy:

| Level | Person | Personal agent | Service agent |
|---|---|---|---|
| `safe` | runs at once | runs at once | runs at once |
| `caution` | runs at once | waits for approval | waits for approval |
| `dangerous` | waits for approval | waits for approval | waits for approval |
| `destructive` | waits for approval | waits for approval | waits for approval |

- An admin's agent rules (`agents` in the tenant's policy file) may let an
  agent column run `caution` or `dangerous`, within the install's outer
  limits (`limits`) and the role limit (Reader `safe`, Operator `caution`,
  Admin `dangerous`).
- A waiting call of a service login runs under a live standing grant or a
  live run approval, by level only: up to `dangerous`, never
  `destructive`.
- `destructive` always waits, for every caller. A destructive call must
  first get a `preview_hash` from `preview_operation` when the operation
  was registered as `destructive` (#3197).
- An operation named in `approvals.operations` waits for every caller.
- Agents never approve, on any path.

An agent grant only counts when it refuses a call. An agent login also
needs a matching grant (#6189): without one, the call is refused on every
level, also `safe`, with the code `agent_no_grant`. This holds on every
install; there is no setting for it.

"Waits for approval" means MEHO stores an approval request and returns
`awaiting_approval`. The op runs only after someone approves it. See
[approvals.md](approvals.md).

A login with the Reader role (`read_only`) cannot ask for a change at all.
MEHO refuses such a call at once, stores no approval request and runs
nothing (see "A Reader cannot ask for a change" below). The agent of a
Reader runs a `safe` operation at once.

**An agent acts with operator rights, at most.** MEHO registers a new agent
with `tenant_role=operator`. An agent registered earlier still has
`tenant_admin` in its token; MEHO reads that as `operator`. So an agent
token gets 403 `insufficient_role` on every route that needs `tenant_admin`
(connectors, targets, conventions, grants, tenant policies and the other
admin routes). That work is for people. The check is in `_cap_agent_role`
in `auth/jwt.py`. Vault reads the role from the token itself, not from
MEHO. So MEHO does not send such a token to Vault: `vault_client_for_operator`
in `auth/vault.py` refuses the login (`agent_role_capped`), and the agent
must be registered again to read secrets.

**Read scope for a service account (#4992).** A service account reads every
target of its tenant. A person can narrow that: a read scope is a list of
targets (ids or selectors) and, if wanted, a "no target" entry. When a scope
is set, a call that would run at once (a `safe` op, or a read-only
`caution` op) on a target outside the list is refused with the error code
`read_scope_denied` and one audit row. A call without a target is refused
unless the scope has the "no target" entry. Changes keep the rules above
(grants or approval). Without a scope nothing changes. See
[service-principal-grants.md](service-principal-grants.md#read-scope-limit-a-service-principals-reads-to-named-targets-4992).

## Key types

### `PermissionVerdict` (db/models/grants.py)

`StrEnum` with three closed values:

| Value | Meaning |
|---|---|
| `auto-execute` | The op proceeds immediately. |
| `needs-approval` | The op is parked; an operator must approve before execution. |
| `deny` | The op is refused with a structured, agent-readable error. |

The vocabulary is closed at the DB layer via a `CHECK` constraint on
`agent_permission.verdict`.

### `AgentPermission` (db/models/grants.py, migration 0022)

One row = one permission grant for a principal.

| Column | Type | Notes |
|---|---|---|
| `id` | UUID | PK |
| `tenant_id` | UUID | FK → `tenant.id` |
| `principal_sub` | Text | JWT `sub` of the grantee |
| `op_pattern` | Text | fnmatch glob (e.g. `"vault.kv.*"`, `"*"`) |
| `target_scope` | Text | UUID string, or `"*"` (= any target). **NOT NULL**, default `"*"` |
| `verdict` | Text | One of the three closed values |
| `created_by_sub` | Text | Tenant-admin who created the row |
| `created_at` / `updated_at` | timestamptz | Server defaults on PG; ORM defaults on SQLite |

- Index `agent_permission_tenant_principal_idx` on `(tenant_id, principal_sub)`
  drives the dominant query (all grants for a given principal in a tenant).
- Unique constraint `uq_agent_permission_grant` on
  `(tenant_id, principal_sub, op_pattern, target_scope)` — the row is *keyed*
  by this tuple. `target_scope` is NOT NULL precisely so the key stays total: a
  `NULL` would let Postgres treat two otherwise-identical any-target rows as
  distinct (`NULL != NULL`) and silently defeat the constraint.

## Control flow

### Principal-kind branch

Since release 0.50, `policy_gate` (`_validate.py`) runs four refusals
(a revoked agent, a step whose operation the tenant may not use, a caller
who may not ask, an MCP profile) and then asks
`decide_call` for every kind of caller. `decide_call` refuses a person
below the op's role floor; an agent login and a service login are not
checked for the floor (see
[Per-op role floor](#per-op-role-floor-operationsrole_floorspy)), and a
call that an agent grant refuses. Then it reads the level in force and
the column of the caller (see "Safety levels at a glance"). A service
account with a read scope is still refused on a call that would run at
once on a target outside the scope (#4992, `_service_read_scope_denial`).
The scope is asked for every read, also when a standing grant or a run
approval covers the call: a read outside the scope is refused, and the
cover is not used (`decide_call._read_scope_refusal`). A change under a
cover keeps the rules of the cover.

- **`agent`** — the per-(principal, op, target) resolver below runs, and
  only its `deny` counts (`model:agent_grant_refused`). An `allow` grant
  does not make a call run: the agent rules of the policy file decide.
- **Any caller inside a direct hosted-agent run** (#4237) — when a caller
  starts a hosted agent run directly, the run binds the definition's agent
  (`identity_ref`, `agent:<name>`) as the actor
  (`auth/delegation.py::actor_delegation`). `decide_call` first checks
  the agent grants of the bound actor and of an `agent`-kind caller: a
  `deny` refuses the call. Then it asks the model twice: once for the run's
  agent in the `service_agent` column, and once for the caller in the
  caller's own column. The stricter answer wins. When the run's agent
  waits and the caller is not an agent, that answer stands at once. A
  standing grant is recorded as used only when the call runs. The caller's `Operator` that reaches the gate is
  already narrowed to the agent's own limits
  (`auth/delegation.py::delegated_operator`: at most `operator`, no
  `approver`, self-approval or `platform_admin` flag), so the role checks of
  each tool call and operation also use the stricter identity. The rule in
  one line: a direct run may do only what both the caller and the hosted
  agent may do. See `agent-runtime.md`
  "Whose identity a direct run uses".

Because a grant is consulted **only** on the `agent` branch, a grant whose
`principal_sub` names no registered, non-revoked agent principal can never be
evaluated — no token will authenticate under that sub with
`principal_kind=agent`. `AgentGrantService.grant` rejects such a grant at
create/elevate time (matching `principal_sub` against
`AgentPrincipal.keycloak_client_id`, tenant-scoped) so an unenforceable row is
never written; the grant tool/REST/UI surfaces surface this as a validation
error naming the `principal_kind=agent` enforcement scope. The one relaxation
is `principal_kind=user-agent` (#3795): for a human user authenticating with
`principal_kind=agent` through a public client — whose `sub` is the user id and
has no `AgentPrincipal` row — the registry check is skipped and the grant is
keyed on the bare sub (a deliberate, explicit `tenant_admin` opt-in).

### Enforcement identity: sub vs client id (#3795)

A registered agent's access token carries the service-account **UUID** in
`sub`, while a grant is keyed on the `agent:<name>` OAuth clientId. To bridge
that gap the clientId is surfaced onto `Operator.client_id` from the token's
`azp` / RFC 9068 `client_id` claim (agent and service kinds,
`auth/jwt.py::_extract_client_id`), and the resolver loads rows for
`principal_sub IN {operator.sub, operator.client_id}`. A `user-agent` grant is
matched via `operator.sub` (its `azp` is a public client, not `agent:<name>`).
The clientId is folded in **only** for `principal_kind == agent`, so
`user` / `service` / `runner` principals are unaffected (a `service`
principal's `client_id`, populated from the #3178 username marker or the same
claim for audit parent-linkage (#3446), is never matched against this table).

### Resolution algorithm (`auth/permissions.py::resolve_verdict`)

1. **Load rows.** All `AgentPermission` rows for `(tenant_id, principal_sub ∈
   {operator.sub, agent clientId})` (#3795), ordered for stable logging.
   Expected cardinality is small (tens of rows per principal, not thousands).

2. **Filter.** Keep rows whose `op_pattern` matches `op_id` via `fnmatch` **and**
   whose `target_scope` matches the target (`"*"` = any, exact UUID = exact
   match).

3. **Pick best row (specificity order).** Among matching rows, the one with the
   longest literal prefix before the first glob metacharacter (`*`, `?` or `[`)
   wins. `"vault.kv.read"` (no wildcard, score = 13) beats `"vault.kv.*"`
   (score = 9), which beats `"*"` (score = 0). When several rows **tie** on
   specificity (e.g. two distinct equally-specific patterns that both match),
   the verdict folds to the **most restrictive** of the tied rows — fail-closed
   and independent of row order. When no row matches, the op's `safety_level`
   is the default:

   | `safety_level` | Default verdict |
   |---|---|
   | `safe` | `auto-execute` |
   | `caution` | `needs-approval` |
   | `dangerous` | `needs-approval` (#3980) |
   | `destructive` | `needs-approval` (#3980) |
   | unknown | `deny` (fail-closed) |

   An agent login never gets the table above (#6189). When no row matches
   its call, the verdict is `deny` on every risk level, also `safe`. The
   reason starts with `agent_no_grant:`, names the agent and the op, and
   says how an admin adds a grant. `result_denied` returns
   `error_code="agent_no_grant"`, and the audit row of the refusal has
   `reason_code="agent_no_grant"`. Steps 4 and 5 are skipped: nothing can
   loosen a `deny`. This holds on every install; there is no setting for
   it. A matching row works as described in steps 3 to 5.

   A multi-step operation called by an agent: before the call waits for
   approval or runs a step, the dispatcher checks every listed write step
   of the operation for the agent (`agent_step_refusal` in
   `operations/_preview_steps.py`, the same list the preview checks). When
   one step has no grant, the whole call is refused with `agent_no_grant`,
   no approval request is stored, and no step runs. When a `deny` grant
   meets a step, the call is refused in the same place, with the grant's
   own reason and the code `agent_grant_denied` (#6285). So the call never
   stops half-way at a step the agent's grants refuse. The preview runs the same
   check, also when the operation itself would wait for approval, so it
   says `deny` with the same reason.

   The check reads the step list of the operation
   (`operations/governed_subops.py`). A CI check
   (`tests/test_agent_grant_step_check.py`) makes sure that every
   multi-step operation that changes something declares its steps
   (`register_governed_subops`), or declares that it has no step that
   MEHO checks on its own (`declare_no_governed_subops`). It fails and
   names the operation when one does neither.

   Three more rules close the gaps of that check (#6298):

   - **No step list.** The CI check sees only the operations of this
     repo. A connector package can bring a multi-step operation that
     changes something and declares nothing. An agent's call of such an
     operation is refused before it starts, with the code
     `agent_steps_not_declared` (`error_code` and `reason_code`). The text
     names the agent and the operation. No approval request is stored and
     no step runs; the audit row has the code. People and service logins
     are not touched. The preview gives the same answer.
   - **The text of a denied step** names the agent (`agent:<name>`), the
     operation, the step and the grant pattern, and says how an admin
     changes the grant (`meho agent grant list --principal <agent>` and
     `meho agent grant revoke <grant-id>`, or the console). It never holds
     the call's arguments.
   - **A resumed call is checked again.** A call that waited for approval
     can run much later, and an admin may have changed a grant in
     between. The dispatcher runs the same step
     check again before the first step, for the agent that asked, on
     every path that runs the approved call (#6314,
     `operations/approved_step_check.py`):
     - the agent's own run resumes it (the waiter of a hosted agent run,
       or a re-run by the agent login): the check runs for the caller;
     - a person runs it from an approvals surface (console, CLI, REST
       `/approve` and `/decide`): the check runs for the requester of
       the request, which the resume binds
       (`secondary_target_policy.bind_approved_requester`). An agent
       login over MCP has no waiter, so this is its only path. For a
       hosted agent run, the waiter and the approvals surface race for
       the call; both give the same answer.

     To rebuild the agent there, the park stores a requester record on
     the approval card whenever an agent asks (sub, kind, client id,
     role, actor), under an internal key. The REST and MCP approval
     tools leave it out. The card also shows it as
     `permission_preflight.requester`. An agent's request whose card has
     no readable record of the agent is refused when a person runs it
     from an approvals surface. The agent must ask again. A refusal
     writes one `denied` audit row, the approval request ends as a failed
     run with the reason, and the person who runs it sees the reason in
     the answer. This step check is for agents; the risk level is checked
     for every requester (see "An approved request is checked again when
     it runs" below).

   A composite that checks a step that is not on its declared list
   (`enforce_subop_policy`) logs one `composite_step_not_declared`
   warning (composite op id, step op id) and goes on. The step gate still
   checks the step; the warning shows that the up-front check missed it.

4. **Apply safety-level ceiling.** A row's verdict can only tighten to the
   op's ceiling, never loosen beyond it:

   | `safety_level` | Ceiling | Effect |
   |---|---|---|
   | `safe` | none | Any row verdict is valid |
   | `caution` | `needs-approval` | `auto-execute` row → `needs-approval` |
   | `dangerous` | `needs-approval` | `auto-execute` row → `needs-approval` |
   | `destructive` | `needs-approval` | `auto-execute` row → `needs-approval` (#3980) |

   So no grant can make a `caution`, `dangerous` or `destructive` op run
   at once for an agent. The default is already "waits for approval"
   (#3980), so a row can only keep it there or tighten it: a `deny` row
   refuses the op. An agent's `destructive` request still needs the
   preview hash before it can wait (#3197), and a person approves it
   under the group rules.

5. **Apply role ceiling.** `READ_ONLY` principals are capped at `needs-approval`;
   `OPERATOR` and `TENANT_ADMIN` are uncapped. A `READ_ONLY` call that asks
   for a change never reaches this step: the policy gate refuses it first.

6. **Return `(verdict, reason)`** where `reason` is a short string naming the
   verdict source, any ceilings applied, and the matched pattern(s). Callers log
   it and forward it to the structured error payload so agents can diagnose
   refusals.

### Dispatcher integration (`operations/dispatcher.py`)

```text
verdict, gate_reason = await policy_gate(operator=..., descriptor=..., target=...)
if verdict == DENY:
    → audit row (status="denied") + result_denied(reason)        # 403
elif verdict == NEEDS_APPROVAL:
    → _handle_needs_approval(...)                                # 202
      stores an ApprovalRequest row + its "request" audit row,
      returns result_awaiting_approval (status="awaiting_approval")
elif verdict != AUTO_EXECUTE:
    → audit row (status="denied") + result_denied(...)           # defensive fail-closed
# else AUTO_EXECUTE: continue to connector resolution
```

A `deny` verdict refuses the call. A `needs-approval` verdict usually
stores an approval request and waits: the stored request runs after someone
approves it (#817). In a few cases `_handle_needs_approval` refuses the call
instead and stores nothing:

- a `destructive` op without a matching `preview_hash` from
  `preview_operation`, or without a blast-radius statement
  (`_destructive_binding_refusal`, #3197);
- a write that the permission check before storing says will be denied
  (`_preflight_denied_refusal`, `write_capability_denied`, #3542);
- an `idempotency_key` that a different call already uses
  (`idempotency_key_conflict`, #3486);
- an unexpected error while storing the request (the call is refused, not
  left half-stored).

See [approvals.md](approvals.md) for the queue, the approve and reject
verbs, and the resume path.

### A Reader cannot ask for a change (`operations/role_floors.py`)

A caller with the Reader role (`read_only`) who asks for a change is
refused at once. MEHO stores no approval request, and nothing runs. The
rule holds for every kind of login with the Reader role: a person in the
web console, a person's token (MCP, the command line, REST), a service
login, an agent login, and a hosted agent run that a Reader started.

The role is the one of the role helper,
`Operator.effective_tenant_role`. A Platform Admin counts as an Admin in
every tenant, also when their group in the tenant is Readers. So the rule
does not refuse a Platform Admin who asks for a change themselves, in a
new call and in a re-run of their own approved request. A machine login
with the platform admin claim keeps its own role.

"A change" is every call that would not run at once as a plain read
(`asks_for_change`):

- a call at any risk level above `safe`: a write, a delete, a multi-step
  operation. An operation that declares the effect `read` is the one
  exception: above `safe` it is no change, unless it changes rights, it
  stores or makes a credential, or its params write a credential (see the
  stored facts below), so a Reader's call of it gets the answer of
  its level (for example a Reader's `vault.kv.read` waits for a person);
- an operation that always waits for approval (`requires_approval`, or a
  classification that makes it always wait);
- an operation that declares an `effect` other than `read`, also at level
  `safe`. A read-only MCP profile uses the same rule
  ([mcp.md](mcp.md));
- for a step of a multi-step operation: the stored row of the step's
  operation decides (its level, its approval marks and its facts; the row
  a direct call of that operation finds for the tenant, with the tenant's
  copy of the connector, its on/off setting and an installed package; a
  step whose operation has a row the tenant may not use is never sent,
  also when that operation is imported and not switched on), and the
  level its handler gives counts only when it is stricter. A step whose
  operation has no stored row is a change, also when the handler names it a
  read (`step_as_stored` in `operations/call_level.py`);
- a write, also at level `safe`: an operation of class `write`
  (`resolve_op_class`), or one that its connector marks as a safe write
  (`declare_safe_writes`, `is_safe_write`). A safe write is a change at
  every level, also when it declares the effect `read` (`targets.probe`,
  raised by an admin), and it is never a declared read step;
- a credential write or mint;
- a change of rights;
- an operation whose stored facts say it changes rights
  (`changes_rights`), or that it stores or makes a credential (`write` or
  `mint`). These facts count at every risk level, also at `safe`, and also
  when the operation declares the effect `read`. The check reads them the
  way the level code does (`facts_of` in `operations/attribute_rules.py`):
  a typed or multi-step operation has the credential kind in its
  `credential` column, and an imported operation has it in its op class
  (`class_credential`). The `credential` column of an imported operation
  does not count;
- a multi-step operation that registers a step list
  (`register_governed_subops`, read with `governed_subops_for`), unless
  the operation's own stored facts say no change and every step on its
  list is a declared read. Both use the same three facts (`says_no_change`):
  the effect `read`, `changes_rights=False` and a `credential` that is
  declared and is not `write` or `mint`. For a step they come from the
  stored row a call of the step would use, found as the dispatcher finds it:
  the tenant's own row first, then the built-in row (`is_declared_read`). So
  a confirmed read of an imported API counts as a read step, and a tenant's
  own row that declares a change counts for that tenant only. A step with its own list is checked the same way,
  at every level, and each operation once. A step with no row or no
  declared effect counts as a change, and so does a step list registered
  under another connector than the operation's own. An operation that is
  left out at registration, or whose registration was rolled back, has no
  stored row and so is no declared read. MEHO takes no class of a step from its op id. A multi-step
  operation with no step list counts by its own class, as a single call
  does. The migration inventories of `connectors/inventory/` declare
  their read steps, so a Reader runs them.

A `safe` read is not a change. A credential read is at least `caution` and
waits for a person's approval (`operations/credential_read.py`). It counts
as a change, and a Reader's call of it is refused, unless the operation
declares the effect `read` (then it waits, as above). A credential
read that its connector marks as one whose answer holds no secret value
(`declare_no_secret_value`) stays `safe`, so it is not a change. A preview
is not a change: who may preview stays as it is.

The answer has the code `insufficient_role` and this sentence, the same
on every way in:

> You have the Reader role. A Reader cannot ask for changes, so MEHO did
> not store or run this call. Ask an admin for a role that may make this
> change.

Where MEHO checks it:

- **The policy gate.** `policy_gate` (`_validate.py`) checks the rule
  first, before every other rule except a revoked agent login
  (`reader_change_denial`). So a new call, the preview verdict and
  `meho policy explain` give the same answer. The audit row says `denied`,
  and its `reason_code` is `insufficient_role`.
- **The steps of a run after an approval.** A multi-step operation that
  lists no steps has no known steps before it runs, so an agent of a
  Reader waits for approval as for a read. After a person approves the
  run, each step is checked with the rights of the person who runs it,
  and also with the role of the one who asked
  (`requester_change_denial`). A step that asks for a change is refused
  with the same code and sentence, and it is not sent.
- **The requester's own run of an approved request.** A re-run by the
  requester (`POST /api/v1/approvals/{id}/rerun`) is checked with the role
  in the caller's token at the re-run. A requester whose role is now Reader
  is refused with the same code and sentence before the route takes the
  run, and the operation does not run.
- **The three doors.** They keep their checks and take the code and the
  sentence from `reader_change_refusal`:
  - REST `require_role(TenantRole.OPERATOR)`: on a route that does not
    only read (any method but `GET`, `HEAD`, `OPTIONS`), the body is
    `{"detail": "insufficient_role", "message": "<the sentence>"}`
    (`auth/role_refusal.py`). A `POST` route that only reads (the
    preview, a result read, the docs search, ask and read, the retrieval,
    the audit query and the audit class counts) declares `reads_only=True`
    and keeps the plain `{"detail": "insufficient_role"}`.
  - MCP: a write tool that needs `operator` (not of class `read` or
    `audit_query`) answers with the error message
    `insufficient_role: <the sentence>`. A read tool keeps
    `forbidden: '<tool>' requires a higher role`.
  - The general call route `POST /api/v1/operations/call`
    (`require_call_role`) and the MCP tool `call_operation` take every
    role. For a Reader they look the operation up first, the same way
    `dispatch` does (`operations/reader_call.py`). An operation that asks
    for a change gets the code and the sentence before the policy gate:
    MEHO stores nothing and runs nothing. A read, and an operation that
    cannot be found, go on to the call, and the policy gate decides: a
    `safe` read runs, a read above `safe` waits for a person.
  - The preview doors (REST `POST /api/v1/operations/preview`, MCP
    `preview_operation`, console `POST /ui/operations/preview`) and
    `POST /api/v1/policy/explain` with `me` take every role. The policy
    gate decides; it refuses a Reader's change with the code and the
    sentence (rule `gate:reader_change`).
  - The console `require_ui_operator`: on a route that does not only read,
    the answer is `403` with the same body as REST. A `POST` form that only
    reads (the preview, the knowledge search and the editor preview, the
    retrieval pages, the docs search and a docs text read) uses
    `require_ui_operator_read` and keeps `403 operator_required`.
  - The console call form `POST /ui/operations/call`
    (`require_ui_call_role`) looks the operation up first, the same way the
    REST call route does. An operation that asks for a change gets the code
    and the sentence. A read, an operation that cannot be found and a form
    that names no operation go on to the call, and the policy gate decides.
  - A Reader who asks for a change gets the Reader sentence only when MEHO
    can read that it is a change; a body it cannot read gets the plain
    refusal of the door. The three call doors count a call as a change
    with the same checks as the policy gate, also the check by which a
    connector marks a call as a credential call by its params
    (`raise_descriptor_for_params`). A Reader's call that the gate refuses
    as a change gets the code and the sentence at the door.
    - When the door can read the operation but not its params, it reads
      only what does not depend on the params. An operation that asks for
      a change whatever its params gets the code and the sentence. An
      operation that is a change only by its params gets the plain refusal
      of the door.
    - Params the door cannot read: on the REST call route and MCP
      `call_operation`, `params` that are not a JSON object (a list, a
      string, a number or `null`). On the console call form, the `params`
      field is JSON text: an empty field counts as no params, and text
      that is not JSON, JSON that is not an object and JSON nested too
      deep for the parser are params it cannot read.
    - When the door cannot read the operation itself (a body that is not
      JSON on the REST call route), the Reader gets the plain refusal of
      the door.
    - MEHO stores nothing and runs nothing in every case. An Operator's
      answers stay as they are.
  - The REST call route reads a body that is not a JSON object as a call
    that names no operation. An empty body, a form body and a `text/plain`
    body that is not JSON name no operation: a Reader gets the plain
    `403 {"detail": "insufficient_role"}`. A body with the content type
    `application/json` that is not valid JSON gets `422` before the role
    check runs.
  - A body that the role check cannot read gets the plain 403 of the door,
    never a server error: `403 {"detail": "insufficient_role"}` on the REST
    call route and `403 {"detail": "operator_required"}` on the console
    call form. MEHO stores nothing and runs nothing. The console role check
    reads the call form only for a Reader.

A walk test (`tests/test_reader_change_refused.py`,
`tests/test_reader_change_refused_console.py`) calls every REST route and
console route that does not only read, and every MCP tool, as a Reader. It
fails when one of them stores an approval request, runs an operation, or
answers from the `operator` door without the code and the sentence.

### Per-op role floor (`operations/role_floors.py`)

A few operations need a role above `operator` from the person who runs
them: `targets.register` and the five `topology.*` writes need
`tenant_admin`, like their REST routes and MCP tools. Their connector
module registers the floor at import (`register_role_floor`). The
non-agent branch of `policy_gate` checks it first for a person
(`is_human_principal`): a role below the floor is `deny`, so the call is
refused on every path (`call_operation`, the REST dispatch route, the
CLI, `preview_operation`) and the audit row says `denied`. The role is
the one of the role helper, `Operator.effective_tenant_role`
(`asker_floor_denial`): a Platform Admin counts as an Admin in every
tenant, whatever their role group there is, so no floor refuses a
Platform Admin who asks. It is one rule for every operation with a
floor. A machine login with the platform admin claim keeps its own
role. Agents and
service logins are not checked here; they park or run under a grant, and
a person decides. The approval queue (`approve_request`,
`_check_approver_role_floor`) checks that person against the same floor
at the decision, on every approve surface (REST `/approve` and `/decide`,
the console; approval decisions have no MCP path): an approver below the
floor gets 403, the request stays pending and no decision is recorded.
So the approved call runs a decision a person with the role made,
whichever resume path wins. When that person runs the approved call from
an approvals surface, the dispatcher's approve-and-run path
(`_approved=True`) checks their role once more and refuses with a
`denied` audit row. The dispatcher tells the requester's own run from a
reviewer's run by the requester the resume helper binds
(`secondary_target_policy.approved_requester_sub`).

**An approved request is checked again when it runs**
(`operations/approved_run_rights.py`). The approval is not asked for
again. On the first run (an approvals surface, or the agent's own wait in
`agent/approval_wait.py`) MEHO checks:

- the grants of an agent that asked, and of the acting agent of a hosted
  agent run: a `deny` grant, or no matching grant, refuses the
  run (`policy_gate` with `decide_only=True`, so no grant use is recorded);
- a revoked agent login (`DELETE /api/v1/agent-principals/{name}/revoke`),
  as the caller or as the acting agent of a hosted agent run: a new call
  with a token that has not ended yet is refused too;
- a blocked login;
- the risk level, for every requester: MEHO compares the level stamped on
  the card (`proposed_effect.safety_level`) with the operation's level
  now. A raise to `destructive` refuses the run. A raise to `dangerous`
  refuses it when the person who approved may not approve that level
  (the decision audit row records `approver_may_approve_high_risk`; a row
  without the key counts as no). A card without its stamped levels
  covers no call (`card_has_no_level`).

A re-run of a failed approved call (`POST /api/v1/approvals/{id}/rerun`,
`operations/approval_rerun.py`) checks these and also the caller's role
and grants from the caller's token now. It needs the `operator` role: a
caller whose role is now Reader gets `insufficient_role` and the plain
sentence, and the call does not run. A
re-run of a request made inside a hosted agent run binds that acting
agent again, so it is checked with the stricter of the requester's and
the agent's rights. The approver is read as recorded at the decision.

Who is checked: the caller, when it is the login that asked (the agent's
own wait, a hosted agent run, the requester's re-run). When a person runs
the call from an approvals surface, MEHO checks the agent that asked,
rebuilt from the requester record on the approval card (see "A resumed
call is checked again" above). The approved step of a multi-step
operation is checked in the same way before it clears: its risk level
now (after the override rows and the classification) against the level
on its card, for every requester, and the grants of the agent that asked.
A refused request stays approved and can run again later: the request
ends as a failed run with the reason. A step cannot run again on its
own, so the answer to a refused step says to start a new run of the
operation. An agent's card with no readable record of the agent cannot
run: the answer says that the agent must ask again with a new request.

`policy_gate` (`_validate.py`) opens its own DB session
(`get_sessionmaker()`) and calls
`resolve_verdict` for agent principals.

### Audit-query agreement

A `needs-approval` dispatch writes its "request" audit row with the
synthetic status code `202` (`approval_queue.py`). The audit-query read path
(`audit_query/query.py`) derives `pending` from `status_code == 202` and offers
a `result_status="pending"` filter, so a waiting call is not counted as `ok`.

### Shadow mode of the policy evaluator

The old policy evaluator and its shadow never run: `policy_gate` decides
with `decide_call`, and no product code calls the shadow. In its code, for
an agent the evaluator reads the matching grant through `matched_grant`
(the same row match as `resolve_verdict`, before any ceiling) and applies
the ceilings itself. See [policy-evaluator.md](policy-evaluator.md).

## The kind of caller (`auth/caller_kind.py`)

`caller_kind(operator, actor_sub)` names who is calling. It reads no
database and no settings. `decide_call` reads it to pick the caller's
column of the policy model, and every audit row records it (see "The kind of caller on the audit row"
below). The guide page
`docs-site/guides/who-is-calling.md` says what each kind may do today.

The checks run in this order; the first one that fits gives the kind.

| Login | Kind |
|---|---|
| A hosted agent run (`actor_sub` set), also one a person started in the web console | `service_agent` |
| A login with `in_code_kind` set | that kind |
| A person's login (`principal_kind` user) with a web console session (`web_session`) | `person` |
| A person's login with a checked token (`token_checked`) and no web console session | `personal_agent` |
| A person's login with neither | `system` |
| A runner login | `runner` |
| An agent or a service login, also a scheduled agent run (it uses the agent's own login) | `service_agent` |

So the five kinds are: `person` (a person in the web console), `personal_agent`
(a person's token used by a tool: the command line, REST or MCP),
`service_agent`, `runner`, and `system` (a login that MEHO's own code builds).

Two fields of `Operator` feed it:

- `token_checked` — the token of this call was checked by the REST or
  MCP token check, for every kind of login, also on the status route
  (`GET /api/v1/health`), with or without a chosen tenant. Only the four
  token checks set it: `auth/jwt.py::verify_jwt`,
  `verify_jwt_allow_unchosen`, `verify_jwt_platform_admin_way_back` and
  `mcp/auth.py::verify_mcp_jwt`. The shared step `verify_jwt_for_audience`
  does not. The web console session, the scheduled agent run and every
  login that code builds keep it false. The bind steps
  (`middleware.verify_jwt_and_bind`, `verify_mcp_jwt_and_bind`) return the
  same login they get.
- `in_code_kind` — set by every place that builds an `Operator` itself,
  with no sign-in and no token check. Most of them are MEHO's own work
  (the check runner, the event intake, the findings investigator, the
  topology scheduler, the boot stamp, the expiry of requests, the
  connectors' own logins and each connector's old `execute` shim) and give
  `system`. Some stand for someone else: the web console readers and the
  web push recipient give `person`; the rebuilt requester of a secondary
  target and the made-up login of `meho policy explain` give the kind of
  the login they stand for; the runner executor gives `runner`. A test
  (`tests/cross/test_in_code_logins_have_a_kind.py`) scans the source and fails
  when such a place has no kind. It also finds `Operator` under another
  import name and the `model_validate*` and `model_construct` class
  methods. `tests/test_caller_kind.py` builds every place the scan finds.
  `in_code_kind` is also set by the five console steps that check a
  person's token with the shared token check. They set `person`, because
  the person is at the web console and acts in that moment: the console
  sign-in, the approval sign-in, the tenant choice, the reset of a session
  whose tenant is gone, and the read of the approval sign-in that a
  console approve uses.
- A runbook check step runs as a copy of the caller with no web console
  session (`runbooks/run_service.py::check_step_caller`). MEHO runs the
  step for the person, so a person's copy gets `personal_agent`.

The audit row has a column for the kind: `audit_log.caller_kind`
(migration `0191`). A database CHECK allows only the five kinds, or
empty. Only the code below writes it, with no switch (since release 0.50). The
five kinds are listed once in the code, as `CALLER_KINDS` in
`meho_backplane/caller_kinds.py`. That module imports nothing from MEHO,
so `db/models/` builds its CHECK from it, and `auth/caller_kind.py`
gives the same tuple. Migration `0191` writes the five kinds out, because
a migration never imports the code.
`tests/migrations/test_migration_0191_add_audit_log_caller_kind.py` fails
when the migration and the model differ, or differ from `CALLER_KINDS`.

### The kind of caller on the audit row (`auth/caller_record.py`)

Since release 0.50, every audit row of a call gets `caller_kind`, with no
switch (`caller_record_on` is always true). The kind on the row only
records who called.

- **Writers with the login at hand** call `caller_columns(operator)` and
  `apply_caller_block(payload, operator)`: the operation row
  (`operations/_audit.py::write_audit_row`, also its short row), the MCP
  row (`mcp/audit.py`), the approval rows
  (`operations/approval_queue.py::_write_audit_row`) and the hosted agent's
  tool rows (`agent/tool_audit.py`). The kind is of that login, with the
  acting agent (`resolve_actor_sub`) counted first.
- **Every other row** gets its kind from one `AuditLog` `init` listener
  (`_fill_caller_kind`), when its writer left the kind out. A row under
  MEHO's own name (`system` or `system:<job>`) gets `system`. A row under
  the name of the login of the current request gets that login's kind,
  or `service_agent` when the row has an `actor_sub`. The token checks
  bind the login with `bind_request_caller` (`middleware._bind_operator`,
  `mcp/auth.py::verify_mcp_jwt_and_bind`, and the web session check in
  `ui/auth/refresh.py`); the audit middleware forgets it at the start of
  each request. So the REST request row and the rows of other writers
  get a kind too. A writer with another name of its own (the event
  intake's `__ingest__`) passes `system_columns()`.
  `tests/test_audit_caller_kind.py` fails when code writes `audit_log`
  with a Core insert, which would skip the listener.
- **The `caller` block** is on a `personal_agent` row only:
  `{"azp": <login client>, "tool": <MCP client name or null>}`. It is
  always written, also with
  `AUDIT_CLIENT_IDENTITY` off; that setting keeps its own `client` block
  and this code does not change it. The tool name comes from
  `clientInfo.name` of the MCP `initialize`, cleaned by
  `clean_client_text`. The `initialize` always writes the
  `mcp.session_open` row (also with `AUDIT_CLIENT_IDENTITY` off; then the
  row keeps only `client_name`, and the client version, the `User-Agent`
  and the e-mail stay with `AUDIT_CLIENT_IDENTITY`), and each
  later MCP request of a personal agent reads the name from that row of
  its session, same tenant and same login
  (`mcp/caller_tool.py::bind_tool_name`). MEHO never decides anything on
  the tool name.
- **The row of an audit query has no `caller` block.** Its `caller_kind`
  is still written. An audit query is a read of MEHO's own records of
  past calls: the audit log (query, counts, session replay, loose rows),
  the policy shadow results, the retrieval usage and picks, the reflex
  counts, and the topology timeline, history and diff. Its row keeps only
  aggregate keys. Every other row of a personal agent keeps its block:
  also an approval row about an audit-query operation, a settings change,
  and the reveal of a secret.
- **The writer of each row says whether it is an audit query**, and
  nothing else decides it. No code guesses it from a payload field, a
  class or a path:
  - every `AuditLog(...)` passes `audit_query=` (an attribute, not a
    column);
  - `apply_caller_block` takes `audit_query`. An operation row and the row
    of a call MEHO stopped at shutdown say it with `is_audit_query_op`
    (`operations/op_class_of.py`). Only the op id gives the audit-query
    class, and no connector may store it. An approval row always says
    `False`;
  - a REST route binds `row_is_audit_query=` next to its `audit_op_id`;
    the request row (`audit.py::_build_audit_row`) reads it with
    `bound_audit_query`. A route that binds no op id is never an audit
    query;
  - an MCP tool says it in its registration (`ToolDefinition.audit_query`):
    `query_audit` and `meho_audit_replay`. Also a refused call of such a
    tool has no block.

  `tests/cross/test_audit_query_statement.py` fails when an `AuditLog(...)`
  or a REST `audit_op_id` binding does not say it.
- **A call that runs after an approval** writes the kind of the login that
  runs it, the same login as the row's `operator_sub`: the approver when a
  person approves on a console, CLI or REST surface, the agent when MEHO's
  own agent resumes its run. The requester's kind stays on the waiting
  request and on its `approval.request` row.
- **Rows with no login bound for the request** take the kind from the
  login the writer holds: the auto-approval row of a standing grant or a
  run approval (`caller_columns(operator)`), and the "unfinished" row of a
  call that MEHO stopped at shutdown (`track_operation` saves the kind,
  and the `caller` block of a personal agent, when the call starts).
- **A waiting request** stores the requester's kind in
  `proposed_effect["caller_kind"]` (`_with_caller_kind`). A re-park for an
  earlier requester keeps that requester's kind (`ResumeRequester.caller_kind`).
  The approval card shows it (`ui/routes/approvals/render.py::caller_line`):
  "Your personal agent asked." only for the person behind it, "The
  personal agent of <person> asked." for another approver, and "The
  service agent `agent:<name>` asked." for an agent: the acting agent of
  a run for a person, else the client id of the stored requester record,
  else the stored name of the login (`principal_name`), else the login.
- **The audit API** (`AuditEntry.caller_kind`) sends the kind for a row
  that has one, and leaves the field out for a row without one.

## Who stands behind an agent's request

A request an agent makes under its own login counts as a request of the
people behind the agent: who registered or owns it, who gave its grants in
force, who wrote or last changed its definition, and who made its schedules.
They may approve it only where they may approve their own change. When MEHO
knows nobody behind the agent, only an admin may approve. See
[The people behind a request](approvals.md#the-people-behind-a-request).

## Dependencies

- `meho_backplane/auth/operator.py` — `Operator`, `TenantRole`, `PrincipalKind`
- `meho_backplane/auth/caller_kind.py` — `caller_kind`, `CallerKind`
- `meho_backplane/auth/caller_record.py` — the kind of caller on the audit row
- `meho_backplane/caller_kinds.py` — `CALLER_KINDS`, the one list of kinds
- `meho_backplane/db/engine.py` — `get_sessionmaker`
- `meho_backplane/db/models/grants.py` — `AgentPermission`, `PermissionVerdict`
- `meho_backplane/operations/_errors.py` — `result_denied`,
  `result_awaiting_approval`, `status_code_for_result` (202 for
  `awaiting_approval`, 403 for denied)
- `meho_backplane/operations/approval_queue.py` — `create_pending_request`

## Known issues

- **Soft FK to principal.** `principal_sub` has no database FK to the
  agent-principal table (`agent_principal`, G11.2-T1); a tightening migration
  can add it later. `AgentGrantService.grant` now enforces the reference at the
  write boundary (rejecting a `principal_sub` that matches no non-revoked
  `AgentPrincipal.keycloak_client_id` in the tenant), so a typo'd or
  never-registered sub cannot land — but a `revoke` of the principal *after*
  the grant lands leaves the (now inert) row in place until the grant is
  revoked, the same TOCTOU posture as `validate_identity_ref`.

## References

- Task #820 (G11.2-T3), Initiative #803; Task #2489 (create-time principal check)
- #3795 — enforce grants on the token's client identity (`azp`); `principal_kind=user-agent` for user-sub agent principals
- `backend/src/meho_backplane/auth/permissions.py`
- `backend/src/meho_backplane/auth/jwt.py` — `_extract_client_id` (surfaces the agent clientId)
- `backend/src/meho_backplane/operations/_validate.py` — `policy_gate`,
  `_non_agent_verdict`, `_service_safety_gate_reason`,
  `_service_read_scope_denial` (#4992)
- `backend/src/meho_backplane/operations/service_read_scopes.py` — the
  read scope store and its call-time check
- `backend/src/meho_backplane/operations/dispatcher.py` — `_handle_needs_approval`
- [agent-permission-grants.md](agent-permission-grants.md) — how to list,
  create and revoke grants (REST, CLI, and the operator-plane MCP tools
  `meho_agents_grant_list`, `_show`, `_create`, `_revoke`; G11.2-T6 #819)
- [approvals.md](approvals.md) — the approval queue
- `backend/src/meho_backplane/agents/grants.py` — `AgentGrantService.grant`
  create-time principal check (#2489)
- `backend/src/meho_backplane/agents/identity_ref.py` — the sibling
  write-boundary validator this check mirrors
- `backend/src/meho_backplane/db/models/grants.py` — `AgentPermission`, `PermissionVerdict`
- `backend/alembic/versions/0022_create_agent_permission.py`
- `backend/tests/test_permission_resolver.py`,
  `backend/tests/test_operations_dispatcher.py`
