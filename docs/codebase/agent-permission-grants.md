# Agent Permission Grants

G11.2-T6 (#819) under Initiative #803 (the P3 agent identity + RBAC + approval gate).

## Overview

A newly-registered agent starts with the rows of the starting grant set a person picked (see "Starting grant sets" below), or with **no** `agent_permission` rows. An agent call that no grant matches is refused on every level, also `safe`, with the code `agent_no_grant` (#6189). The agent runs nothing until it has a grant. This holds on every install; there is no setting for it.

The full table is in [agent-permission-model.md](agent-permission-model.md#safety-levels-at-a-glance). The rule covers only agent logins; people, service accounts and runners do not use this table. Agents never approve, not their own requests and not anyone else's. Admin-class ops are never auto-granted.

Operators (`tenant_admin`) issue grants to extend agent access for a specific op-pattern on an optional target scope. Grants are permanent by default; supply `expires_at` to create a **time-bounded elevation** (change window) that reverts automatically: the permission resolver (T3 `auth/permissions.py`) ignores rows past their `expires_at` **immediately at expiry**, and the expiry sweeper deletes them on its periodic tick (the sweep is the durable cleanup; the resolver filter makes the revert exact).

## Key types

### `AgentPermission` (ORM model, `db/models/grants.py`)

One row per per-(principal, op-pattern, target-scope) permission grant.

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `tenant_id` | UUID FK→tenant | Cross-tenant isolation |
| `principal_sub` | text | JWT `sub` of the principal |
| `op_pattern` | text | fnmatch glob (`*`, `vault.kv.*`, `GET:/api/vcenter/*`) |
| `target_scope` | text NOT NULL, default `*` | UUID string, or `*` (= any target). A create request with `null` stores `*`. |
| `verdict` | text | `auto-execute` \| `needs-approval` \| `deny` |
| `created_by_sub` | text | JWT `sub` of the issuing `tenant_admin` |
| `expires_at` | timestamptz nullable | NULL = permanent; non-null = elevation |
| `created_at` / `updated_at` | timestamptz | |

### `PermissionVerdict` (StrEnum)

Closed vocabulary of three values: `AUTO_EXECUTE`, `NEEDS_APPROVAL`, `DENY`. DB-layer CHECK constraint prevents drift.

### `AgentGrantService` (`agents/grants.py`)

Stateless, async, session-per-method. Public API:

- `grant(tenant_id, created_by_sub, payload)` → `AgentGrantRead`
- `revoke(tenant_id, grant_id, *, auto_execute_only=False)` → `bool`; with `auto_execute_only` a `deny` or `needs-approval` row raises `GrantRevokeNeedsPersonError` and stays
- `get(tenant_id, grant_id)` → `AgentGrantRead | None`
- `list_(tenant_id, *, principal_sub, include_expired, limit, offset)` → `list[AgentGrantRead]`

Raises `GrantValidationError` when:
- `expires_at` is in the past or timezone-naive
- `target_scope` is neither `None`, `"*"`, nor a valid UUID string

## Display-name resolution alongside the sub (#3337)

The grants surfaces — console rows / detail / revoke modal, and
`meho agent grant list` — historically rendered `principal_sub` as a
bare identity string, so an operator reviewing a grant saw an identity
handle, not *who* the grant is for. The read paths (`list_` / `get`) now
resolve a human display name **alongside** the sub, never instead — the
sub stays the stable key. This is the grants slice of Initiative #3301
(console + CLI GUID-to-name resolution), reusing the shared rendering
helpers the approvals slice (#3300) established.

**The name source is the agent-principal registry — a direct join, not
a hoisted column.** Unlike the audit / approvals surfaces (where the
token `sub` names no principal row, so the name is hoisted at write
time), a grant's `principal_sub` *is* a registered agent principal's
`keycloak_client_id`: `AgentGrantService.grant` refuses a grant whose
sub names no live `AgentPrincipal` in the tenant (#2489). Enforcement
matches on that same `agent:<name>` client id, but note the mechanism
(#3795): an agent's access token carries the service-account **UUID** in
`sub`, not the clientId, so `resolve_verdict` loads grant rows for
`principal_sub IN {operator.sub, operator.client_id}`, where
`operator.client_id` is the `agent:<name>` clientId surfaced from the
token's `azp` claim (`auth/permissions.py`, `auth/jwt.py`). So
`_resolve_principal_names` joins
`AgentPrincipal.keycloak_client_id` → `AgentPrincipal.name` (the
operator handle), tenant-scoped, at render time — no migration, no new
identity lookup mechanism. `list_` resolves the whole page in one
batched query; `get` resolves the single sub. The result populates
`AgentGrantRead.principal_name` (an additive, non-ORM field; `None` on
the write paths).

**Fail-open contract.** Resolution can never fail or slow the surface:
it reads the registry the grant service already consults. A sub that
names no live principal — a legacy pre-#2489 row, or a handle
hard-deleted since — resolves to `None` and every surface degrades
cleanly to the raw `principal_sub` it showed before. Revoked principals
are **not** filtered, so a lingering grant still shows whose handle it
was. The shared resolver `meho_backplane.ui.references.subject_ref(sub,
name)` returns a `SubjectRef` whose `.display` is `name or sub`; the
console `subject(ref)` macro (`_references.html`) renders the handle
leading with the sub alongside in a muted mono span; the CLI
`principalLabel` (`cli/internal/cmd/agent/identity.go`) renders
`<name> (<sub>)` in the `list` PRINCIPAL column, falling back to the
bare sub.

**No PII beyond the display name.** These surfaces resolve to the
operator handle only — never email, groups, or other profile fields.

## Control flow

```
tenant_admin POST /api/v1/agents/grants
         │
         ▼
api/v1/agent_grants.py → require_role(TENANT_ADMIN) + require_human_principal
         │
         ▼
AgentGrantService.grant()
  ├── _validate_op_pattern()
  ├── validate_target_scope()
  ├── _validate_expires_at()
  └── INSERT agent_permission row
         │
         ▼
AuditMiddleware writes audit_log row (audit_op_id=agent.grant.create)
```

For time-bounded elevations: same path, plus `expires_at` set on the row. The grant-expiry sweeper (`agents/grant_expiry.py`) runs every 5 minutes (configurable) and deletes rows where `expires_at < now()`.

## Default model

Since release 0.50, an agent grant counts in two cases. A `deny` row
refuses the call (rule `model:agent_grant_refused`). A `needs-approval`
row makes a call wait that would run at once at level `safe` (rule
`model:agent_grant_waits`). An `auto-execute` row makes no call run, and
above `safe` a `needs-approval` row changes nothing: the policy model
decides that by the level in force and the agent rules of the tenant's
policy file (`decide_call`, see [policy.md](policy.md), "The decision of a
call" and "The default policy").

| Agent state | What happens |
|---|---|
| No matching grant | Refused on every level, also `safe` (`agent_no_grant`) |
| A `deny` row matches | Refused |
| A `needs-approval` row matches | A `safe` call waits for a person; above `safe` the policy model decides |
| An `auto-execute` row matches | The policy model decides by the level in force |

A call that reads, writes or makes a credential counts at least as
`dangerous`, so with the default policy an agent's call of it waits for a
person. `AgentGrantService.grant` (create and elevate) still refuses an
`auto-execute` row whose `op_pattern` is exactly the op id of such a call.
A pattern with `*`, `?` or `[` is not refused. A `needs-approval` or
`deny` row is not refused either, and an agent needs a row to call the
operation at all.

A call with no target (for example a `net.*` operation) matches only a grant for every target (`target_scope` `*` or empty), never a grant for named targets, so a `read-targets` agent cannot run it.

### An upgrade hands out no grant (migration `0155`)

An upgrade writes no grant and removes none. An agent with no matching
grant is refused, so before an upgrade an admin makes a grant for each
agent that must keep working.

Migration `0155_agent_read_everything_at_upgrade` changes nothing. It
stays so that the chain of revisions is whole. Releases 0.47 to 0.49 ran
it as a data step: every agent that existed then got one row,
`op_pattern="*"`, `target_scope="*"`, `verdict="auto-execute"`,
`created_by_sub="meho:upgrade-read-everything"`. A database that ran it
then keeps those rows. They are ordinary grants: with such a row, `safe`
runs at once by default, and the default policy makes every other level
wait for approval. The marker shows in `meho agent grant list` (the `CREATED_BY`
column), and an admin removes the row like any other grant.

## Starting grant sets (`agents/grant_sets.py`, #6191)

When a person registers an agent principal or creates an agent
definition, they pick the agent's first grants in the field
`starting_grants: {set, targets}`:

| `set` | Rows written | What the agent can do |
|---|---|---|
| `none` | no row | An agent with no grant runs nothing until an admin adds one. Discovery tools still work. |
| `read-everything` | one row: `op_pattern="*"`, `target_scope="*"`, `auto-execute` | `safe` operations run at once by default on every target in this tenant, also on targets added later. Everything above `safe` waits for a person under the default policy (the agent rules of the policy file decide it). `destructive` always waits. |
| `read-targets` | one row per named target: `op_pattern="*"`, `target_scope=<target id>`, `auto-execute` | The same, but each row covers only its target. |

Rules:

- A pick only adds rows. It never takes a grant away: an agent that
  already has a wider grant keeps it, also after a pick of `read-targets`
  or `none`. To narrow such an agent, revoke the wider grant
  (`meho agent grant revoke`).
- `targets` is a list of target names (or aliases), used only by
  `read-targets`. They are resolved in the caller's tenant with
  `targets/resolver.py::resolve_target`. A name that matches no target,
  or more than one, gives 422 (`starting_grants_target_unknown` /
  `starting_grants_target_ambiguous`) and writes nothing. The same target
  named twice gives one row.
- Register refuses a request without the field: 422
  `starting_grants_required`, with the three choices in the text. The
  MCP tool `meho_agent_principals_register` lists the field as required
  in its input schema, so `tools/call` refuses a call without it at the
  input check ("required property missing"). A machine login gets the
  people-only answer first (the tool's `caller_check`).
- For a definition the field is required only when the agent that
  `identity_ref` names has no live (not expired) grant yet. This holds at
  create, and at edit (`PATCH /api/v1/agents/{name}`,
  `meho_agents_edit`) when the new `identity_ref` names another agent
  (#6389). An edit that sends the same `identity_ref` asks nothing. On an
  edit the field is used only together with `identity_ref`; without it
  the request gets 422. A pick that is sent with the same `identity_ref`
  is still written: MEHO does not ask for it, but it takes it.
  The rows go to that agent principal. A live row the agent already has is skipped,
  and so is a `deny` row. An expired row with the same pattern and
  target is renewed: it gets `auto-execute` and no end date.
- Only a person may send a pick that adds rows (`read-everything` or
  `read-targets`), the same rule as the grant routes. Register is
  person-only anyway. On `POST /api/v1/agents`, `PATCH
  /api/v1/agents/{name}`, `meho_agents_create` and `meho_agents_edit` a
  service, agent or runner login gets `human_principal_required` and
  nothing is written; `set: none` still works for it.
- Register resolves the names before it creates the Keycloak client, so
  a bad pick creates nothing. The rows go in the same database
  transaction as the principal row; if they fail, the principal row is
  not written and the Keycloak client is deleted again.
- Each row has `created_by_sub` = the person who created the agent. The
  rows are ordinary grants: they show in `meho agent grant list`, and an
  admin removes them like any other grant.
- The audit row of the creation carries `starting_grants` (the set, or
  `not-chosen` when no set was picked) and, for `read-targets`,
  `starting_grant_targets` (the names as sent). So does the audit row of
  an edit that sends `identity_ref`. The audit row of an agent definition
  create, and of such an edit, also carries `starting_grant_agent`, the
  agent that gets the grants. The console
  forms write the same audit values as the API (`ui/routes/agents/forms.py`,
  `principals_forms.py`). They bind the operation name before they read
  the pick and before the person check, so the audit row of a form that
  is refused early also names it. A refused console create or edit
  answers 422, so its audit row does not read like a done change; a
  saved one answers 204. `test_ui_agent_starting_grants_audit.py`,
  `test_agent_starting_grants_edit_audit.py`,
  `test_agent_starting_grants_create_audit.py` and
  `test_ui_agent_form_refusals.py` check the rows.
- A target name that does not resolve gives
  `starting_grants_target_unknown` (or `_ambiguous` when it matches more
  than one target). The text ends with "Nothing was created." for a
  register or create, and "Nothing was changed." for an edit.

Surfaces: `POST /api/v1/agent-principals`, `POST /api/v1/agents`,
`PATCH /api/v1/agents/{name}`, the admin MCP tools
`meho_agent_principals_register`, `meho_agents_create` and
`meho_agents_edit`, the CLI and the console.

CLI (`cli/internal/startinggrants/`, #6192): `meho agent-principal
register`, `meho agent create` and `meho agent edit` take `--grants
none|read-everything|read-targets` and `--target <name>` (repeat it for
more targets). `meho agent edit` takes `--grants` only together with
`--identity-ref`. The CLI refuses `--target` without `--grants
read-targets`, and `read-targets` without a `--target`. Without
`--grants` it sends no pick; when MEHO then answers 422
`starting_grants_required`, the CLI prints the three choices and stops
("Nothing was created." or, for an edit, "Nothing was changed.").
With `--grants`, it reads the agent's grants after the create or edit
(every page of `GET /api/v1/agents/grants?principal_sub=`) and shows
them; `--json` adds them as `grants`. `meho agent-principal register
--json` reads and adds them also without `--grants` (an empty list for a
new agent with no grant), so scripts read one shape (#6389). If that
read fails, `grants` is `null` and `grants_error` says why.

Console (`ui/routes/agents/starting_grants.py`, #6192): the register
form and the agent definition forms (create and edit) show the three
choices as radio buttons, none selected at first, and the tenant's
targets as checkboxes for `read-targets`. The register form marks the
choice required. The definition forms never
do: the service asks for the pick only when the agent has no grant yet,
the same rule as the API (#6389). A missing or wrong pick, or a target
name that does not resolve, shows the service's text next to the field
(`ui/routes/agents/form_saves.py` maps the service errors). After a pick
that writes grants, the console opens `/ui/agents/grants?principal_sub=<the
agent>`. The register modal's container on the principals page lets htmx swap the
register and revoke error answers (404, 409, 422, 502, 503 to a POST), so
the field error or banner shows in the open modal.

The three MCP tools always show the `starting_grants` input and a
sentence about it (`STARTING_GRANTS_JSON_SCHEMA` in
`agents/grant_sets.py`).

### Live grants in the create and edit answers (`agents/live_grants.py`)

When MEHO asks for no pick because the agent already has a live grant,
the person still sees what the agent may do. Every way in shows the
agent's live grants:

- **REST.** `POST /api/v1/agents` and `PATCH /api/v1/agents/{name}`
  answer `AgentDefinitionSaved`: the definition plus `live_grants` (each
  with `id`, `op_pattern`, `target_scope`, `target_name`, `verdict`,
  `expires_at`) and `live_grants_truncated`. The list is read after the
  save, so it also holds the rows a pick just wrote. `GET` answers keep
  the plain `AgentDefinitionRead`.
- **MCP.** `meho_agents_create` and `meho_agents_edit` answer
  `{name, agent, live_grants, live_grants_truncated}`. The tool text names
  `live_grants`.
- **CLI.** `meho agent create` and `meho agent edit` without `--grants`
  print "This agent already has these grants; no starting grant is
  needed." and one line per grant (operations, target, verdict, end
  date). They print nothing more when the agent has no live grant.
  `--json` has the answer's `live_grants`.
- **Console.** The identity reference field of the create and edit
  forms loads `GET /ui/agents/principals/live-grants?identity_ref=<agent>`
  (`ui/routes/agents/live_grants.py`, tenant admin only) when the form
  opens and after each change. When the agent has live grants, the
  fragment lists them next to the pick with the same sentence.

A grant is live when it has no end date or its end date is in the
future; a grant that has run out is not listed, and then MEHO asks for
the pick. The list reads only the caller's tenant, and names a target
only when it is in that tenant. It holds at most 100 grants; when there
are more, `live_grants_truncated` is true and the CLI and console say so.
`test_agent_live_grants.py`, `test_ui_agent_live_grants.py` and
`cli/internal/cmd/agent/live_grants_test.go` check it.

The agent form caps the system prompt (65,536 characters) and the turn budget (8
characters) in the browser. A longer value fails the form route's own
length check before MEHO's form code runs, and that answer is a JSON 422.
The modal container swaps a 422 into the open form only when the answer
is HTML, so such an answer never replaces the form and the person's text.

## Elevation sweeper (`agents/grant_expiry.py`)

Background `asyncio.Task` registered in `main.py` lifespan, gated on `GRANT_EXPIRY_ENABLED` (default: true). Cadence: `GRANT_EXPIRY_TICK_INTERVAL_SECONDS` (default: 300 s).

Tick logic:
1. `SELECT id, tenant_id FROM agent_permission WHERE expires_at IS NOT NULL AND expires_at < now()`
2. `DELETE WHERE id IN (candidates)`
3. One audit row per affected tenant (`/internal/agent-permission/expire`)

Mirrors the G5.2 memory-expiry sweeper pattern verbatim.

## REST surface

| Verb | Path | Role | Notes |
|---|---|---|---|
| `GET` | `/api/v1/agents/grants` | tenant_admin | List; `?principal_sub=`, `?include_expired=` |
| `GET` | `/api/v1/agents/grants/{id}` | tenant_admin | Show one |
| `POST` | `/api/v1/agents/grants` | tenant_admin **+ human** | Create (permanent or elevation). Machine `principal_kind` → 403 `human_principal_required`. |
| `POST` | `/api/v1/agents/grants/elevate` | tenant_admin **+ human** | Create elevation (`expires_at` required). Machine `principal_kind` → 403 `human_principal_required`. |
| `DELETE` | `/api/v1/agents/grants/{id}` | tenant_admin (**+ human** for a `deny` or `needs-approval` grant) | Revoke. A machine `principal_kind` removes only an `auto-execute` grant; for any other verdict it gets 403 `human_principal_required` and the row stays. |

The two **write** verbs that mint or widen a grant — `POST /agents/grants` and
`POST /agents/grants/elevate` — carry `require_human_principal` (`auth/rbac.py`)
in addition to the `tenant_admin` role gate, so a machine `principal_kind`
(`agent` / `service` / `runner`) is refused 403 `human_principal_required`
regardless of role. This is the REST peer of the MCP human-only block below: an
agent minted `tenant_admin` cannot mint or widen its own (or a sibling's) grant
over REST any more than it can over MCP. `list` / `show` keep the role-only
gate.

`revoke` keeps the role-only gate for an `auto-execute` grant, because
removing it only narrows the agent. A `deny` or `needs-approval` grant limits
the agent, and removing it can let a broader `auto-execute` grant apply again
(`resolve_verdict` in `auth/permissions.py`). So only a person removes it, on
REST, MCP and the console. `AgentGrantService.revoke(..., auto_execute_only=True)`
puts the verdict into the `DELETE` statement, so the check and the delete are
one step. When the row has another verdict it raises
`GrantRevokeNeedsPersonError`; each surface turns that into its
`human_principal_required` answer.

**Passkey touch (#6220).** With `APPROVAL_PRESENCE_TOUCH=required`, create,
elevate and revoke answer `401` `touch_required` with `touch_url`
`/ui/grants`, for every person: a REST call carries no passkey touch. The
people-only check still runs first on create and elevate. On revoke a
machine login gets `403` `human_principal_required` before the touch rule,
for any verdict, because it cannot make a touch. With `off` or `observe`
nothing changes. See "Console surface" for where the touch is
made.

## MCP surface

Four tools under `meho_agents_grant_*`: `list`, `show`, `create`, `revoke`. Registered via `register_mcp_tool` (auto-discovered by `eager_import_mcp_modules`).

`meho_agents_grant_create` is for people, the same as `POST /agents/grants`. Its handler calls `ensure_human_mcp_caller` (`mcp/human_only.py`) first. An agent, service or runner login gets JSON-RPC `-32602` with `human_principal_required: ...`, also with `tenant_admin` and `mcp:admin`, and also when MEHO infers the kind from the token (a client-credentials token with no `principal_kind` claim is a service login). The text names the console and `meho agent grant create`. `meho_agent_principals_register` follows the same rule. `list` and `show` keep the role check alone. `meho_agents_grant_revoke` keeps it for an `auto-execute` grant; for a `deny` or `needs-approval` grant a machine login gets `human_principal_required` and the text names the console and `meho agent grant revoke <grant-id>`.

The dedicated elevation verb — `meho_agents_grant_elevate` — has **no MCP path under any claim set** (#3155, Initiative #3153): granting a time-bounded privilege elevation is a human-only operator action, not agent-invocable. It stays on the REST / CLI / console surfaces above (`POST /api/v1/agents/grants/elevate`, `meho agent grant elevate`), unchanged. Its wire name is pinned in `backend/src/meho_backplane/mcp/human_only.py`, so a `tools/call` on it is denied with a remediation naming the CLI/console path. (Note: `meho_agents_grant_create` accepts an `expires_at` and can create a time-bounded grant; it stays on the operator plane per the T1 surface classification — only the dedicated `elevate` verb is removed.)

With `APPROVAL_PRESENCE_TOUCH=required` (#6220) `meho_agents_grant_create`
and `meho_agents_grant_revoke` refuse every call with `touch_required: ...`
and the console page `/ui/grants`. The tool texts do not change.

## CLI surface

```
meho agent grant list [--principal <sub>] [--include-expired]
meho agent grant show <grant-id>
meho agent grant create --principal <sub> --op <pattern> --verdict V [--target T] [--expires ISO8601]
meho agent grant elevate --principal <sub> --op <pattern> --verdict V --expires ISO8601 [--target T]
meho agent grant revoke <grant-id> [--confirm]
```

All verbs require `tenant_admin`; `create` and `elevate` additionally require a
**human** principal (machine `principal_kind` → 403). `revoke` of a `deny` or
`needs-approval` grant requires a human principal too.

## Console surface

The console routes follow the same rule. `POST /ui/agents/grants/create` and
`POST /ui/agents/grants/elevate` use `resolve_grants_human_admin_or_403`
(`ui/routes/agents/grants/operator.py`): the `tenant_admin` check, then a
person (`ensure_ui_human` in `ui/routes/agents/operator.py`). A console session
that holds an agent, service or runner token gets 403
`human_principal_required`. The unified revoke route
`POST /ui/grants/{kind}/{id}/revoke` uses `_human_admin` (`ui/routes/grants.py`)
for both kinds. List and show keep the role check alone. The revoke on
`/ui/agents/grants/{id}/revoke` keeps it for an `auto-execute` grant; a
`deny` or `needs-approval` grant needs a person (`ensure_ui_human`).

With `APPROVAL_PRESENCE_TOUCH=required` (#6220) a grant change in the
console needs a passkey touch, and only the Permission grants page
(`/ui/grants`, `ui/routes/grant_touch.py`) runs it. "Issue grant" (also
with an expiry, which raises an agent for a time) and "Revoke" show the
touch card first: the grant change and a match code. "Touch to confirm"
sends the person to Keycloak; the challenge binds a hash of the grant
change, and the change is made only after a good touch for exactly that
change. A failed touch, a changed grant change, or the grant of another
tenant changes nothing. The audit row of the change carries the touch in
`grant_touch`. The forms of `/ui/agents/grants` make no change then: they
say to use the Permission grants page.

The start of the touch (`POST /ui/grants/touch/start`) checks the posted
card first (`_check_card` in `ui/routes/grants.py`): it must be a grant
change in MEHO's own form (kind `agent` or `service`, action `create` or
`revoke`, no other keys, create fields the create form accepts, an agent
target that is `*`, empty or a UUID, a UUID grant id), and a revoke must
name a grant of the tenant. Else 422 or 404. The create form checks the
agent target the same way before it makes the challenge row, so a target
the grant service refuses gets the form back with 422 and no row.
Every new card is counted with the touch start limit before its challenge
row is made (`render_grant_touch_card`); over the limit the answer is 429
(503 when MEHO cannot count) and no row is made. No answer of the start
makes a new row: an unknown or ended challenge gets a small window that
says to start again, and a start over the limit or a Keycloak error shows
the same card. So one grant change counts two touch starts: the card and
the start.

The starting grants picked when an agent is registered or defined
(`agents/grant_sets.py`) follow the same rule. With `required` a pick that
adds grants (`read-everything`, `read-targets`) is refused before anything
is made (`refuse_rows_without_touch`): no Keycloak client, no definition,
no grant row. REST answers 401 `touch_required`; MCP and the console show
the `touch_required` error of the pick. `set='none'` still works; add the
grants on the Permission grants page with the touch afterwards.

On the REST grant routes the touch rule runs inside the handler, after
the sign-in, role and person checks. So a caller without a sign-in gets
the plain 401, and a caller without the role gets 403, never
`touch_required`.

## A grant makes its giver a person behind the agent

The person who gave a grant that is in force (`agent_permission.created_by_sub`,
not expired) counts as a requester of every change the agent asks for. They
may approve such a request only where they may approve their own change, and
never a change of rights. The giver of an expired grant does not count. See
[The people behind a request](approvals.md#the-people-behind-a-request).

## Dependencies

- `db/models/grants.py` — `AgentPermission`, `PermissionVerdict` ORM model (owned by T3 #1052; T6 adds the `expires_at` column + index)
- `alembic/versions/0024_add_agent_permission_expires_at.py` — additive ALTER: `expires_at` column + `agent_permission_expires_at_idx` (the table itself is created by T3's `0022_create_agent_permission`)
- `memory/audit.py` — `write_internal_audit_row` (used by expiry sweeper)
- `memory/expiry.py` — pattern precedent for sweeper design
- `settings.py` — `grant_expiry_enabled`, `grant_expiry_tick_interval_seconds`

## Known issues

- `expires_at` comparison uses Python-side `datetime.now(UTC)` which is close to (but not exactly) the tick start time. A row that expires mid-tick may be included or excluded depending on sub-second timing — acceptable for change-window use cases where minutes matter, not milliseconds.

## Enforcement identity and principal kinds (#3795)

A grant is only useful if the enforcing token can be matched to it. Two
identifier shapes are matched, and one create-time knob selects which is
expected:

- **Registered agent principal (default, `principal_kind=agent`).** A grant's
  `principal_sub` is the agent's `agent:<name>` OAuth clientId (the
  `AgentPrincipal.keycloak_client_id`). At dispatch the agent's access token
  carries the service-account **UUID** in `sub` — never the clientId — so the
  resolver matches rows for `principal_sub IN {operator.sub,
  operator.client_id}`. `operator.client_id` is the `agent:<name>` clientId,
  surfaced onto `Operator` from the token's `azp` / RFC 9068 `client_id` claim
  for the agent kind (`auth/jwt.py::_extract_client_id`; the service kind
  shares that fallback since #3446, but only agent rows are matched here).
  Create still requires
  the sub to name a registered, non-revoked principal (#2489).
- **User-agent principal (`principal_kind=user-agent`).** A human user can
  authenticate with `principal_kind=agent` through a public client; their
  token's `sub` is the user id and its `azp` is the public client, not
  `agent:<name>`, so no `AgentPrincipal` row exists for the sub. Passing
  `--principal-kind user-agent` (CLI) / `principal_kind: "user-agent"`
  (REST/MCP body) skips the registry check and keys the grant on the bare sub;
  enforcement then matches on `operator.sub` directly. This is a deliberate,
  explicit `tenant_admin` + human opt-in, tenant-scoped like every grant. The
  default (`agent`) rejects an unregistered sub to catch typos.

#3795 changes only **which rows match**. Since release 0.50 only a `deny`
row changes the answer of a call; the policy model decides the rest (see
"Default model").

To deny an agent a connector family (e.g. `vault.*`), an operator runs, for a
registered agent principal `agent:<name>`:

```
meho agent grant create --principal agent:<name> --op 'vault.*' --verdict deny
```

## References

- #3795: enforce agent grants on the token's client identity (`azp`); allow user-sub agent principals via `principal_kind=user-agent`
- G11.2-T3 (#820): per-agent permission model + resolver (parallel PR #1052)
- G11.2-T6 (#819): this task (grant surface)
- #3337 (Initiative #3301): display-name resolution alongside the sub on the grants console + CLI
- #3300: approvals slice of #3301 — the shared `subject_ref` / `SubjectRef` + `subject` macro reused here
- #2489: grant `principal_sub` must name a registered agent principal — the join key this resolution relies on
- `memory/expiry.py`: sweeper precedent
- `agents/service.py`: service layer precedent (session-per-method pattern)
