# Targets — listing and the result-handle threshold

## Overview

A **target** is a per-tenant registered endpoint an agent or operator
can act on: a vCenter, a Kubernetes API server, a Vault, an SSH host.
Rows live in the `targets` table (`backend/src/meho_backplane/db/models/tenancy.py`,
class `Target`); `name` is unique among a tenant's live rows and is the
identifier every `target` argument resolves by.

Targets are reached through three fronts that share the table, not
each other's code:

| Front | Where | Purpose |
|---|---|---|
| REST `/api/v1/targets` | `backend/src/meho_backplane/api/v1/targets.py` | list, discover, describe, probe, create, patch, soft-delete (the last four by name, alias or id) |
| CLI `meho targets …` | `cli/` (Go) over the REST routes | operator verbs; `meho targets list` calls `GET /api/v1/targets`, `meho targets delete` calls `DELETE /api/v1/targets/{name}` |
| MCP `list_targets` | `backend/src/meho_backplane/mcp/tools/topology.py` | working-surface enumeration for agents |

`meho_targets_register` (`mcp/tools/targets_register.py`) is the
operator-plane MCP write. It runs the `targets.register` operation, whose
params schema is `TARGETS_REGISTER_PARAMETER_SCHEMA`
(`connectors/targets/schemas.py`): required `name`, `product`, `host`;
optional `aliases`, `version`, `port`, `fqdn`, `secret_ref`,
`auth_model`, `verify_tls`, `tls_ca_pin`, `tls_server_name`,
`vpn_required`, `extras`, `notes`, `preferred_impl_id`,
`secret_field_map`, `flight_recorder_capture`. Any other field
is refused.

**Making a target always waits for a person**, like changing one
(`targets.update`). `targets.register` is `dangerous` with
`requires_approval`, and its `host` and `fqdn` carry the address marker
(`x-meho-caller-address: true`). So every call waits until a person with
`tenant_admin` approves it: an agent's call (also with an agent grant), a
service login's call (also with a standing grant, or in a run with a run
approval), and a person's call made with a token. No standing grant, run
approval or agent grant covers it. Only a person in the web console (the
target form and the console target import) makes a target at once. The
approval card (`build_targets_register_preview`) shows every sent field
under `target`: name, product, host, `fqdn`, port, `secret_ref` and each
`extras` key and value, with values under a secret-like name hidden. When
the call leaves `secret_ref` out, the card shows the default path MEHO
will store (`tenants/<tenant_id>/<name>`) and `secret_ref_derived` is
true. `result_if_run`
says `fails` when a live target of the tenant has the name already. The
agent's own `preview_operation` gets this card only with
`PREVIEW_TYPED_WRITES` on; off, its preview is `unavailable`, as for a
typed write that needs no approval
(`operations/preview_needs_switch.py`). A
settings file that adds or changes a target is applied only in the web
console ([settings.md](settings.md)). The tests in
`tests/test_targets_register_and_update_approval.py` pin the cover:
for a service login, a standing grant or a run approval runs
`targets.register` (`dangerous`), and `targets.update` (`destructive`)
waits under both. An agent grant does not let an agent run
`targets.register`. Every operation of the target registry that makes or
changes a target needs approval.

**A call the target model refuses is refused at once.** `targets.register`
and `targets.update` each register a params check
(`model_params_problem` in `connectors/targets/ops.py`). It runs
`TargetCreate` or `TargetUpdate` on the params before the policy gate,
so such a call gets `invalid_params` and no approval request is stored.
The check skips only the destination check with the port, because that
check can look up a name in DNS and a params check does no I/O
(`NO_DESTINATION_SCREEN` in `targets/schemas.py`). The handler runs the
model again with every check. Each refusal names the field, the message
and the kind of error, never the sent input (`model_refusal`), because
the text reaches the answer, the stored result and the audit row. The
MCP tools add each `validation_errors` entry to the error message. Tests:
`tests/test_targets_model_refusal_stores_no_value.py`.

`targets.register` checks more before it waits
(`_register_params_check` in `connectors/targets/ops.py`), so a call
that would fail after approval is refused at once:

- **Address with no DNS lookup.** An IP address in `host` or `fqdn` that
  is not public and not on `MEHO_TARGET_SSRF_ALLOWLIST` is refused
  (`assert_public_destination_without_dns` in `targets/ssrf_guard.py`).
  An allowlist entry with a port admits only that port. A host name is
  not looked up here; the approved call screens what it resolves to.
- **`extras` a product needs.** A Keycloak target needs
  `extras.managed_realm` as a plain realm name, and a Vault target's
  `extras.vault_mount` must be a plain mount path. These are the checks
  `create_target` runs.

Each refusal names the field and the rule, never the sent value. Tests:
`tests/test_targets_register_checks_before_wait.py`.

`vpn_required` (boolean, default `false`) records that a
VPN must be up to reach the target. MEHO does not act on it; it is
shown to the people and agents that read the target (#5075). Every
`target` argument elsewhere resolves
through `resolve_target` (`targets/resolver.py`). Destination checks
are covered in [`target-ssrf-guard.md`](target-ssrf-guard.md).

`targets.register` needs the `tenant_admin` role from a person, the same
as `POST /api/v1/targets` and the MCP tool. The REST route and the tool
check the role at the door. `call_operation`, the REST dispatch route and
the CLI reach the operation through `dispatch`, where the policy gate
checks the **per-op role floor** (`operations/role_floors.py`;
`connectors/targets/ops.py` registers it at import): a person with a
lower role gets `denied`, nothing is written, and the audit row says
`denied`. `preview_operation` shows the same verdict. An agent's call
and a service login's call wait for approval. The approval queue checks the approver against the same
floor at the decision: a person below it cannot approve the request, so
the approved call, run by the agent itself or by the person from an
approvals surface, was approved by a `tenant_admin`. The dispatcher
checks the person who runs it from an approvals surface once more. A
re-run of a failed approved call also checks the caller's role from the
caller's token now (`operations/approved_run_rights.py`).

**REST writes are for people, and a token call waits for approval.**
`POST`, `PATCH` and `DELETE /api/v1/targets` use one gate,
`_require_admin_person` in `api/v1/targets.py`. It checks the
`tenant_admin` role first, then that the login is a person
(`ensure_human_principal` in `auth/rbac.py`). So:

- A person's call made with a token (the `meho` CLI, scripts, an AI tool
  that uses a person's login) follows the same rule as `call_operation`
  ([approvals.md](approvals.md)): it waits for approval. The route sends
  it to the matching operation through the dispatcher
  (`dispatch_rest_write` in `api/v1/_wait_for_approval.py`) and answers
  202 with `{status: "awaiting_approval", op_id, approval_request_id,
  message}`. `POST` becomes `targets.register`, `PATCH` becomes
  `targets.update`, `DELETE` becomes `targets.remove`. `PATCH` and
  `DELETE` look the target up first and send its id, so the approved
  change goes to the target the approver saw. Checks that need no write
  run first and answer at once: the create and update checks (product,
  `preferred_impl_id`, `secret_ref` scope, Vault login keys), the TLS
  check of `PATCH` on the stored row with the sent fields (a `tls_ca_pin`
  with `verify_tls: false`), 409 for a `POST` whose name a live target of
  the tenant already has, 404 for an unknown target, and 409
  `target_has_references` for a delete without `force`. A `PATCH` with
  no field answers 422 `no_fields`. Nothing is written until a person approves it. The CLI
  prints the approval id and exits 0.
- `meho targets import` sends one `POST` or `PATCH` per row, so each row
  makes its own approval request: a file with 50 rows makes 50 requests.
  For a large file, import it in the web console, where it is written at
  once. Or give the import a change ticket
  (`meho --work-ref gh:acme/ops#42 targets import <file>`): every
  request then carries it. A person goes through all of them with one
  command, `meho approvals approve --filter-work-ref gh:acme/ops#42 --in-order`.
  It shows each row and asks for a yes. The command help says the same.
- Only a person in the web interface (`Operator.web_session`) writes at
  once. The console calls `create_target`, `update_target` and
  `delete_target` as functions with its web session, not through the
  routes.
- A service login with `tenant_admin` gets 403 `human_principal_required`.
  The text names `targets.register`, `targets.update` and
  `targets.remove`, the operations a machine login uses. All three go
  through the approval check above.
- An agent login gets 403 `insufficient_role`: MEHO caps its role at
  `operator`.
- Reads (`GET`, `probe`) keep the `operator` role and stay open to
  machine logins.

The operations call the same functions in process, so the route check
does not apply to them; the policy gate of the dispatcher does.

This document covers the two **list** paths, how `list_targets`
bounds its response (#3858), how the single-target REST routes find a
target, the name and host rules for new targets (#5244), the per-target
**secret field map** (#3711), how a target is removed, and what a target
change does to the logins connectors keep (#3879).

## Finding one target: describe, update, probe, delete

These four routes take a name, an alias or an id in the path (#5245):

- `GET /api/v1/targets/{value}`
- `PATCH /api/v1/targets/{value}`
- `POST /api/v1/targets/{value}/probe`
- `DELETE /api/v1/targets/{value}`

All four call `resolve_route_target` in `api/v1/targets.py`. It tries,
in this order:

1. Exact name, then exact alias, through `resolve_target`. Everything
   that worked before works the same way.
2. The id, through `resolve_target_by_id`. This step runs only when
   step 1 found nothing and the value is a valid UUID. So a target
   named like a UUID is still found by its name first.

The id step finds only a live (not deleted) target of the caller's
tenant. The id of another tenant's target, or of a deleted target,
gives the same 404 as an unknown name. When a UUID matches nothing, the
404 body (`error: no_target`) also has
`message: "No target has this name, alias or id."`.

`resolve_target` binds `target_id` and `target_name` for the audit row
when it finds a target; `resolve_target_by_id` does not. So the helper
binds them after an id match. A delete by id writes the same audit row
as a delete by name: `target_id` set, op id `targets.delete`.

Only these four routes take an id. The `target` argument of
`call_operation` and every other caller of `resolve_target` still take
a name or an alias only. Tests: `tests/test_api_v1_targets_by_id.py`.

## The view of the targets that every lookup uses

A caller may see only some targets of its tenant. An MCP session with a
profile that has a connector list sees only the targets of those
connectors. A hosted agent with a connector list sees only the targets of
its connectors. `targets/caller_view.py` holds this view, and the
resolver (`targets/resolver.py`) uses it in every step:

- a hit of the name or alias step outside the view is no hit, so the
  next step runs as for a name that no target has;
- the near-miss names of a `no_target` answer and the targets of an
  `ambiguous_target` answer are only targets inside the view. When the view
  can leave out targets, MEHO reads the candidates in pages of 50, by name,
  and stops at 5 names inside the view, at the end of the rows, or after
  10 pages;
- `resolve_target_by_id` gives `None` for a target outside the view, also
  after a row lock: the view is checked on the values the lock loaded.

So a target outside the view gets the same answer, field by field, as a
name or id that no target has. The view is applied first, and every
answer or error text is built from the rows inside it.

Each entrance binds one view on purpose:

| Entrance | View |
|---|---|
| `dispatch`, `call_operation`, `preview_operation` (`binds_caller_view`) | The caller's: the MCP profile of the session, and a hosted agent's connector list. In the run of an approved request, the profile of the session that asked. |
| The MCP tool call (`handle_tools_call`) and a hosted agent's tool | The caller's. |
| The checks that open an approved run, the target the run loads, and the run (`asker_view`) | The view the request saved: the recorded profile and the connector list the request stored. |
| A signed-in REST call (after the sign-in step, `_bind_operator`) | The whole tenant. REST has no MCP profile. |
| A signed-in console page in a chosen tenant (`UISessionMiddleware`) | The whole tenant. |
| MEHO's own background loops (`_start_background_tasks_or_none`) | MEHO's own work: the whole tenant. |

A read of a target row with no bound view raises `NoTargetViewError`:
MEHO cannot tell whose view counts, so it reads nothing. A request with
no sign-in binds no view.

Code that reads the target table itself, outside the resolver, is in a
folder whose readers see the whole tenant (REST routes, console pages,
MEHO's own jobs, the audit query, the topology graph) or on a reviewed
list with its reason. `tests/cross/test_target_lookups_use_the_caller_view.py`
reads every module of the package and fails on a read on no list. A few
such reads keep only the rows inside the view themselves
(`rows_in_view`): the Azure subscription set and the Azure inventory read,
the certificate pin of an HTTP probe, and the Spaces overview and drift
report.

In tests, a test file that reads targets with no entrance is on one list,
`tests/_target_view_test_default.py`, and gets the view of the whole
tenant. Every other test gets no view, so a missing binding at an entrance
fails its test. `tests/cross/test_target_view_test_default.py` keeps that list
short. Tests: `tests/test_target_view_answers.py`.

## An operation names the param that holds its target

Some operations change one target but take it as a param, not as the
call's own target: `targets.probe` (`name`: a name, an alias or an id) and
`targets.mark_high_risk` / `targets.unmark_high_risk` (`target_id`: an id
only). Each declares that param once, in its own module:
`register_target_param(op_id, param, ids_only=...)` in
`operations/target_param.py`.

The dispatcher and `preview_operation` then find that target
(`declared_target`) right before the checks ahead of the policy gate, and
use it as the target of the call:

- It is looked up in the caller's tenant only, and only when the caller
  may see it (`seen_by_caller`): a hosted agent's connector list counts,
  and in the run of an approved request the MCP profile of the session
  that asked, whoever runs it.
- A param that names no such target gets the answer of a missing target,
  `no_target`, with the resolver's near-miss names, as for a call's own
  target; a hidden target and an id get none. A name that fits two
  targets is `ambiguous_target`. A param that is not a text, or
  for an id-only param a text that is not a UUID, is `invalid_params`.
- A call that also carries another target of its own is `invalid_params`.
  The same target in both places is fine: the run of an approved request
  carries the target the request recorded.
- The policy gate sees the target, so a rule for that one target counts,
  for example an agent grant that names it (both a grant that refuses it
  and one that lets the call wait). The MCP profile check of the gate
  covers the target's connector.
- The preview, the approval request (its `target_id`), the approved run
  and the audit row all use the target. The approved run checks who asked
  again on it (`approved_run_refusal`), with the MCP profile of the session
  that asked: a person, a service login or an agent alike. A profile made
  read-only while the request waited refuses the run, and nothing is
  probed or stored.
- The checks of a connector-bound op (the connector list, the connector
  match, the version range, the catalog choice) do not apply: such an
  operation runs in MEHO's own registry, and the dispatcher builds no
  connector for the target.

## Key types

| Symbol | Where | Role |
|---|---|---|
| `Target` | `db/models/tenancy.py` | ORM row, including the cached probe `fingerprint`, `extras`, and the per-target `tls_ca_pin` |
| `TargetSummary` / `TargetListResponse` | `targets/schemas.py` | REST list row and `{items, next_cursor}` envelope |
| `project_target_to_summary` | `targets/schemas.py` | the one ORM → `TargetSummary` projection (REST list + resolver diagnostics) |
| `_list_targets_handler` | `mcp/tools/topology.py` | MCP handler: tenant scope, query, page |
| `_reduce_target_page` | `mcp/tools/topology.py` | runs the page through JSONFlux |
| `JsonFluxReducer` | `operations/jsonflux_reducer.py` | the reducer `call_operation` results go through; thresholds and handle shape |
| `ResultHandleStore` | `connectors/result_handle_store.py` | Valkey-backed spill that `result_query` reads back |

## Control flow — changing a target

`PATCH /api/v1/targets/{name}` (`update_target`) changes only the sent
fields. A call made with a token waits for approval as `targets.update`
(see [Changing a target (`targets.update`)](#changing-a-target-targetsupdate)). Connectors keep logins and credentials per target, keyed on
`(tenant_id, id)`, and a change does not alter that key. So when the
PATCH sends a field that changes how MEHO reaches or logs in to the
target (`_CONNECTION_FIELDS`: `product`, `version`, `preferred_impl_id`, `host`,
`port`, `fqdn`, `secret_ref`, `secret_field_map`, `auth_model`, `verify_tls`, `tls_ca_pin`,
`tls_server_name`, `extras`), the route calls `forget_target_in_connectors(target)`
(`operations/_handler_resolve.py`, through
`_drop_kept_logins_on_connection_change`).

That helper asks every cached connector instance to run its
`invalidate_session` and `invalidate_credentials` hooks for the
target, when it has them. The next dispatch logs in with the new
values (#3879). A hook that fails is logged and skipped.

The check is "field sent", not "value changed". After a secret changes
only in Vault, re-send the same `secret_ref`
(`meho targets update <name> --secret-ref <same path>`) to make MEHO
read it again.

Limits:

- The kept logins live in each backplane process. The drop above runs
  only in the process that served the PATCH. Every other process (a
  second backplane server, a satellite runner) notices the change on
  its next call: every path that takes a cached connector for a stored
  target calls `forget_target_if_changed` with the target it just read.
  These are the dispatcher, the runner executor, the topology refresh,
  scope repair, the dispatch preview of an ingested operation, the
  Kubernetes token store of the Vault connector, the Keycloak and
  Linux secret stores, and `meho targets discover` with a seed target
  (`GET /api/v1/targets/discover`). It keeps,
  per process, a change version for each target: the time a person last
  changed it (`connection_changed_at`), the connector class that
  serves it now (the class itself, not its name), and the product the last
  probe detected (`fingerprint.product`). The update route sets `connection_changed_at` whenever it gets a
  connection field (the same fields as above), also when the same
  `secret_ref` is sent again. A probe does not move it: a probe moves
  `updated_at` and stores the detected product and version, but MEHO does
  not sign in again for that. A probe that finds a new version drops the
  kept logins only when another connector serves the target now. A probe
  that finds another product behind the address drops them once, even when
  the same connector serves the target: the old system is gone. A probe that
  finds the same product, with a new version or only a new probe time,
  drops nothing. The first probe of a target that was never probed before
  also drops the kept logins once, because the product goes from none to a
  name. This is harmless: the next call signs in again. A new
  value drops the kept logins once, then the next login uses the new
  values. Rows from before migration `0170` got `connection_changed_at`
  from `updated_at`; a descriptor from an older gateway has none, and
  `updated_at` is used. The runner gets both times in its target
  descriptor from the gateway. The check and the drop run under a lock
  per target, and the new change version is recorded only when every hook
  is done. So a call that arrives while a hook still runs waits for the
  drop, instead of treating the version as handled and reusing the old
  login. The first time a process sees a target, it records the version
  and drops the kept logins for that target too: a login kept before then
  may use values the process cannot compare. On a target with nothing
  kept, this drop does nothing.
- The handler does not commit on its own: the request's session
  commits after the response is sent, and the UI import calls it for
  many targets in one transaction. So the drop runs twice: once in the
  handler, and once more after the commit, from a one-time SQLAlchemy
  `after_commit` listener on `session.sync_session`
  (`_drop_again_after_commit`). The second drop catches a login kept by
  a dispatch that read the old row before the commit. A login that
  started before the change and finishes after the second drop can
  still be kept, except for SSH: `SshConnector` counts drops per
  target. A call reads the count when it starts, checks it again once
  it holds the connect lock, and once more after the handshake. When
  the count moved, the call raises `SshTargetChangedError`: a call that
  was waiting for the lock does not log in with its old target values,
  and a login that finished after the drop is closed instead of landing
  in the pool.
- The Proxmox hook drops both the credential and the login ticket
  minted from it; dropping only the credential would still send the
  old ticket.
- A connector with no hook keeps its login until it expires. The
  pooled HTTP client is not affected: its key already includes the
  host, port, scheme and TLS settings.

## Vault login role keys in `extras`

A vault target may name the Vault login role and auth mount in
`extras["vault_role"]` and `extras["vault_mount"]`
([`connectors-vault.md`](connectors-vault.md)). Only a platform admin
may set or change them. `create_target` and `update_target` call
`enforce_vault_login_extras_platform_admin` (`targets/vault_login_extras.py`)
before they store `extras`. The check compares the stored value of each
key with the value the request would store:

- Nothing changed, or the operator has `platform_admin`: the request
  passes. A `PATCH` that re-sends the same values (the UI import does
  that) or touches other fields passes too, so an existing target keeps
  its role.
- A key is added, changed or removed, and the operator has no
  `platform_admin`: HTTP 403 `vault_login_role_requires_platform_admin`,
  and the row is not changed. Values are compared as stored, with their
  JSON type, so a blank string is a change like any other, and so is a
  change of only the type (`1` to `true` or `1.0`).

`targets.register` calls `create_target`, so the same rule holds there:
the operation answers with an invalid-parameters error that names the
403 detail.

## The high risk mark

Every target stores `high_risk` (yes or no) and `high_risk_source`:
who set the mark, `meho` or `admin`. Migration `0199` adds both
columns; a CHECK allows only `meho`, `admin` or `NULL` as the source.
The code is in `targets/high_risk.py`. Since release 0.50 the decision of
every call reads the mark (`decide_call`, through `level_in_force`).

**MEHO marks its own components by itself**, with the source `meho`
(`meho_own_reason`):

- `secret_store`: every target with product `vault`. The secret-store
  connector always uses MEHO's own `VAULT_ADDR`, so every such target
  is MEHO's own secret store.
- `login_system`: a `keycloak` target whose `host`, `fqdn` or
  `tls_server_name` is the host of `KEYCLOAK_ISSUER_URL`,
  `KEYCLOAK_ADMIN_URL` or `KEYCLOAK_DISCOVERY_URL`.
- `database`: a `postgres` target whose `host`, `fqdn` or
  `tls_server_name` is a host of `DATABASE_URL`. Every host counts: each
  host of a host list (`@db1:5432,db2:5432/meho`) and each value of a
  `host` or `hostaddr` query parameter (`?host=db1:5432&host=db2:5432`,
  or `?host=db1,db2`). A socket path is no host.

**Every Keycloak target is high risk until a Platform Admin lowers it.**
A target with the product `keycloak` counts as high risk, also when its
address is not MEHO's login address. A second name or address of MEHO's
own Keycloak (an IP, a second DNS name) then is high risk from the
start. MEHO decides this from the stored product only and reads nothing
from the target over the network.

- The read surfaces show this default with the source `meho`. It is
  never stored, and never copied to a target at the same address.
- "Lowered" is stored as `high_risk=false` with `high_risk_source='admin'`
  (`is_lowered`). A lowered Keycloak target is not high risk.
- MEHO's own login address wins: a lowered target at that address is
  high risk.
- `apply_target_update` takes the lowering away when the `product`,
  `host`, `port`, `fqdn`, `tls_server_name` or `extras.scheme` changes
  (`drop_lowering_if_moved`, inside the row lock of the change), and the
  product is `keycloak` before or after the change. The stored source
  goes back to empty, so the target is high risk again. A `scheme` key
  that is added or removed, or a value of another JSON type, is a change
  too: `"scheme": null` is not the same as no `scheme`.
- A change of other fields, for example the notes, keeps the lowering.
  A high-risk target at the same `host` or `fqdn` does not take it away
  either: `mark_after_write` copies no peer mark to a lowered Keycloak
  target.
- A target of another product keeps its stored pair on an address
  change.
- A write that does not go through `apply_target_update` (a direct
  database update) keeps the lowering.

Addresses are compared in lower case, without a trailing dot and
without a port. A name is never resolved to an IP, or an IP to a name.
When MEHO cannot read its settings, every Keycloak target counts as its
login system, and every `postgres` target as its database (fail closed).

**When MEHO checks.** `create_target` and `apply_target_update` call
`mark_after_write` after the change. The REST routes, the web console,
the settings file, `targets.register` and `targets.update` all go
through these two functions. `apply_target_update` also calls
`mark_meho_own` before the change, so a row from before the mark keeps
its `meho` mark when its address changes.

- A `meho` mark is never taken off, also when the address changes later
  (`targets.unmark_high_risk` refuses it, see "Setting the mark and taking
  it off").
- A target at the same `host` or `fqdn` as a high-risk live target of
  the same tenant gets the mark with the source `admin`. A high-risk
  target here has the stored mark, or is one of MEHO's own components by
  the settings MEHO reads now, also when its row has no stored mark yet.
  A fail-closed answer does not count here.
- A fail-closed answer is not stored: a stored `meho` mark never goes
  away, and the reader gives the fail-closed answer by itself.

**A target change never sets or clears the mark by a sent value.** Only
`targets.mark_high_risk` and `targets.unmark_high_risk` do. A target change
only takes a lowering away when the address changes (see above). `high_risk` and
`high_risk_source` are not fields of `TargetCreate` or `TargetUpdate`,
so a body that sends them gets 422. The two names are refused as keys
of `extras` and `extras_changes` too (`refuse_mark_keys`).

**Reading the mark.** `is_high_risk(target)` says yes when the stored
mark is yes, when `meho_own_reason` says yes now, or when the target is
a Keycloak target that is not lowered. The read surfaces show
`high_risk_view(target)`: the same answer, and its source (`meho` for a
target that is high risk by MEHO's default and has no stored mark). They are
`GET /api/v1/targets`, `GET /api/v1/targets/{name}`, MCP
`list_targets`, `meho targets list` (column `HIGH RISK`),
`meho targets describe` (line `high_risk:`) and the console target
list (a "high risk" badge next to the name).

**What an agent reads.** The rows of MCP `list_targets`, and the
near-miss rows of a `no_target` / `ambiguous_target` answer of
`call_operation`, carry `high_risk` and `high_risk_source` only while
the switch `AGENT_TARGET_HIGH_RISK` is on (off by default,
`Settings.agent_target_high_risk`, `agent_sees_mark`). With the switch
off, these answers are as before.

**Existing rows.** The data step of migration `0199` marks every live
`vault` row, a `postgres` row at the host of the database it runs on,
and a `keycloak` row at the host of the Keycloak addresses in its
environment.

### Setting the mark and taking it off

Two typed operations of the target registry change the stored mark. The
code is in `connectors/targets/high_risk_ops.py`; the module registers
everything of the two operations by itself when it is imported.

| Operation | What it does | Who may ask (a person) | Who approves |
|---|---|---|---|
| `targets.mark_high_risk(target_id)` | stores the mark with the source `admin` | Admin or Platform Admin | Admin or Platform Admin |
| `targets.unmark_high_risk(target_id, reason)` | takes the stored mark off | Platform Admin | Platform Admin, in the web console |

- Both are registered `destructive`, with a `level_reason`. Every call
  waits for a person, needs a preview first (`preview_operation`, then the
  call with its `preview_hash`), and no standing grant or run approval
  covers it.
- Both have the role floor `tenant_admin` (`register_role_floor`): a
  person below it who asks is refused, and so is an approver below it. An
  agent login or a service login below the role waits for a person.
- Who approves is decided by the level, not by a rule of these two
  operations. The mark raises the level of a call on the marked target
  (`policy/level.py`, reason `high_risk_target`), and the two operations
  are `destructive` themselves. The one approve rule (`may_approve` in
  `policy/approve_rule.py`) then decides at that level: an Admin or a
  Platform Admin approves a `destructive` call, an Operator does not. The
  approve checks and the run after the approval read the role with
  `Operator.effective_tenant_role`, so a Platform Admin counts as Admin in
  every tenant, also with the Operator role group there, and no floor
  limits them.
- The check of the person who asks reads the same role
  (`asker_floor_denial`), for both operations. So a Platform Admin whose
  role group in the tenant is Operators or Readers can ask for a set, and
  the request waits for approval like an Admin's.
- The take-off has a requester check (`unmark_requester_refusal`): a
  person who is not a Platform Admin is refused. An agent login, a service
  login and a hosted agent run are not refused there: the call waits.
- The take-off is registered as a change of rights
  (`register_rights_change_op`), with
  `register_platform_admin_approves`. So `check_rights_change_approval`
  in `operations/grant_approval.py` refuses every approver who is not a
  Platform Admin, and refuses every approve outside the web console (the
  command line and REST). That is the one place of the check; every
  approve path runs it (`_check_approver_group` in
  `operations/approval_queue.py`).
- The target is named by its id, never by its name. Both operations
  declare `target_id` as the param that holds their target (see
  [An operation names the param that holds its target](#an-operation-names-the-param-that-holds-its-target)).
  So the dispatcher finds the target before its one policy check, only
  when the caller may see it: a target of another tenant, for a hosted
  agent with a list of connectors a target of a connector outside the list
  (`targets_within_limit`), and for an MCP session a target of a connector
  outside its profile (`profile_target_denial`, as in `list_targets`),
  counts as not there. The handler finds it again the same way (`_find`).
- **A call that names two targets.** A call can carry a target of its own
  (`target` of `call_operation`). It must be the target that `target_id`
  names. Else the call is refused with `invalid_params` in the preview,
  before it waits and when it runs, and nothing changes.
- **MEHO's policy for the target.** The one policy check of the dispatcher
  sees the found target. So a rule for one target counts, for example an
  agent grant that refuses the operation on it: the call is refused before
  it waits. The check of the approved run (`approved_run_refusal`) runs on
  that target too: the rights of the login that asked on it, and the level
  of the call on it against the approval, also when a grant was made while
  the call waited.
- **An id that names no target the caller may see.** The preview, the call
  and the run answer `no_target`, with no near-miss names, as for a call
  whose own target is not there. An id that is not a UUID is
  `invalid_params`. A target the caller may not see gets exactly the
  answers of an id with no target.
- **Refused for everyone** (`take_off_refusal`): a take-off of a mark with
  the source `meho`, and of a target that is one of MEHO's own components
  now (`meho_own_reason`, also when MEHO cannot read its settings). The
  refusal comes before the call waits (`register_park_check`, also in
  `preview_operation`) and again on the locked row when an approved call
  runs.
- **A Keycloak target is lowered only by a key read of the run.** When the
  approved call runs, the handler reads the row with no lock, takes
  `login_address(row)`, and reads the target's login keys with
  `same_login_keys`. No transaction is open and no lock is held during the
  read. A refusal of the block list or of the address check, and every
  other error of the read, counts as `not_checked`. Then the handler locks
  the row (`_login_keys_refusal`):
  - the address is not the one that was read: refused, "the target
    changed ... run it again". Nothing changes.
  - `same_login_keys`: the target is MEHO's own login system. MEHO stores
    `high_risk=true` with the source `meho`, commits it, and refuses. That
    mark never goes away, also when the address changes later.
  - `not_checked`: refused. The target stays high risk. A target whose
    server is not a Keycloak cannot be lowered.
  - `other_login_keys`: lowered (`high_risk=false`, source `admin`). A
    later change of the address takes the lowering away.

  The key answer is used once and is not stored, except as the `meho`
  mark. The audit row of the run names it in `login_keys`. The preview
  reads the keys too and names the answer in `login_keys` (with
  `result_if_run: refused` unless it is `other_login_keys`), but only for
  a caller who may ask for a take-off. The preview's answer decides
  nothing: the run reads again. No probe, register, address change or
  call decision reads the keys.
- A set on a target that is one of MEHO's own components stores the
  source `meho` (`mark_meho_own`). A set on a marked target keeps who set
  the mark. A set on a lowered Keycloak target marks it again; its preview
  says that the mark comes off only after a key read.
- A take-off needs a `reason`. A missing reason and a reason that looks
  like a secret (`reason_refusal`) are refused before the call waits.
- **The preview** names the target (id, name, product, `host`, `fqdn`),
  says what changes ("every call that changes rights, or that stores or
  makes a credential, will need an Admin"; for a take-off: the extra need
  for an Admin that the mark adds goes away, and every operation keeps its
  own approval rules), and
  holds the "what else is affected" block (`blast_radius`). Under
  `target_now` it holds the target as it is at the request: name, product,
  `host`, `port`, `fqdn`, `tls_server_name` and the stored mark. Right
  before an approved call runs, MEHO reads the target again and refuses
  the run when one of these changed (`register_state_pin`). The handler
  compares once more, on the locked row and in the transaction that
  changes the mark (`_refuse_if_changed_since_approval`, with the card
  from `approved_preview`). So a change of the target that commits between
  the first check and the lock changes nothing: the run is refused.
- **Can the earlier state be brought back?** The preview says it for the
  target of the call, in `undo` and in the `irreversibility` of the block.
  A set on a plain target: "A Platform Admin can take the mark off again"
  (`reversible`). A set on a Keycloak target, and on one of MEHO's own
  components: it cannot be undone, because MEHO refuses the take-off there
  (`permanent`). A take-off: "An Admin can set the mark again".
- **The audit row of a run** names the target in `target_id`, also for a
  refused run, so an audit query for the target finds it. The dispatcher
  runs both operations with no target of their own; the handler names the
  target with `name_changed_target`
  (`operations/audit_changed_target.py`), and the audit writer stores it.
  It comes before a target the call carries: it is the row the handler
  changed.
- **The audit rows of the approval request** (the request and the
  decision) name the target too. Both operations register where their
  card names it (`register_card_target`), and the audit writer of the
  approval queue reads it (`card_target_id`). A run that MEHO refuses
  before the handler, because the target is not the one on the card, gets
  one `approval.resume` row with the target and the error code
  (`refuse_resume_if_preview_changed` in `operations/approval_queue.py`).

Ways in: `call_operation` on MCP and REST (no own MCP tool), the commands
`meho targets mark-high-risk <name, alias or id>` and
`meho targets unmark-high-risk <name, alias or id> --reason <text>`
(`cli/internal/cmd/targets/high_risk.go`: they read the target's id,
preview, then call with the preview hash, and print the id of the approval
request), and two buttons in the target edit window of the console
(`ui/routes/connectors/high_risk.py`). A click in the console makes the
same operation call and waits like every other call.

Tests: `tests/test_targets_high_risk_ops.py`,
`tests/test_ui_target_high_risk.py`,
`cli/internal/cmd/targets/high_risk_cmd_test.go`.

### Does a Keycloak address serve MEHO's own login keys?

A second name or an IP of MEHO's own Keycloak does not match MEHO's
login address. So `targets/keycloak_same_login.py` compares login keys:
the public keys a Keycloak uses to sign its logins. The same login keys
mean the same login system. `same_login_keys(target)` answers
`same_login_keys`, `other_login_keys` or `not_checked`.
`login_address(target)` gives the address it reads (base address and TLS
server name). Only the take-off `targets.unmark_high_risk` calls them
(see "Setting the mark and taking it off").

- MEHO reads its own key list fresh from its own login address, with no
  cache. Its login realm is the one in `keycloak_issuer_url`, else the
  one the discovery document names (in its key list address, else in its
  issuer), else the one in `keycloak_admin_url`. The realm of a key list
  address is the path part right before `/protocol/openid-connect/certs`,
  after a part `realms`. So a base path with a part `realms`, and a realm
  with the name `realms`, are read right. It reads the list of the same realm from
  the target, with the target's TLS settings (`verify_tls`,
  `tls_ca_pin`, `tls_server_name`). Both lists are public, so MEHO sends
  no credential.
- **No redirect, no cookie.** The read of the target follows no redirect
  (it uses `follow_no_redirect()` of the connector's client), and its
  client keeps no cookie. A redirect answer proves nothing, so that path
  is `not_checked`. The read of MEHO's own list follows no redirect too.
- **One shape for the admin address.** When `keycloak_admin_url` is set,
  it must have the shape
  `http(s)://host[:port][/base]/admin/realms/<realm>`: a host name, an
  IPv4 address or an IPv6 address in brackets, a port from 1 to 65535,
  no user name, no query, no fragment, no control sign. Each part of a
  host name has 1 to 63 letters, digits and `-`, and does not start or end
  with `-`; one final dot is allowed. A Keycloak host name that is not a
  valid host name (for example one with an underscore) is not checked, so
  the target stays high risk. With any other
  address the answer is `not_checked`, and MEHO sends no request. No
  address makes the check fail with an error of its own.
- A target whose host is a bare IPv6 address is read, and reported, in
  the URL form with brackets (`https://[fd00::10]`).
- **Two paths.** MEHO reads the target at the root and at `/auth`,
  because MEHO's chart serves Keycloak under `/auth`. Each path has its
  own time limit of 5 seconds. One match at either path is enough, also
  when the other path fails or times out.
- **Three 404 answers.** A real Keycloak answers 404 in three ways: its
  own answer `{"error": "Realm does not exist"}`, a JSON answer that it
  has no route for the path, and an HTML page for a path outside its
  base path. None of them proves other keys.
- Every entry of a list is read first. An entry counts as read only when
  it is well formed: `kty`, `use`, `alg`, `kid` and `crv` are strings,
  `key_ops` is a list of strings, it holds no private field (`d`, `p`,
  `q`, `dp`, `dq`, `qi`, `oth`, `k`), and its public parts are there and
  form a real key. A signature algorithm in `alg` must fit the key: `RS*` and
  `PS*` need an RSA key, `ES256` an EC key of the curve P-256 (and so on),
  `EdDSA` an OKP key of the curve Ed25519 or Ed448. Any other entry makes the list incomplete, whatever its `use`
  says. No entry makes the check fail with an error of its own.
- On MEHO's own side, only keys that can sign a login are kept. A key
  counts as a signing key only when it can sign: its key type is RSA or
  EC, or OKP with the curve Ed25519 or Ed448; and `use` is `sig` or
  absent, `key_ops` (when present) names `sign` or `verify`, and `alg`
  (when present) is a signature algorithm. So on MEHO's side a key marked
  `"use": "enc"`, a key with `key_ops: ["encrypt"]` and
  `alg: "RSA-OAEP"`, and an X25519 or X448 key (they only agree on a
  shared secret) are left out.
- On the target, every read entry counts, whatever its `use`, `key_ops`
  or `alg` says. An entry of the target with the public parts of one of
  MEHO's signing keys is a match, whatever its key id.
- Keys are compared by their public parts only, not by key id. MEHO's own
  code reads them from the entry: the modulus and the exponent of an RSA
  key, the curve and the public value of an EC or OKP key. The numbers
  of an RSA or EC key are compared as numbers, so the same key in
  another encoding (one more leading zero byte) is the same key. The
  `cryptography` package checks that the numbers form a real key (for
  example that a point is on its curve, and that an RSA exponent is odd and
  at least 3). MEHO's own code also checks what the package does not: an
  RSA modulus is odd and has at least 1024 bits (a modulus that is even or
  shorter is not a usable RSA key, and the answer is `not_checked`), and
  the public value of an Ed25519 or Ed448 key decodes to a point of its
  curve. The same key under another key id is the same key: a key id is
  only a name, so a target cannot hide MEHO's key under a new one.
- A match at one path is enough, also when MEHO could not read every
  entry of its own list.
- `other_login_keys` needs three things: every entry of MEHO's own list
  is readable; every path gives other keys (every entry readable) or a
  404; and at least one path gives other keys. So a 404 at both paths,
  also "realm does not exist", is `not_checked`. Anything else is
  `not_checked` too.
- A refusal is raised to the caller, on the read of the target and on
  the read of MEHO's own keys: the block list (`PrincipalBlockedStepError`)
  and the address check of the target (a connect error that carries the
  address rule's own error in `refusal`). It never becomes `not_checked`.
- It opens no database session, writes nothing and keeps no state.

## A target that has never answered

`meho_backplane.targets.never_answered` finds a target that has never
answered. Both must be true:

- its last probe failed: the stored `fingerprint` says `reachable: false`
  (a target that was never probed does not count);
- no call that MEHO sent to it came back with success.

A call that came back with success is an audit row of a run operation on
the target in its tenant: `method` `DISPATCH` and
`payload["result_status"]` `ok`. The class is `operation_execution`, or
`legacy_request` for rows written before migration `0106`. A change that
stays inside MEHO, such as an annotation on the map, writes another
`method` and does not count. A request row (`GET`, `POST`, ...) does not
count either. A result that a remote runner sent does not count. A target
that only a remote runner can reach keeps the warning. Create its checks
with `force` (`--force` in the CLI).

`never_answered_ids(session, tenant_id, targets)` looks up only the
targets whose last probe failed, with one query of the audit log for
them. The console target
list shows a "never answered" badge next to the name. The target's own page
shows the warning "This target has never answered". After a re-probe swaps
the fingerprint card, the warning reads itself again from the page, so a
probe that works removes it without a reload. Every way that makes a check
on such a target refuses it unless it sets `force`: a sensor create (422
`sensor_target_never_answered`, also named in a `sensor_connector_mismatch`
refusal) and a dashboard file import (`dashboard_import_target_never_answered`)
(`docs/codebase/sensor.md`). A sensor edit cannot change the target. Nothing
blocks a call to the target. The warning goes away with the first good
answer: a probe that works, or a call that works.

## Control flow — listing targets

### REST and CLI: `GET /api/v1/targets`

1. Tenant comes from the JWT; soft-deleted rows (`deleted_at IS NOT
   NULL`) are excluded.
2. Keyset pagination on `name`: `limit` default 100, max 500; the
   route over-fetches `limit + 1` so `next_cursor` is non-null only when
   another page exists (#1312).
3. Each row is projected to the full `TargetSummary` (including
   `fingerprint`, `secret_ref`, TLS fields) and returned as
   `{items, next_cursor}`.

This path is **not** reduced. It is the operator surface: the CLI
renders the table and pages with `--cursor`, and the rows carry fields
the MCP projection omits. The JSONFlux bound protects an agent's
context window, which the REST front does not feed.

### MCP: `list_targets`

1. **Tenant scope.** No `tenant_id` → the caller's tenant. A slug or
   UUID naming another tenant requires `platform_admin`, held by a
   person. A caller without it may name only their own tenant;
   every other value gets one fixed `-32602` error, whether that tenant
   exists or not, and MEHO reads no tenant row but the caller's own. A
   platform admin naming a tenant that does not exist gets
   `no tenant matches`.
2. **One query.** A single SELECT of the projected columns —
   `id`, `name`, `aliases`, `product`, `host`, plus `fqdn`,
   `tls_server_name`, `high_risk` and `high_risk_source` for the high
   risk mark (see "The high risk mark"; the rows carry it only while
   `AGENT_TARGET_HIGH_RISK` is on) — keyset on `name`,
   `limit` default 100 / max 500, optionally narrowed by the product
   component of `connector_id`. No joins, no per-row follow-up query,
   and the `fingerprint` / `extras` JSON and CA pin are never loaded.
3. **JSONFlux.** The page `{targets, next_cursor}` goes through
   `JsonFluxReducer` with the same default thresholds as every
   `call_operation` result (CLAUDE.md postulate 6):
   - **At or under** (≤ 50 rows and ≤ 4 KB serialized): returned
     unchanged.
   - **Over**: `targets` is absent. The response is the reducer summary
     — `row_count`, `total`, `sample_rows_returned`, `sample_bytes`,
     `source_key: "targets"`, and `next_cursor` (kept as a preserved
     scalar) — plus `handle`, the same `ResultHandle` shape
     `call_operation` returns: `sample_rows` (at most 5 rows within the
     4 KB `jsonflux_sample_byte_budget`), `schema_`, `summary_md`, and
     `fetch_more`. `fetch_more.drill_in` names `result_query`;
     `fetch_more.native_pagination` names `connector_id` / `limit` /
     `cursor` for re-calling `list_targets`.
   - `row_count` and `total` count **this page**, not the tenant.
     `next_cursor` still continues the listing.
4. **Spill key.** The handle is spilled under the **caller's** tenant
   and subject, even when a `platform_admin` listed another tenant:
   `result_query` reads back under the JWT's tenant and subject, so that
   is the only key the caller can drill into.
5. The MCP dispatcher (`mcp/handlers.py`) packs the result as a text
   block **and** `structuredContent` (#2774), then writes the audit row.

An agent reads a reduced page with `result_query(handle_id=…)`: page
with `offset` / `limit`, or pass a `query` such as
`{"select": ["name", "product"]}` or a `product` filter. Narrowing with
`connector_id`, or a smaller `limit`, returns inline rows instead.

Response sizes measured locally for #3858 (in-process test app, SQLite,
rows about 165 bytes each):

| Page | Before (HTTP body / text block) | After |
|---|---|---|
| 89 rows, default `limit` | 30.5 KB / 14.7 KB | 5.1 KB / 2.4 KB |
| 10 rows (`limit=10`) | 3.6 KB / 1.7 KB | unchanged (inline) |
| 500 rows (`limit=500`) | 173 KB / 84 KB | 5.1 KB / 2.4 KB |

End-to-end call time (warm median of 7 calls each, same setup) was
about the same in both versions: about 6–8 ms for an 89-row page and
about 12 ms for a 500-row page.

## The stored `secret_ref`, and a missing secret

A target added without `secret_ref` gets the path
`tenants/<tenant_id>/<name>` (`tenant_secret_ref` in
`connectors/vault/tenant_paths.py`). MEHO reads the target's credential
from Vault there.

- **The answers show it.** `POST /api/v1/targets`, `GET
  /api/v1/targets/{name}`, the REST list rows, `meho targets add` and
  `meho_targets_register` return the stored `secret_ref` and
  `secret_ref_derived`. `secret_ref_derived` is `true` when the ref is
  the path MEHO builds from the target name (`is_derived_secret_ref`).
  `meho targets add` then adds a note after the ref.
- **A missing secret has its own error.** When Vault has no secret at
  the ref, a dispatch answers `target_secret_not_found`. The error
  names the target and the ref, says whether MEHO built the ref from
  the target name, and says how to fix it: store the credential at
  that path, or run `meho targets update <name> --secret-ref <path>`.
  It never shows the hvac text or the Vault URL. The builder is
  `operations/_errors_target_secret.py`.
- **A refused read names its cause.** When Vault refuses to read the
  target's own ref, the loader raises `TargetSecretForbiddenError` and a
  dispatch answers `connector_vault_forbidden` about that ref, with
  `secret_ref_derived`. For a ref MEHO built, the error says "this is the
  default path MEHO builds from the target name" and advises a path MEHO
  may read plus `meho targets update <name> --secret-ref <path>`. A
  refused read of any other Vault path names that path
  (`extras.refused_path`), not the target's ref. Neither shows the Vault
  text or the Vault address.
- **A probe answers the same way.** `POST /api/v1/targets/{name}/probe`
  answers a missing secret with 422 `target_secret_not_found` and a
  refused read with 422 `connector_vault_forbidden`, with the fields and
  text of the call's answer. The console re-probe shows the same text in
  a 422 alert. The `targets.probe` operation gives the same result as a
  call, with its `error_code`.
- **A machine login gets only the own path, unless a person approves.**
  A call of `targets.register` by a machine login waits for a person,
  unless a standing grant or a run approval covers it. The handler checks
  a machine login's call that runs with no person's approval: it may store
  only the new target's own path
  `tenants/<tenant_id>/<name>`, or no path (`secret_ref: null`). MEHO
  also refuses the own path when another target of the tenant, live or
  removed, already stores it. MEHO compares the paths as it reads them:
  the same store and the same path after it cuts the scheme, so
  `vault:tenants/<tenant_id>/<name>` counts as the own path too. The
  answer names the path and says what to do: leave out `secret_ref`,
  pick another name, or ask a person.
  A person's own call, and a call a person approved (the verdict is
  `needs-approval`), may use any path inside the tenant. The check is
  `machine_secret_ref_refusal` in
  `connectors/targets/register_secret_ref.py`; the tests are in
  `tests/test_targets_register_machine_secret_ref.py`.

## Name and host rules for new and changed targets

`TargetCreate` and `TargetUpdate` (`targets/schemas.py`) check the name,
the aliases, the host and the fqdn. The checks live in
`targets/field_rules.py` (#5244). All write paths build one of these two
models, so the same rules apply to `POST` and `PATCH /api/v1/targets`,
`meho targets add`, `meho targets import` and `targets.register`. A broken
value gives a 422 that names the field.

**Name and each alias:**

- must not be blank;
- must not contain a space, a tab, a line break or any other control
  character;
- must not contain `/`. The routes take the name as one path part, so a
  target with `/` in its name could not be read, changed or deleted.

**Host and fqdn:**

- The check looks at the host part MEHO connects to, the same part the
  SSRF guard screens (`_dialed_host` in `targets/ssrf_guard.py`). So a port
  after the host (`db-01:27017`) and a path after the host (`owner/repo`,
  `api.github.com/repos/owner/repo`) still work.
- The host part must be a valid IPv4 address, a valid IPv6 address, or a
  valid DNS host name: parts of letters, digits and `-`, each 1 to 63
  characters long, not starting or ending with `-`. The whole name, in its
  encoded (ASCII) form, must be at most 253 characters. A trailing dot is
  fine and does not count.
- When every part is a number, the value is an IPv4 address and must be
  complete and valid. `10.0.0.` and `10.0.0` are refused.
- The format check runs first. The SSRF guard then runs unchanged. The
  format check does no DNS lookup, so its message never shows an address.

**Targets saved before these rules:** nothing changes. They still resolve
by name or alias and can still be changed or deleted by name. Tests:
`tests/test_targets_name_host_rules.py`.

## Secret field map (#3711)

### What it is for

Many connectors read fixed field names from the target's secret. The SSH
family reads `ssh_private_key`, `username` and `password`. The vSphere
guest operations read `guest_username` and `guest_password`. A secret that
already holds the right values under other names could not back the
target before this change. The only way out was a copy of the secret with
new key names.

A target can now carry `secret_field_map`: a map from the field name the
connector reads to the field name the secret really uses.

```json
{"ssh_private_key": "private_key", "guest_username": "username", "guest_password": "password"}
```

When a connector reads field `X`, MEHO reads the secret's field
`map.get(X, X)`. Fields that are not in the map are read by their own name,
as before. The map holds field names only, never a value. Connector code
does not change and does not know the map exists.

### Where it lives

| Piece | Where |
|---|---|
| Column `targets.secret_field_map` (JSON, nullable, `NULL` = no map) | `db/models/tenancy.py`, migration `0128` |
| `secret_field_map` on `Target`, `TargetSummary`, `TargetCreate`, `TargetUpdate` | `targets/schemas.py` |
| Applying the map when a secret is read | `connectors/_shared/vault_creds.py` (`secret_field_map_of`, `_apply_secret_field_map`) |
| PATCH merge rules and the probe check | `targets/secret_field_map.py` |
| Map carried to a satellite runner | `runner/wire.py` (`ResolvedTargetDescriptor`), `gateway/assignment_service.py` |

The map is applied in `load_basic_credentials` and
`load_vault_secret_data`, so it works for every credential backend
(`vault:`, `gsm:`). It is applied exactly once. A `wrapped:` credential for
a satellite runner is brokered at the centre from the mapped view of the
secret, so the runner that unwraps it does not apply the map again. The map
only applies to the target's **own** secret. Readers that build a small stand-in target around another secret
ref (for example `guest_secret_ref` or a `password_secret_ref` op
parameter) do not copy the map, so it never applies there.

If a mapped source field is missing from the secret, the connector field is
missing too. `load_basic_credentials` then fails with an error that names
both field names (never a value).

### Writing the map

- **Create** (`POST /api/v1/targets`): `secret_field_map` is an object of
  field names. Names are 1 to 200 characters; at most 50 entries.
- **Update** (`PATCH /api/v1/targets/{name}`): entries are **merged** into
  the stored map. A string value adds or replaces that entry. A `null`
  value removes that entry. `"secret_field_map": null` removes the whole
  map. Leaving the field out keeps the map as it is.
- **CLI**:
  - `meho targets add <name> ... --secret-field <connector_field>=<source_field>`
    (repeatable).
  - `meho targets update <name> --secret-field <connector_field>=<source_field>`
    adds or replaces one entry. `--secret-field <connector_field>=` removes
    one entry. `--clear secret-field` removes the whole map.
  - `meho targets import <file>` reads a `secret_field_map:` key on each
    entry. `--secret-field <connector_field>=<source_field>` (repeatable)
    adds the entry to every target in the file and wins over the YAML.
  - `meho targets describe` shows the map as
    `secret_field_map: connector_field=source_field, ...`.

Example for an SSH host whose secret, written by an automation pack, holds
`private_key` and `login`:

```bash
meho targets add web-01 --product linux --host web-01.example.com \
  --secret-ref tenants/<tenant-id>/web-01 \
  --secret-field ssh_private_key=private_key --secret-field username=login
meho targets probe web-01
```

### Check at probe time

`POST /api/v1/targets/{name}/probe` (`meho targets probe`) reads the
target's secret when the target has a map, and checks that every mapped
**source** field exists. If one is missing, the probe fails with a 422 and
does not save a fingerprint. When Vault has no secret at the ref during
this check, the probe answers 422 `target_secret_not_found`; when Vault
refuses the read, 422 `connector_vault_forbidden`. A missing source field
answers:

```json
{"detail": {"kind": "secret_field_map_source_missing",
            "missing_source_fields": ["login"],
            "message": "target 'web-01': the secret has no field named 'login', ..."}}
```

The error holds field names only. A target with no map skips this read. A
failed secret read during the check is an error of MEHO's own secret
path: a 500 `fingerprint_failed`, and the stored result does not change.

The console's Re-probe has its own probe code (`ui/routes/connectors/probe.py`)
and runs the same check first, so a missing source field shows a 422 alert
and nothing is stored, also when the connector's own probe would fail.

### SSH `private_key` alias

As a shortcut for the most common case, the SSH connector
(`connectors/adapters/ssh.py`, `_auth_config`) also accepts a field named
`private_key` when `ssh_private_key` is absent. A secret written by an
automation pack therefore works for SSH key login with no map at all. When
both fields are present, `ssh_private_key` wins.
## Control flow — deleting a target

`DELETE /api/v1/targets/{name}` (a person with `tenant_admin`) and the CLI verb
`meho targets delete <name> [--force] [--confirm]` (#3943) on top of it:

1. The CLI asks y/N first unless `--confirm` is given. Closed stdin
   counts as no, so a script never deletes by accident.
2. The route resolves the name or alias in the caller's tenant (404
   with near-misses, 409 on an ambiguous alias).
3. It counts the `graph_node` rows that point at the target. Audit rows
   are not counted: every request against a target writes one.
4. When that count is above zero and `force` is not set, it answers 409
   with `detail.kind = "target_has_references"` and
   `detail.graph_node_refs`. The CLI prints the count and says to run
   again with `--force`.
5. Otherwise, for a call made with a token, it waits for approval as
   `targets.remove` with the target's id and answers 202 with the
   approval request id. The CLI prints it and exits 0. The steps below
   run once a person approves it, or at once in the console.
6. It sets `deleted_at` (a soft delete) and answers 204. The
   row stays, so audit rows still point at it; every read path filters
   it out. With `force`, the topology nodes stay and keep the deleted
   target's id in `target_id`. The FK's `ON DELETE SET NULL` only acts
   on a hard delete, which this route never does.

## Removing a target (`targets.remove`)

An agent or a person removes a target with
`call_operation(connector_id="targets-registry-1.x", op_id="targets.remove",
params={"target_id": "<target-uuid>"})`. It is the opposite of
`targets.register` (#4623).

- **One delete service.** The op and `DELETE /api/v1/targets/{name}` both
  call `soft_delete_target` in `api/v1/targets.py`. It counts the
  `graph_node` rows that point at the target and refuses when the count is
  not zero, unless `force` is true. Then it stamps `deleted_at`. The REST
  route looks the target up by name, alias or id (see above); the op
  looks it up by id (`resolve_target_by_id`). Both look only in the
  caller's tenant.
- **Result.** `{status, target_id, name}`. `status` is `removed`, or
  `unchanged` when no live target with that id exists in the caller's
  tenant (also for a target of another tenant). A second run gives
  `unchanged`.
- **What stays.** Only MEHO's record goes. The system, its Vault secret and
  its checks stay.
- **Who may ask.** An Operator or an Admin, as a person, an agent login
  or a service login. A Reader is refused.
- **Role at the run.** Only a login with the `tenant_admin` role can
  remove a target, the same rule as the REST route. Any other role gets
  an error and the target stays. The call runs, once approved, under the
  login of the person who approved it, so that person's role counts.
  The role is the one of the role helper,
  `Operator.effective_tenant_role`: a Platform Admin counts as
  `tenant_admin` in every tenant, whatever their role group there is.
  `targets.probe` reads the same role for its own check (not a Reader).
  The sandbox exception of #5480 (a service login under a live delete
  grant) no longer happens: since release 0.50 MEHO makes no delete
  grant.
- **Approval.** `dangerous` with `requires_approval=True`; the name ends in
  `.remove`, so the delete rules apply. Every call waits until an Admin
  or a Platform Admin approves it (the level in force is `destructive`).
  An Admin may approve their own request; an Operator's request needs an
  Admin. See [`mcp.md`](mcp.md#admin-registry-writes-route-through-the-dispatcher).
- **A change of rights.** A removal counts as a change of rights inside
  MEHO (`changes_rights=True`): a target's address and sign-in settings
  decide where MEHO sends its logins. Since release 0.50 it is
  `destructive` (inside MEHO): every call waits for a person, and no grant
  covers it.
- **Preview.** `preview_operation` shows the target (id, name, host), its
  product and the `graph_node` count, and says whether the call would
  remove the target, fail, or return `unchanged`.
- **Audit.** Every call writes an audit row with op id `targets.remove`.
  The REST route keeps its own op id, `targets.delete`.
- Code: `connectors/targets/ops.py` (handler, preview, registration) and
  `connectors/targets/schemas.py`. Tests: `tests/test_targets_remove_op.py`.

## Detecting a target's product and version (`targets.probe`)

An agent runs detection on a target with
`call_operation(connector_id="targets-registry-1.x", op_id="targets.probe",
params={"name": "<target-name>"})`. So a target the agent registered with
`targets.register` gets its detected product and version without a person.

- **Risk level `safe`, no approval.** The op declares the effect `read`:
  it only reads the system, at the address a person approved when the
  target was registered and with the target's own stored login. What it
  stores is MEHO's own record of the system's answer, which the next probe
  replaces. So after a person approved `targets.register`, the probe runs
  at once, with no second approval. Release 0.50 had it at `caution` with
  approval on; registration never lowers a stored level, so the first start
  of a newer release sets that one stored row to `safe`
  (`operations/targets_probe_upgrade.py`, only when the row holds exactly
  the values 0.50 wrote and is turned on). Its class is `write` (for the
  audit row and the feed), and it is declared a safe write
  (`declare_safe_writes`): a health check never runs it, a satellite runner
  never takes it as a read, and the role check counts a Reader's call as a
  change, also after an admin raises its level. The handler refuses a
  Reader too.

Registration itself does not contact the system: its login is often
stored only after the target exists. So a new target has no fingerprint,
and each register path says so and names the probe:

- `targets.register` and `meho_targets_register` return a `next_step`
  text that names this `call_operation` and `meho targets probe -- <name>`.
- `meho targets add` prints `Not probed yet. Run meho targets probe -- <name> ...`
  under the target (not with `--json`).
- In both CLI commands the name is quoted for a POSIX shell, and `--`
  comes before it. So the command is safe to copy for any valid name,
  also one with `;`, a quote or a leading `-`.
- `POST /api/v1/targets` returns `fingerprint: null`. The OpenAPI text of
  the `fingerprint` field says what null means and names
  `POST /api/v1/targets/{name}/probe`.

- **One code path.** The op and `POST /api/v1/targets/{name}/probe` both
  find the target with `resolve_route_target` (name, alias or id, in the
  caller's tenant) and then call `probe_and_store_fingerprint`, both in
  `api/v1/targets.py`. It picks the connector, asks the system, and stores
  the answer in `targets.fingerprint`. When something fails, nothing is
  stored and the last answer stays. When the connection settings of the
  target, the fields that choose its connector (`preferred_impl_id`,
  `version`), the stored detected product and version, or the time of its
  last connection change (`connection_changed_at`, also a new credential
  under the same `secret_ref`) changed while the probe ran, the probe
  stores nothing and answers 409: probe the target again. A probe that
  fails, or whose target is gone or outside the view, checks the view
  first: a target the caller cannot see gets the answer of a new lookup
  of the name, alias or id the caller typed.
- **Policy on the named target.** The op declares `name` as the param that
  holds its target (see
  [An operation names the param that holds its target](#an-operation-names-the-param-that-holds-its-target)).
  So the dispatcher's one policy check sees the found target, and a grant
  that names that one target counts. A deny grant for it refuses the call,
  and nothing is stored. Another target of the same agent is still probed.
  The REST route checks MEHO's policy for `targets.probe` on the found
  target (`probe_policy_refusal`, through `secondary_target_refusal`) for
  an agent, service or runner login and answers 403
  `{"error": "denied", ...}` on a refusal. For a person these rules are the
  role gate the route already has.
- **A call that waits for approval.** An agent with a `needs-approval`
  grant parks the call; the request records the found target. The approved
  run checks who asked again on that target, from the saved record of who
  asked, with the MCP profile of that session, whoever runs it. A deny for
  the target added while the request waited still stops it; nothing is
  stored then.
- **The view of the caller.** The dispatcher, and the handler by the id the
  dispatcher found, find the target as the caller may see it (through
  `seen_by_caller`). A hosted agent with a connector list sees only
  the targets of those connectors, and an MCP session with a profile only
  the targets of the profile's connectors. In the run of an approved
  request the profile is the one of the session that asked, whoever runs
  the request. A target outside that view gets the `no_target` answer of a
  name with no target: no probe is sent and nothing is stored. To store
  the result, MEHO reads the target a second time under a row lock and
  checks the view on the locked values. A target that left the
  view, or was removed, while MEHO waited for the system gets the same
  `no_target` answer, and nothing is stored.
- **Result.** `{target_id, name, vendor, product, version, build, edition,
  reachable, probed_at, probe_method}`. The connector's `extras` are not in
  the result. An unreachable system that the connector reports as
  `reachable: false` is stored and returned like that. A connector that
  lets out an error of the target is stored the same way
  (`fingerprint_or_unreachable`); with the switch below off the call
  then answers the `fingerprint_failed` error of v0.49.0, with it on the
  call returns the stored result. An error of MEHO's own read of the
  target's secret gives an error and keeps the stored result, also when
  the connector caught it. A failed record holds its `reason` (see "Why a probe failed"
  below); a success record holds neither `reason` nor `refusal`.
- **Switch `TARGETS_PROBE_REASON`** (off by default, listed under
  `agent_switches` of `GET /version`). Off: the answer, its response schema
  and the operation's text for the agent are those of v0.49.0, byte for
  byte (`test_with_the_switch_off_the_agent_reads_what_v0_49_gave`). On:
  the answer also holds `reason`, and the text says what to do for each
  reason. MEHO reads the switch when it registers the operation, so a
  change needs a restart.

### Why a probe failed (`reason`)

A probe that cannot detect the system stores `reachable: false` and a
`reason`. The list is the same for every connector kind
(`ProbeFailureReason` in `connectors/schemas.py`):

| `reason` | What happened |
|---|---|
| `address_refused` | MEHO's address rule refused the address. Nothing was called. |
| `name_unresolved` | The host name has no address, so the rule could not check it. Nothing was called. |
| `connect_failed` | MEHO got no connection: refused, timed out, no route. |
| `auth_failed` | The system refused the login. |
| `access_denied` | The system took the login, but the account may not read what the probe reads (MongoDB code 13, a Kubernetes 403). |
| `tls_failed` | MEHO did not trust the certificate of the system, or it does not match the host name (a certificate verify error). Any other TLS error, for example HTTPS to a plain HTTP port, is `other`. |
| `other` | Any other failure, for example a credential MEHO could not read. |

- **Set where the failure happens, from the class of the error.** Never
  from the text of the error. The shared helpers are in
  `connectors/_shared/fingerprint.py`: `failure_reason` picks the reason,
  `unreachable_fingerprint` builds the result. The address rule's error is
  found also when a driver or the shared HTTP client wraps it.
- **`refusal`.** For `address_refused` and `name_unresolved` the result
  also keeps the address rule's own fixed text from the failed try. The
  "Test connection" card shows it and never asks the rule again.
- **`extras.error`** is the error's class name and the reason, for example
  `InvalidPasswordError: auth_failed`. It never holds the text of the
  system (a URL, a user name, an address), and neither does the log line
  of the probe.
- **Which kinds.** The shared HTTP client and the HTTP connectors, the SSH
  connectors, PostgreSQL, MSSQL, MongoDB and Kubernetes. A Kubernetes probe
  that cannot reach the API server gets `reachable: false` with a reason
  (stored only with the switch `TARGETS_PROBE_REASON` on, see below); a
  credential MEHO cannot read still gives an error. The Vault probe is
  left out: it checks MEHO's own Vault connection, not the target's
  address, and it is not under the net below.
- **The net under every kind.** `fingerprint_or_unreachable` runs the
  connector's `fingerprint` for the REST probe, `targets.probe`, the
  "Test connection" card and the console re-probe. An error the
  connector lets out becomes a `reachable: false` result with the reason
  of its class (else `other`) and its class name; the log line holds the
  class name and the reason only. Whether it is stored is the caller's
  choice (see "The answer with the switch off").
  - **Who failed is decided at the place.** Every error that leaves
    MEHO's read of the target's secret (`vault_creds._resolve_and_load`,
    which notes it for the probe) is MEHO's own, whatever its class: it
    is raised again unchanged, nothing is stored, and the stored result
    stays. As a second line, the classes of `SECRET_READ_PATH_ERRORS` and
    an `HTTPException` are raised again too. When the connector caught
    such an error itself and returned `reachable: false` (any catch, also
    a catch marked `released_as_error`), the connector's result is not
    stored and the stored result stays. MEHO
    raises a `CaughtSecretReadError` in place of the store's error. It
    holds only the kind of the store's error, its HTTP status when the
    store raised an HTTP error, and a fixed message, with no link to the
    store's error. So the REST probe and `targets.probe` answer the
    `fingerprint_failed` error with the error's kind and the fixed
    message, or, for an HTTP error of the store, its status with the fixed
    message. No answer, card, stored result or log line holds any text of
    the store's error, which can hold a secret. A missing secret and one
    the store refuses keep MEHO's own answer for them. A `reachable: true` result is
    stored as usual, because the system answered. A read of the same
    secret that works later in the same probe (a retry) removes the noted
    errors of that secret (`note_secret_read_success`). The same secret
    means the same store kind and parsed place, under any name: for Vault
    the mount and the path, for Google the project, the secret name and the
    version (`latest` when none is written). So `targets/x` and
    `vault:targets/x` are one secret, and so are `gsm:p/s` and
    `gsm:p/s/versions/latest`. The earlier failed
    read is then not the cause, and the probe's result is the target's. A
    good read of another secret removes nothing. A cancel passes too.
  - **The "Test connection" card** says "MEHO could not read the secret
    of the target from the secret store" for every error of that read,
    also one the store raised as an HTTP error (the card watches the
    secret reads of its probe itself), not a text about the system. A
    secret that is missing or that the store refuses keeps its own text.
    When MEHO did not call the store at all, the card says so: the target
    has no secret path, or its path is in a wrong form (a kind of store
    that MEHO does not have, or a Vault path that starts with
    `secret/data/`, or a Google path with no secret name). A Google project
    that is not on MEHO's list of allowed projects gets its own text, which
    names the project setting. Each failed read is noted once, as a
    `SecretReadFailure` record: the store kind and the parsed place, and the
    reason, set at the step where the read failed. The card shows the text
    for the reason of the read that ended the probe: the newest failed read
    that no good read cleared. The answer carries that reason.
  - **The REST probe, `targets.probe` and the console re-probe** read the
    same records: `fingerprint_or_unreachable` gives them to its caller.
    The read of the target's field map (`check_secret_field_map_sources`)
    runs first, under the same watch, for every kind, also for the Vault
    and OpenBao kinds. When a probe ends with an error and a failed read at
    the store is on record, one function (`secret_read_answer`) builds the
    answer from the newest such record, whatever error the connector
    raises (also its own error that repeats the store's text), never from
    an error's text: the store's HTTP status (`store_error_status`, for
    FastAPI's and Starlette's `HTTPException`) and the fixed message; else
    MEHO's usual `fingerprint_failed` 500 with the class of the store's
    error and the fixed message. The `targets.probe` error starts with the
    store's status. A connector's own message is used only when no failed
    read at the store is on record. Before MEHO's answer replaces the
    store's error, that error is logged once as `vault_request_failed`,
    with the store's request ID and, during a probe, no store text.
  - **The answer with the switch off.** An error that v0.49.0 answered as
    an error (one the connector lets out, and one of a catch this change
    added, such as the Kubernetes fingerprint's) is that error again: the
    REST probe and `targets.probe` answer the `fingerprint_failed` error of
    v0.49.0, nothing is stored, and the stored result stays. One answer
    differs from v0.49.0 on purpose: a secret store error that the
    connector lets out keeps the status and error class of v0.49.0, with
    MEHO's fixed message in place of the store's text. With the
    switch off no REST or operation answer holds `reason` or `refusal`.
    With the switch on, both store such a result with its `reason` and
    answer it. A result that a connector's own catch of v0.49.0 returns for
    an error of the target is stored in both states, as on the release
    (with `reason` and the short `extras.error`). The "Test connection" card and the console re-probe
    store no such error in either state, as before this change; the card
    shows its reason from the unstored result. The console re-probe
    answers HTTP 500 as on v0.49.0, but the error it lets out
    (`TargetProbeFailedError`) holds only the class name and the reason,
    with no cause, so the request log gets none of the system's text.
  - **No text of the system in a log.** For an error of the target, no
    log record holds the error's message, headers or body: not the net's
    own line (`probe_fingerprint_unreachable`, class name and reason), not
    the request log, and not the server's log of an error that leaves the
    app. A test checks each record as it is logged for the REST probe,
    `targets.probe`, the card and the console re-probe, in both switch
    states. With the switch off, the `fingerprint_failed` answer of the
    REST probe and `targets.probe` holds the error's text, as on v0.49.0.
  - The Vault and OpenBao kinds (`probes_meho_secret_store`) probe MEHO's
    own Vault connection, so they are not under the net: their answer
    and stored result are those of v0.49.0.
  - The proof: `tests/test_probe_release_compare.py` runs one case table
    over every kind on release 0.49.0 (its answers are in
    `tests/fixtures/probe_release_v0_49_0.json`) and on this code, and
    names each allowed difference of the stored record.
- **A 403.** Read from the failed request, never from a text: a 401 on
  any request is `auth_failed`; a 403 on the login request (the shared
  HTTP client marks each login it sends) is `auth_failed`; a 403 on any
  other request is `access_denied`. Azure's `AzureForbiddenError` and
  Entra's `EntraPermissionError` (a 403 on the probe's read) are
  `access_denied` too. `other` is never wrong; it is less exact.
- **Stored values that change** against v0.49.0:

  | Case | v0.49.0 | This version |
  |---|---|---|
  | A connector's own catch returns "not reachable" | the error text of the system | `reason`, and `extras.error` as class name and reason (both switch states) |
  | Kubernetes: a failure of the connection, the login or the read | HTTP 500, nothing stored | with the switch on: stored `reachable: false` with a reason, answered 200; with the switch off: HTTP 500, nothing stored |
  | Any other error of the target that v0.49.0 answered as an error | HTTP 500, nothing stored | with the switch on: stored `reachable: false` with a reason, answered 200; with the switch off: HTTP 500, nothing stored |
  | MEHO's own read of the target's secret failed, and the connector caught the error and returned "not reachable" | the connector's "not reachable" stored, answered 200 | the `fingerprint_failed` error with the class of the secret read error and a fixed message (no text of the error); the stored result stays (both switch states) |
  | A probe that worked | no `reason`, no `refusal` | the same |

- Tests: `tests/test_probe_reason_by_kind.py` (every kind and case through
  the real probe path and the real address rule),
  `tests/test_probe_unusable_answers.py` (every kind of the registry
  against twelve answers MEHO cannot use, through the stored path of the
  switch on) and
  `tests/test_connectors_shared_fingerprint.py`.
- **Errors.** An unknown target, a target of another tenant, a product
  with no connector, or an error of MEHO's own secret path give an error
  that names the cause (the same cause the REST route gives as 404, 501,
  409, 422 or 500).
- **Role.** Like the REST route, it needs the `operator` or `tenant_admin`
  role. A `read_only` login is refused.
- **Risk level.** `safe`, no approval: it reads the system and writes only
  the detected fields of MEHO's own target row.
- **Audit.** Every call writes an audit row with op id `targets.probe`.
- Code: `connectors/targets/probe.py` (schemas, handler, registration).
  Tests: `tests/test_targets_probe_op.py`.

The web console's "Test connection" button calls the same
`probe_and_store_fingerprint` as its second step. Before it, the button
sends the target's own `secret_ref` through `update_target` (so connectors
drop their kept logins), and after it, it runs the connector's
`test_operation`. See "Test connection on the target page" in
[ui.md](ui.md).

## Changing a target from an agent (`targets.update`)

An agent or a person changes fields of one target with
`call_operation(connector_id="targets-registry-1.x", op_id="targets.update",
params={"target_id": "<target-uuid>", "secret_ref": "<vault-path>"})`, or
with the operator-plane MCP tool `meho_targets_update`. People also have
`meho targets update` on the CLI, which calls `PATCH`. A `PATCH` made
with a token becomes a call of this op.

- **A change of rights.** A change of a target counts as a change of
  rights inside MEHO (`changes_rights=True`): its address and sign-in
  settings decide where MEHO sends its logins. Since release
  0.50 it is `destructive` (inside MEHO): every call waits for a person,
  and no grant covers it.
- **One code path.** The handler finds the target by id in the caller's
  tenant (`resolve_target_by_id` with `for_update=True`, which locks the
  row until the change commits) and hands that row to
  `apply_target_update`, the code that `PATCH` runs after its own lookup.
  MEHO does not look the target up again by name, so a target deleted
  before the lock gives an error, and no other target with that name or
  alias is changed. So every check of
  `PATCH` applies (product, `secret_ref` tenant path, host, TLS,
  `secret_field_map` merge, Vault login keys in `extras`), and the change
  drops kept logins like a `PATCH` does.
- **By id, not by name.** An approved call changes the target the
  approver saw. The preview names that target. Its `changes` map shows
  each sent field with its stored value and its new value
  (`{"host": {"from": "<stored>", "to": "<new>"}}`), so the approver sees
  what the call changes. Secret-shaped values are hidden the same way as
  in the generic parameter echo; `secret_ref` is a path and shows. The
  approval request always holds `changes`. The agent's own
  `preview_operation` holds it only with the `PREVIEW_TYPED_WRITES`
  switch on (off by default).
- **Change one extra.** `extras_changes` is the merge form of `extras`: a
  map from a key to a value. A value sets or replaces that key and keeps
  its JSON type (text, number, `true` or `false`, list, map). `null`
  removes the key. A key that is not named keeps its value and its type.
  `extras` replaces the whole map. A `null` for either field,
  `{"extras": null}` or `{"extras_changes": null}`, is refused with 422
  and changes nothing: send `{"extras": {}}` to remove every key. A body
  with both fields is refused
  (`TargetUpdate`, and for `targets.update` a params check before the call
  can wait for approval, so no approval request is stored). The merge (`targets/extras_changes.py`) runs when the
  change runs, on the map stored then, so a key added while the call
  waited stays. The merged map goes through the checks of a full `extras`:
  the size limit, the platform-admin check of the Vault login keys and the
  Keycloak realm check. The approval card shows, for each named key, its
  stored and its new value. Values are hidden on the whole stored map and
  the whole map after the change first, so the card hides what the card of
  a full `extras` change hides. The audit row carries the key names that
  were set and removed (`extras_keys_set`, `extras_keys_removed`), never
  the values. The answer of the operation holds the same two lists, and no
  value of `extras`, because it is also stored in the audit row and in the
  approval request; read the target to see the values. A realm warning in
  that answer names the key `managed_realm`, not the realm. When the
  request runs, or ends without a run (rejected, withdrawn, expired),
  MEHO replaces each value of `extras_changes` in the stored params with
  the marker it uses for a secret value; the key names stay
  (`declare_hidden_stored_map_values` in `op_classes.py`). A value can be
  secret only next to a stored key, so every value goes. A run again
  without params then needs the params. A change in the web
  console runs at once and answers with the whole target. It locks the
  target row (`SELECT ... FOR UPDATE`) and merges into the extras of that
  locked read, so two changes of different keys at the same time both
  stay. A change of only the JSON type of a value (`1` to `true`) is
  stored. The Vault login keys (`vault_role`, `vault_mount`) are compared
  with their JSON type too, so a change of only the type needs a platform
  admin. CLI:
  `meho targets update <target> --set-extra key=value` (text),
  `--set-extra-json key=<json>` (typed) and `--unset-extra key`, each
  repeatable. To correct the realm of a Keycloak target:
  `meho targets update <target> --set-extra managed_realm=<realm>`.
- **Fields.** Every field of `TargetUpdate` except `name`. Only the sent
  fields change; an explicit `null` clears a nullable field. A `null` for
  a field that must have a value (`aliases`, `product`, `host`,
  `auth_model`, `vpn_required`, `verify_tls`, `extras`, `extras_changes`)
  is refused with 422 that names the field, and nothing changes. This holds
  for `PATCH` too, before a call can wait for approval. The published
  schema of `TargetUpdate` has `null` in the type of a field only when
  `null` clears it (`_null_refused` in `targets/schemas.py`;
  `tests/test_targets_update_null_fields.py` pins every field). A call with
  no field besides `target_id` is refused, and nothing changes.
- **Role.** The role floor is `tenant_admin`, like `PATCH`. A person with
  the `operator` role is refused on every path, also through
  `call_operation`; the audit row says `denied`.
- **Risk level.** `dangerous` with `requires_approval`: every call waits
  until a person with `tenant_admin` approves it. `host` and `fqdn` are
  marked as addresses MEHO connects to (`x-meho-caller-address: true`), and
  the call can change `secret_ref` and `extras` (a connector can read rules
  from `extras`). So a call that changes only `extras` waits too, also
  under a standing grant, and its card shows the old and the new `extras`.
  Only the web console changes a target at once.
- **Result.** `{target_id, name, product, version, host, updated_fields}`.
- **Errors.** An unknown id, a target of another tenant, or a failed check
  give an error that names the cause; nothing changes.
- Code: `connectors/targets/update.py` (schemas, handler, preview,
  registration), `mcp/tools/targets_update.py`. Tests:
  `tests/test_targets_update_op.py`.

## Dependencies

- SQLAlchemy 2.0 async sessions. A column select returns `Row` objects
  with attribute access by column name, not ORM instances.
- `JsonFluxReducer` and `ResultHandleStore`, which uses the result-cache
  Valkey (`RESULT_CACHE_REDIS_URL`; when unset, the broadcast Valkey
  `BROADCAST_REDIS_URL`). If the store cannot persist the
  spill, the handle still ships with `drill_in.available=false` and
  `reason="result_store_unavailable"`; the agent falls back to
  `native_pagination` (narrow with `connector_id`, or a smaller
  `limit`). See [`result-spill.md`](result-spill.md).
- Settings: `jsonflux_sample_byte_budget` (preview size),
  `result_handle_max_spill_rows` (spill cap, default 10000, above the
  500-row page maximum).

## Known issues

### #3858 — default `list_targets` timed out and returned inline rows above the threshold

**Symptom (field test #3143 F10).** On a tenant with 89 targets, the
default-params `list_targets` call from Claude Desktop timed out twice,
while 10-row pages returned instantly. The call also returned all 89
rows inline, above the size at which postulate 6 says a set-shaped
result becomes a handle.

**Root cause.**

- *Server-side latency was not the cause.* The suspected per-row
  fingerprint or probe joins do not exist. The MCP handler (and the
  REST route) ran one keyset SELECT; there was no N+1. Reproduced
  locally, the old 89-row default call had a warm median of about 6 ms
  (7 calls, in-process test app, SQLite). The handler did hydrate whole ORM rows, decoding each target's
  `fingerprint` / `extras` JSON and CA pin only to project five fields;
  that per-row decode is small but was the only per-row work on the
  path.
- *What scaled with the row count was the response size.* The handler
  bypassed JSONFlux. Only `call_operation` went through the reducer, so
  `list_targets` inlined every row, and the dispatcher emits the payload
  twice (text block and `structuredContent`). The 89-row default call
  put about 30 KB on the wire, against about 3.5 KB for a 10-row page;
  response size was the one input that differed between the calls that
  timed out and the calls that returned instantly. The size-dependent
  cost is on the client path (Desktop, the `mcp-remote` stdio bridge,
  the model's context). The field session's audit rows, which would
  confirm the server-side duration of the two timed-out calls, were not
  readable from the implementing session.

**Fix.** `list_targets` now reduces an over-threshold page through the
same `JsonFluxReducer` `call_operation` uses and returns a summary plus
`handle`, as described under [MCP: `list_targets`](#mcp-list_targets).
The query now selects the five projected columns only. The
`outputSchema` declares the reduced fields and no longer requires
`targets`. Tool name, arguments, the default `limit` of 100, and the
inline shape for small pages are unchanged. REST and the CLI are
untouched.

**Regression tests.** `backend/tests/test_mcp_list_targets_result_handle.py`
covers: an 89-row default page returns a handle and no inline rows,
within 4 KB; all rows read back through `result_query` (paging and
query); small pages stay inline; a `platform_admin`'s cross-tenant
handle is readable by the caller; and the listing is one SELECT with no
`fingerprint` or CA-pin column.
`test_list_targets_reduced_page_conforms` in
`backend/tests/test_mcp_output_schema_conformance.py` validates the
reduced payload against the declared `outputSchema`, which Claude
Desktop enforces client-side.

**Pending human verification.** The live check (default `list_targets`
under 5 s from Claude Desktop on a tenant with 89 or more targets) needs
a Desktop session against a deployed backplane running this release.

### MCP `next_cursor` on an exactly full last page

`list_targets` sets `next_cursor` whenever the page fills `limit`, so a
tenant whose target count is an exact multiple of `limit` gets one extra
empty follow-up page. The REST route avoids this by over-fetching
`limit + 1` (#1312). Not changed by #3858.

## References

- #3858, field test #3143 (F10).
- CLAUDE.md postulate 6 (JSONFlux and result handles); v0.1-spec §4.
- [`result-spill.md`](result-spill.md) (spill and `result_query` read-back);
  [`../architecture/jsonflux.md`](../architecture/jsonflux.md) (reducer contract).
- [`mcp.md`](mcp.md) (tool inventory, `structuredContent` emission, #2774).
- [`api-shape-conventions.md`](api-shape-conventions.md) §14 (MCP list-tool
  `limit` / `cursor` parity).
- #3711 (secret field map). Related work: #3364 (`guest_secret_ref` picks
  *which* secret a guest operation reads; the map picks *which field*).
- #134 (preview serialized once, on `handle.sample_rows`); #1312 (REST
  `limit + 1` over-fetch); #1641 (cross-tenant listing gated to
  `platform_admin`).

## Target record schema (toolkit targets file)

- One record of the toolkit's `targets.yaml` is described by
  `TargetRecord` in `backend/src/meho_backplane/targets/file_schema.py`.
  It covers the product, the version and the `fingerprint` fields
  (vendor, product, version, build, edition, reachable, probed_at,
  probe_method, extras, and the optional reason and refusal of a failed
  probe). The two optional fields came without a new schema number: a
  record without them is valid as before.
- The schema carries the limits of `TargetCreate`: the length limits, the
  name rule (no whitespace, control character or `/`, also for aliases),
  at most 50 entries in `secret_field_map`, and no `tls_ca_pin` together
  with `verify_tls: false`. The host rule is only stated in words, because
  a port or path after the host is allowed. `version` may be `null`; the
  CLI, the console and the API all accept it.
- The schema is published as `docs/schemas/target-record-v1.schema.json`.
  Make it again with
  `cd backend && uv run python scripts/generate_targets_file_schema.py`.
- The model is for the schema file and for tests. The import does not
  use it. `meho targets import` (`cli/internal/cmd/targets/import.go`)
  and the console import (`ui/routes/connectors/import_view.py`) map keys
  on their own. The console import had no `version`, `verify_tls`,
  `tls_ca_pin`, `tls_server_name`, `secret_field_map` or
  `flight_recorder_capture`, so those keys went into `extras`. It maps
  them to columns now.
- `backend/tests/test_targets_file_schema.py` keeps the schema, the CLI
  key list and the console key list the same, and imports the made-up
  toolkit file `backend/tests/fixtures/toolkit-targets-v1.yaml`. The Go
  test `TestToolkitTargetsFileImportsWithoutEdits` reads the same file.
- A record still needs `host`. A toolkit entry without one (a cloud
  project reached by project id) is refused by both imports.
