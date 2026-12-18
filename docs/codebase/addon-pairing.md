# Add-on pairing

The pairing handshake + identity plane — the foundation of the add-on
pairing contract. It lets a sibling add-on
product (the first one is meho-automation) pair once with the
backplane and become a first-class, governed peer, while an **unpaired**
backplane stays byte-identical to a never-paired one.

Pairing is deliberately **not** connector registration. A connector is a
managed vendor system below the narrow waist; a paired add-on is a peer
control plane beside it, integrated through the governance planes
themselves. The agent surface (the meta-tool waist) is untouched by this
task — an add-on identifier is data (`op_id`, a DB row), never a tool name.

## Overview

Pairing does three things, all audited and reversible:

1. **Identity** — provisions a confidential Keycloak client-credentials
   client tagged `kind=service` (`principal_kind=service`) and hands the
   add-on its one-time `client_secret`. The add-on authenticates as this
   **service** principal. The person who pairs chooses whether the add-on
   may use operations (see **The operations choice** below). Pairing never
   gives the Admin role.
2. **Versioned contract negotiation** — the add-on advertises the contract
   version it speaks and the oldest backplane it will accept; the backplane
   pins both directions (below) and persists the negotiated version.
3. **Health / liveness** — the pairing's contract compatibility (re-evaluated
   live against the current backplane) and last liveness heartbeat surface in
   `/api/v1/health` (and therefore the `meho_status` MCP tool and
   `meho status --json`; the text output of `meho status` does not show
   pairings) and the `/ui/pairing` console panel.

**Unpair** is reversible: it deletes the Keycloak client (the authoritative
kill switch) then hard-deletes the pairing row. The row is not soft-kept — an
unpaired backplane is byte-identical to a never-paired one; the append-only
`audit_log` retains the pair/unpair history. The name frees up for a clean
re-pair.

## The operations choice

The person who pairs an add-on chooses whether it may use operations. The
choice is stored in `addon_pairing.operations_access` and shown by
`meho addon show` and `meho addon list` (and the `operations_access` field of
the REST answers).

| Choice | How to pair | Role of the add-on login | What the add-on may do |
|---|---|---|---|
| No operations (default) | `meho addon pair <name>` | Reader | Send its heartbeat, declare its capabilities, read its events, call `GET /api/v1/health/live`. |
| Operations | `meho addon pair <name> --operations` (REST: `"operations_access": true`) | Operator | Also call `GET /api/v1/health`, search, preview and call operations and read stored results. A read runs inside its read scope. Every change waits for a person unless a standing grant or a run approval covers it. |

The answer of pairing has the field `access`: one plain line that says what
the choice means. An add-on with operations access can never approve, reject
or make a grant: those routes are for people only.

To change the choice, unpair the add-on and pair it with the other choice.
There is no change in place. The new login has a new sub, so its read limits
and standing grants are set for it. The steps, in order, are in the add-ons
guide (`docs-site/guides/add-ons.md`, "Operations access"); the pair command
takes `--owner-sub` so the owner stays the same. To go back to an older
release, first unpair every add-on that has operations access: an older
release does not know the short list and gives an add-on login with the
Operator role every route of that role.

### The short list of routes

A paired add-on reaches only a short list of REST routes. The list is in one
place: `backend/src/meho_backplane/auth/addon_routes.py`. It is
default-deny: every route that is not on the list answers 403, also a route
that is added later.

MEHO knows a paired add-on from its pairing record: a service login whose
`sub` is the login id (`service_account_sub`) of a row of `addon_pairing`.
The client id counts only for a row with no recorded login id (a pairing
from before that column). A token whose client id has the add-on form
(`addon:<name>`, the form the pairing code makes) and that has no pairing
record reaches no route: 403 `addon_login_not_paired`. A new pairing of the
same name keeps the client id and gets a new login, so a token of the old
login is refused this way after the unpair and after the new pairing; only
the new login works. The check runs in the
sign-in step of every REST route (`_bind_operator` in `middleware.py`),
before the role check of the route. It changes nothing for a person, an agent
login, a runner or a service login with no pairing.

- **Every paired add-on** (`ADDON_ROUTES`): heartbeat, events, the
  capability declaration and `GET /api/v1/health/live`.
- **With operations access** (`ADDON_OPERATIONS_ROUTES`), also:
  - `GET /api/v1/health` (its role check stays: it reads the secret store);
  - operations: groups, search, governed sub-operations, preview, call,
    result query, the state of its own run and the cancel of its own run;
    `POST /api/v1/policy/explain` asking for itself (`me`) only;
  - targets: list, show and probe (MEHO asks the policy of `targets.probe`
    first);
  - topology: the seven reads, and the refresh inside its read scope;
  - connectors: the list;
  - its own requests: ask for, show and end its own run approval; run its own
    approved request again; read the result of, or withdraw, its own
    approval request.

The answers:

| Caller | Route | Answer |
|---|---|---|
| Add-on without operations | on the operations list | 403 `{"detail": "insufficient_role", "message": "This login has no access to operations. Pair the add-on again with operations access."}` |
| Any paired add-on | on no list | 403 `{"detail": "addon_route_closed", "message": "This route is not open to an add-on. ..."}` |
| Add-on login with no pairing record | every route | 403 `{"detail": "addon_login_not_paired", "message": "This add-on login has no pairing. ..."}` |
| Add-on with operations | the state of another login's run, another login's run approval | 404 |

A new route is closed to add-ons. The guard test
`backend/tests/cross/test_addon_routes_guard.py` calls every route of the app
as both kinds of add-on. It fails for a signed-in route that is on no list:
put the route on a list in `addon_routes.py`, or in
`backend/tests/cross/addon_closed_routes.txt` to keep it closed.

The MCP endpoint and the web console are not on the list. A paired add-on's
token has the REST audience only, and it cannot sign in to the console. The
MCP sign-in step (`verify_mcp_jwt_and_bind` in `mcp/auth.py`) still runs the
same check (`reject_addon_on_mcp`), so a token minted for the MCP audience
gets the answers of the table: 403 `addon_route_closed` for a paired add-on and
403 `addon_login_not_paired` for an add-on login with no pairing. The check
reads the `azp` claim as well as the client id, because a person-kind token
has no client id: a token an add-on client got for a person is refused the
same way, on REST routes too.

## Contract negotiation and version skew

Contract versions are monotonic integers (one publisher, a small set of
first-party consumers — a counter carries all the pinning semantics without a
dotted-string parser). The backplane declares:

- `BACKPLANE_CONTRACT_VERSION` — the contract this build speaks.
- `MIN_SUPPORTED_ADDON_CONTRACT_VERSION` — the oldest add-on contract it
  still accepts.

The pair request carries `addon_contract_version` (what the add-on speaks)
and `addon_min_backplane_version` (the add-on's backplane floor).
`negotiate()` pins **both** directions:

| Direction | Condition | Result |
|---|---|---|
| add-on too old | `addon_contract_version < MIN_SUPPORTED_ADDON_CONTRACT_VERSION` | refuse — code `addon_contract_below_backplane_minimum` (409) |
| backplane too old | `addon_min_backplane_version > BACKPLANE_CONTRACT_VERSION` | refuse — code `backplane_contract_below_addon_minimum` (409) |
| compatible | both floors satisfied | negotiate `min(addon_contract_version, BACKPLANE_CONTRACT_VERSION)`, persist |

`is_contract_compatible()` re-applies the same two checks to a **persisted**
pairing against the *current* backplane constants. This is the health signal:
a pairing that negotiated cleanly against an earlier build can drift
incompatible after an upgrade that raised the minimum past the add-on's
advertised version, or a downgrade that dropped the backplane version below
the add-on's floor. Either way the pairing reads `contract_compatible=false`
in `/status` and the console without a re-handshake.

## Capability advertisement (#3026)

On top of the pairing, an add-on **declares the surfaces it contributes** —
meta-tool families, CLI verb families, console panels, event kinds — against
the contract version it negotiated. The backplane persists the declaration and
reports which surfaces are *active* (paired **and** contract-healthy).

Capability advertisement is deliberately **not** MCP-tool registration
(postulate 5): a declared surface is *data* (an `addon_capability` row), never
a tool name on the agent waist. The `test_addon_pairing_conformance` seed still
holds — an unpaired backplane grows no agent surface — and the capability
plane is an operator/add-on-plane surface beside it.

- **Vocabulary versioned with the contract.** `CapabilityKind` is the closed
  set of surface kinds contract v1 understands (`meta_tool_family`,
  `cli_verb_family`, `console_panel`, `event_kind`). A declaration naming an
  unknown kind is rejected loudly — a 422 at the REST boundary, and the
  `addon_capability.kind` CHECK constraint guards a direct insert at rest.
  Growing the vocabulary is a coordinated change across the enum, the CHECK,
  and `models.ADDON_CAPABILITY_KINDS` (drift-guarded in
  `test_addon_capability_service`).
- **Replace-all declaration.** `declare()` deletes the pairing's prior
  capability rows and inserts the new set in one transaction, stamped with the
  pairing's negotiated `declared_contract_version`. A capability dropped from
  the list leaves no residue.
- **Activation is derived, never stored.** A capability is active only while
  its pairing satisfies `is_contract_compatible()`. `active` on the read
  surface, and membership of the tenant-wide `active_capabilities()` view,
  flip with pairing health without any row being written twice. A pairing
  driven contract-incompatible reads `active=false` and drops out of the
  activation view while its declaration persists (health can recover).
- **Deactivation leaves no dead surfaces.** `addon_capability.pairing_id`
  carries `ON DELETE CASCADE`; unpair (which hard-deletes the pairing row,
  #3025) removes the capability rows in the same operation. The pairing
  foundation carries no dependency on the capability plane — cleanup is the
  cascade, not a reverse call.

Routes (both under the `addon-pairing` tag):

- `PUT /api/v1/addons/pairings/{name}/capabilities` — the paired add-on
  (authenticating as its **service** principal; a human principal is 403)
  declares its complete surface set. The pairing is resolved by the caller's
  service-account `sub` (the shared `resolve_owned_pairing` guard), and `{name}`
  must be that pairing's own name, so a paired service cannot replace another
  add-on's surfaces; a caller owning no pairing named `{name}` is 404. 422 on an
  unknown kind or a duplicate declaration. Audited
  (`op_id=addon.capabilities.declare`). See **Object-level write authorization**
  below.
- `GET /api/v1/addons/pairings/{name}/capabilities` — an operator reads the
  declared surfaces + live activation state. 404 when absent / cross-tenant.

## Paired-surface activation (#3029)

Capability advertisement declares *what* an add-on contributes; **activation**
is where the backplane turns a declared, healthy `meta_tool_family` into a live
operator/agent surface. The `automation` family is the first: a paired add-on
advertising a `meta_tool_family` capability named `automation` activates a
small, first-party surface across all three fronts, gated on pairing health.

- **Agent waist (MCP).** `ToolDefinition` gains a fourth gating axis,
  `required_addon_family`, orthogonal to role / capability / surface
  (`mcp/registry.py`; the full four-gate story is in `mcp.md`). A tool declaring
  it is filtered out of `tools/list` and rejected 403-class at `tools/call`
  unless the family is active. The listing handler resolves the tenant's active
  families once per request via `AddonCapabilityService.active_meta_tool_families`
  and passes them to `all_tools_for`; the check is guarded by
  `has_addon_gated_tools()` (list path) and the tool's own gate (call path) so
  the DB round-trip only happens when an add-on-gated tool is in play. The one
  tool today is `meho_automation_list`.
- **CLI + REST.** `meho automation list` → `GET /api/v1/automation`. Following
  the static-surface discipline (#2109), the route is always registered and the
  CLI verb always compiled in; activation is enforced **inside** the handler
  (403 `automation_addon_not_active` while inactive), keeping the OpenAPI
  snapshot deterministic. All three fronts read one projection
  (`operations/addon_automation.active_automation_surface`) so they never
  diverge.
- **Console.** `/ui/automation` renders the advertised surface of the paired,
  healthy add-on and an inactive empty state otherwise — the console analogue of
  the meta-tool's true-absence gate.

Postulate-5 discipline holds throughout: the family name and the add-on's
declared surfaces are **data** (capability rows, result fields); a paired
add-on's own entity identifiers — blueprint names, workflow names — are never
tool names, and there is no per-blueprint / per-workflow tool anywhere. The
surface is the single `automation` family, which activates and deactivates as a
unit with pairing health. Key types:
`operations/addon_automation` (the shared read + value types),
`mcp/tools/automation` (the meta-tool), `api/v1/automation` (the REST twin),
`ui/routes/automation` (the console panel).

## Key types

- `meho_backplane.operations.addon_pairing_contract` — pure negotiation:
  the two version constants, `negotiate()`, `is_contract_compatible()`,
  `NegotiatedContract`, and `ContractSkewError` (carries a stable machine
  `code` + the diagnostic versions).
- `meho_backplane.operations.addon_pairing.AddonPairingService` — the single
  lifecycle path (`pair` / `unpair` / `list_` / `get` / `get_by_client_id` /
  `heartbeat`).
  Stateless, method-scoped sessions; Keycloak-first on both mutating paths
  (mirrors `AgentPrincipalService` / `runner_principals`). Errors:
  `AddonAlreadyPairedError`, `AddonNotPairedError`.
- `meho_backplane.operations.addon_pairing_schemas` — `PairAddonRequest`
  (intake, `extra="forbid"`), `PairedAddonRead`, `PairAddonResult`
  (one-time, repr-hidden `client_secret`), `PairedAddonListResponse`
  (the `{items, next_cursor}` envelope).
- `meho_backplane.db.models.AddonPairing` — table `addon_pairing`; unique
  `(tenant_id, name)` and unique `keycloak_client_id`; migration `0079`.
- `meho_backplane.api.v1.addon_pairing` — the REST surface.
- `meho_backplane.operations.addon_capability_schemas` — `CapabilityKind`
  (the versioned vocabulary), `DeclareCapabilitiesRequest` (replace-all
  intake, `extra="forbid"`), `CapabilityDeclarationResponse` (declared set +
  derived `active`), `ActiveCapabilityRead` (the tenant-wide activation unit).
- `meho_backplane.operations.addon_capability.AddonCapabilityService` — the
  capability lifecycle path (`declare` / `list_declared` / `active_capabilities` /
  `active_meta_tool_families`).
- `meho_backplane.db.models.AddonCapability` — table `addon_capability`;
  unique `(pairing_id, kind, name)`, `kind` CHECK, `pairing_id` FK with
  `ON DELETE CASCADE`; migration `0081`.
- `meho_backplane.api.v1.addon_capability` — the capability REST surface.
- `meho_backplane.api.v1.health.PairingHealth` — the `/status` facet.
- `meho_backplane.ui.routes.pairing` — the read-only `/ui/pairing` console
  panel.

## Control flow

**Pair** (`POST /api/v1/addons/pairings`, `tenant_admin`, a person only — a
service or agent login gets 403 `human_principal_required`, and a runner
login gets 403 `runner_scope_violation`, before anything is made):

1. Validate the add-on name; `negotiate()` (cheap, side-effect-free — a skew
   rejection never provisions Keycloak).
2. `KeycloakAdminClient.create_client(principal_kind="service",
   kind_attribute="service", tenant_role=...)` with `read_only`, or
   `operator` when `operations_access` is true; then read back the
   generated secret. Any failure after create rolls the client back (no
   orphaned, un-revocable identity).
3. Insert the `addon_pairing` row (a DB failure rolls the Keycloak client
   back).
4. Return the one-time `PairAddonResult` (client id + secret + negotiated
   contract). The audit middleware records the row synchronously
   (`op_id=addon.pair`, `op_class=write`).

**Unpair** (`DELETE /api/v1/addons/pairings/{name}`, `tenant_admin`, a person
only, the same as pair): look up
the row, `delete_client` in Keycloak first (a non-404 failure aborts before
the row is touched, so the backplane never reports unpaired while the client
can still mint tokens), then hard-delete the row. Audited
(`op_id=addon.unpair`).

**Heartbeat** (`POST /api/v1/addons/pairings/{name}/heartbeat`): the paired
add-on, authenticating as its own **service** principal (a human principal is
403), stamps `last_seen_at`. The pairing is resolved by the caller's
service-account `sub` (the shared `resolve_owned_pairing` guard) and `{name}`
must be that pairing's own name, so one paired service cannot heartbeat
another's pairing; a caller owning no pairing named `{name}` is 404
(indistinguishable from an absent one). See **Object-level write authorization**
below.

**Health**: `build_health_response` calls `_pairing_health(tenant_id)`, which
lists active pairings and maps each to a `PairingHealth`
(`contract_compatible` recomputed live). Empty list when nothing is paired.

## Object-level write authorization

An add-on's **self-service writes** — the liveness heartbeat (#3025) and the
capability declaration (#3026) — are the paired add-on's own action, so both
authorize by the caller's identity, not by the `{name}` in the request path. A
single shared guard, `operations/addon_pairing.resolve_owned_pairing`, resolves
the pairing by `(tenant_id, service_account_sub)` — the Keycloak service-account
`sub` captured at pair time — and requires the requested name to be that
pairing's own name. `AddonPairingService.heartbeat` and
`AddonCapabilityService.declare` both call it as the first statement inside
their write transaction, so authorization and the mutation commit as one unit
and a concurrent unpair cannot slip between the check and the write.

The failure mode is deliberately non-revealing: a caller whose `sub` binds to no
pairing (a non-add-on service principal, or a pre-#3027 pairing whose
`service_account_sub` is `NULL` — which fails closed until it re-pairs) and a
caller whose `sub` binds to a *different* pairing both raise `AddonNotPairedError`
→ 404 `addon_not_paired`, indistinguishable from an absent add-on, so a paired
service can neither act on another's pairing nor probe which names exist. This
is the write-side counterpart of the step-event subscription bind
(`resolve_pairing_for_sub`; see `addon-step-events.md`). Cross-tenant isolation
is unchanged — the guard filters by the JWT-derived `tenant_id` — and the
operator/admin pairing-management routes (`pair` / `unpair` / `list` / `show`)
keep their separate role gates.

## Dependencies

- `KeycloakAdminClient` (`auth/keycloak_admin.py`) for client-credentials
  client lifecycle. Keycloak admin unconfigured → 503 at the pair/unpair
  boundary; other admin failures → 502.
- The short list of routes (`auth/addon_routes.py`), the role chosen at
  pairing, and for an add-on with operations access the policy decision with
  `ServicePrincipalGrant`, run approvals and the read scope, are what keep a
  paired add-on scoped.
- Feature maturity: `addon_pairing` (experimental) in `FEATURE_MATURITY`,
  mapped by tag (`addon-pairing`) and console surface (`pairing`).

## Known issues / follow-ups

- **Go CLI verbs shipped (#4891).** `meho addon pair <name>
  --contract-version <n> --min-backplane-version <n>` pairs an add-on and
  prints the client id and the one-time client secret (stdout only; `--json`
  prints the whole `PairAddonResult`). `meho addon list`, `meho addon show
  <name>` and `meho addon unpair <name>` wrap the other three operator
  routes. The commands live in `cli/internal/cmd/addon/` and follow the
  `meho runner-principal` shape (typed generated client, one retry after a
  401, `--json` and `--backplane` on every verb). Each server error code
  (`addon_contract_below_backplane_minimum`, `backplane_contract_below_addon_minimum`,
  `addon_already_paired`, `addon_not_paired`, 403, 503, 502) is printed with
  one line that says what to do. `pair` checks the name locally (same
  alphabet and length as the server) and prints a `usage_error` before any
  request, because the server's 422 carries a plain-string `detail` that
  the generated client cannot decode. Pairing health is in `meho status --json`
  (the `pairings` list from `/api/v1/health`) and in the `meho_status` MCP
  tool; the text output of `meho status` does not show it.
- **Heartbeat / capability-declare object-level binding is wired.** Both
  self-service writes resolve the pairing by the caller's
  `service_account_sub` and match the requested name via the shared
  `resolve_owned_pairing` guard (see **Object-level write authorization**), so
  a same-tenant service token can heartbeat or re-declare only its own
  pairing. An older pairing whose `service_account_sub` is `NULL`
  fails closed (cannot self-serve until it re-pairs), matching the step-event
  subscription's stance.
- **Console is read-only**: pair and unpair run over REST and the
  `meho addon` CLI verbs. Console write actions (a pair/unpair button
  behind CSRF) are a follow-up.
- **Paired-surface activation (#3029) is the first real consumer of the
  capability-activation plumbing.** The `automation` meta-tool family (MCP), the
  `meho automation` CLI verbs, and the `/ui/automation` console panel are all
  gated on activation state — see "Paired-surface activation" above. A generic
  tenant-wide `GET /api/v1/addons/capabilities` list surface (beyond the
  automation-scoped `GET /api/v1/automation`) is still a follow-up.
- Keycloak client provisioning is now duplicated three ways (agent, runner,
  add-on); a shared helper is an extraction candidate once the pattern
  stabilises (rule of three), but is out of scope for this task.

## References

- Initiative #2900 (add-on pairing contract), Task #3025 (the pairing
  foundation), Task #3026 (capability advertisement + activation, this plane),
  Task #3029 (paired-surface activation — the automation family across MCP / CLI
  / console). `mcp.md` (the four-gate agent-surface scoping + the pairing-gated
  inventory row).
- `service-principal-grants.md` — the scoping mechanism the paired principal
  relies on.
- `connectors-keycloak.md` — the Keycloak admin client lifecycle.
