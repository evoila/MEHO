# `backend/` — backplane Python project

> Durable map of the backplane source tree at the chassis stage. Update
> in lock-step with code changes; stale entries are bugs.

## Overview

`backend/` houses the MEHO governance-layer backplane — a FastAPI
service that mediates every operation an AI agent runs against shared
infrastructure (policy gating, audit, federation, observability). At
this stage it exposes:

* The identity route at `/`.
* The public operator surfaces — `/healthz`, `/version`, `/ready` —
  backed by a pluggable readiness-probe registry. The chassis defaults
  to an empty registry that **fails closed on `/ready`** (Task #19);
  the lifespan hook now registers the Keycloak readiness probe
  (Task #22) so `/ready` flips green only when Keycloak's JWKS is
  reachable.
* Observability primitives — Prometheus metrics on `/metrics`,
  structured JSON logs to stdout via structlog, and a `request_id`
  correlation identifier propagated across every HTTP request via the
  request-context middleware (Task #20).
* Operator authentication — the `verify_jwt` FastAPI dependency
  validates `Authorization: Bearer <jwt>` against Keycloak's JWKS
  (cached, kid-rotation aware) and yields a frozen `Operator` model
  (Task #22). G0.1-T2 extended the dependency to extract two further
  required claims — `tenant_id` (UUID) and `tenant_role`
  (`tenant_admin` / `operator` / `read_only` `StrEnum`) — from the
  validated JWT under settings-controlled claim names
  (`JWT_TENANT_CLAIM_NAME` / `JWT_TENANT_ROLE_CLAIM_NAME`, defaults
  `tenant_id` / `tenant_role`). Each failure mode (missing claim,
  malformed UUID, unknown role) emits a distinct structlog event
  (`missing_tenant_claim` / `missing_tenant_role_claim` /
  `malformed_tenant_claim` / `unknown_tenant_role`) and surfaces as a
  401 with a matching `detail` token, so an operator chasing a
  Keycloak protocol-mapper bug can grep the JSON log line directly.
  No new protected routes are added in this task; consumers continue
  to land in G2.2-T3 (`/api/v1/health`). The auth contract itself
  does change: `verify_jwt` now requires `tenant_id` + `tenant_role`
  on every accepted JWT, so the issuer (Keycloak realm provisioning,
  G0.1-T5) must emit them — JWTs without these claims now fail 401
  with one of the four detail tokens above. G0.9.1-T12 (#797) extends
  the same pattern to the **decode stage** (the layer that runs
  *before* tenant-claim extraction): each authlib failure mode now
  surfaces a specific code — `invalid_audience` / `invalid_issuer` /
  `missing_sub` / `token_expired` / `signature_verification_failed` /
  `token_not_yet_valid` — alongside its own structlog event, with the
  diagnostic value (expected audience, expected issuer, exception
  class) logged but **never** returned in the unauthenticated 401
  response body. G0.13-T1 (#1131) folds the most common residual case
  into the classifier as `malformed_jws`: any authlib `DecodeError`
  (non-JWT bearer prefix like `Bearer not-a-real-jwt`, wrong segment
  count, base64 garbage) surfaces the specific code with the authlib
  description in the structlog event — closing the v0.6.0 dogfood
  signal that flagged `/api/v1/health` still returning bare
  `invalid_token` for a non-JWT bearer. The residual `invalid_token`
  is now kept only for the small set of failures that aren't
  `DecodeError` (`alg: none` rejection via `UnsupportedAlgorithmError`,
  future `JoseError` subclasses, post-refresh kid miss). #4594 adds
  the one-group check ahead of the tenant extractors: when the
  token's `groups` claim names two or more of the login groups in
  `JWT_ROLE_GROUPS` (default: the five `MEHO-*` groups of
  `docs/decisions/login-role-groups.md`), `verify_jwt` answers 401
  with a `detail` that starts with `multiple_role_groups:` and names
  the groups, and logs a `multiple_role_groups` event. A name with and
  without a leading `/` is the same group. Tokens without a `groups`
  claim (service accounts, agents, check runners) are not checked.
* Current tenant (#5239) — `auth/current_tenant.py`. One login can list
  several tenants (`Operator.tenants`, from the `meho_tenants` claim).
  MEHO works in one **current tenant** per request:
  - `_operator_from_claims`: a token with a list skips the flat
    `tenant_id` / `tenant_role` / `approver` claims and the `groups`
    check. The rule becomes **one role group per tenant**: two entries
    for the same tenant give `401 multiple_role_groups: …` naming the
    entries (`reject_duplicate_tenants`). Entries for two tenants are
    fine. The Operator starts in the first entry's tenant. A token
    without a list keeps today's path exactly.
  - `verify_jwt_for_audience(..., requested_tenant, allow_unchosen)` ends
    with `select_current_tenant`. REST reads the `Meho-Tenant` header in
    `verify_jwt` (a UUID or a tenant name; hidden from the OpenAPI schema,
    like other headers read for every route), MCP in `verify_mcp_jwt`.
    The web interface will pass its session tenant (separate Task); until
    then a login with several tenants gets `tenant_not_chosen` there.
  - The rules: no header → the token's tenant, or with several tenants
    `400 tenant_not_chosen: …` (names the tenants and
    `meho tenants use <name>`); a header for a tenant in the list → that
    tenant, with that entry's role and `approver` (from `group_grant`);
    any other tenant → `403 tenant_not_member: …`. A token without a list
    accepts only its own tenant UUID. Machine logins (agent, service,
    runner) never move.
  - Platform admin (a person with `platform_admin`): may name any tenant
    that exists in the `tenant` table (by UUID or slug). There they act as
    `tenant_admin`, with `approver=False`, and
    `Operator.role_from_platform_admin=True`. With a token without a list,
    the token's own tenant and role stay in `Operator.token_tenant_id` and
    `token_tenant_role`; `authorize_tenant_scope` refuses that tenant on the
    body and query door with `tenant_select_with_header`, as for a tenant
    of the list. A role group in that tenant
    wins over this, also when the header names one of the person's own
    tenants by a name the token does not carry (a token without a list
    holds only the UUID): the resolved id is checked against their own
    tenants first, so naming a tenant differently never raises the role
    there. An unknown tenant gives `403 tenant_not_found: …`; the
    lookup is read only, and the refusal happens before
    `verify_jwt_and_bind`, so `ensure_tenant` never sees the value and no
    tenant row is made. `bind_tenant_role_source` (called by the REST bind step
    `_bind_operator` in `middleware.py`, the MCP bind step in `mcp/auth.py`
    and the console's bind step `_verify_session_token` in
    `ui/auth/refresh.py`) puts `tenant_role_source: platform_admin` into the
    payload of every audit row of such a request that the middleware or
    the MCP dispatcher writes. It does the same for a platform admin
    whose role group in the tenant is lower than `tenant_admin`: the role
    helper gives them `tenant_admin`
    (`_role_from_platform_admin_group` in `auth/current_tenant.py`, also
    read by `tenant_role_source_payload`). A console route that checks the
    token leaves the note in both cases: its bind step
    `_verify_session_token` calls `bind_tenant_role_source`. A console
    route that checks no role (the account pages, the memory preview)
    gets its note from `require_ui_session` (`ui/auth/middleware.py`),
    without a new token check. It binds the flag that the session's last
    token check kept (`session_role_from_platform_admin` in
    `ui/auth/revalidation.py`). That flag is
    `operator.role_from_platform_admin`, which is true only for a
    platform admin with no role group in the tenant. So such a route
    leaves the note for a platform admin with no role group in the
    tenant, and no note for a platform admin whose role group there is
    lower than `tenant_admin`. The kept
    answer names the token and the tenant it came from. After a tenant
    switch, or after another route refreshed the stored token, the session
    middleware checks the token again before the next answer. The session
    middleware reads the note right after its token check and keeps it in
    the state of the request, so a tenant switch in another tab of the same
    session does not change the note of a request that is still running. The audit cutover listener
    (`audit_cutover.py`) copies the same key onto every other audit row
    built during the request whose writer left it out (connector
    lifecycle actions, the runbook abort row, the dispatcher, ...), so
    the marker is on the record also when the wrapper rows are retired
    (`AUDIT_WRAPPER_ROWS_RETIRED=true`) and the writer's row is the only
    one. Writers that have the operator at hand (approval decisions,
    standing grants, add-on runs, topology edits and refresh, gateway
    commands) add the key themselves with
    `tenant_role_source_payload(operator)`, so it is there also outside
    a request. The tool rows of a hosted agent run carry no note: the
    agent acts with its narrowed copy of the person
    (`auth/delegation.py::delegated_operator`), which has no
    `role_from_platform_admin`, and the run's steps run without the bound
    note (`docs/codebase/agent-runtime.md`, "Whose identity a direct run
    uses").
  - Status without a tenant: `GET /api/v1/health` uses
    `verify_jwt_allow_unchosen`. A login with several tenants and no
    header gets `Operator.tenant_chosen=False`; the route then skips the
    bind step and the role check and answers with the person's tenants and
    roles only (`operator.tenant_id` / `tenant_role` are `null`). The MCP
    side is in `docs/codebase/mcp.md` ("The current tenant of a session").
  - Everything that reads `Operator.tenant_id` / `tenant_role` /
    `approver` (role checks, the cross-tenant check, the Vault login role,
    the Vault path guard, the audit tenant, result links) now sees the
    current tenant, with no change in those modules. Tests:
    `tests/test_auth_current_tenant.py`.
  - The tenant in a body or a query (`tenant_id`, `tenant_filter`) goes
    through `authorize_tenant_scope` (`auth/rbac.py`), with the same
    rules as the header. The current tenant → allowed. Another tenant in
    the caller's own list → `403 tenant_select_with_header: …`: the
    caller selects it with `Meho-Tenant`, so their own role there
    applies. Any other tenant → allowed only for a platform admin who is
    a person; everyone else, also a machine login whose token carries
    the platform-admin claim, gets `403
    cross_tenant_requires_platform_admin`. Tests:
    `tests/test_auth_rbac.py`.
  - A site with one tenant answers the same with and without the list:
    `tests/integration/test_keycloak_one_tenant_unchanged.py` checks it
    against a real Keycloak (answers, audit rows, Vault login role). The
    admin guide is `docs-site/guides/several-tenants.md`.
* RBAC primitive (Task #234, G0.1-T4) — `auth/rbac.py` ships
  `require_role(min_role: TenantRole)`, a function factory that
  returns a FastAPI dependency. The dependency runs after
  `verify_jwt_and_bind` and rejects operators below the requested
  minimum with HTTP 403 `insufficient_role` plus a structured
  `insufficient_role` log line carrying `operator_sub`, `actual_role`,
  and `required_role`. Role ranking is **explicit** in a private
  `_ROLE_ORDER` tuple (`read_only` < `operator` < `tenant_admin`),
  not implicit in the StrEnum, so a future enum reorder cannot
  silently invert the comparison; the minimum-role rank is resolved
  at factory call time so a typo or an enum widening that misses
  the ordering tuple surfaces as an import-time `ValueError`. Two
  stub routes (`/api/v1/rbac-test/admin`, `/api/v1/rbac-test/operator`)
  in `api/v1/rbac_test.py` exercise the dependency end-to-end; they
  are mounted only when `MEHO_ENABLE_RBAC_TEST_ROUTE=1`
  (`Settings.enable_rbac_test_route`, default `False`) so production
  deploys never expose them. CI flips the flag for the RBAC
  integration job; production keeps the routes genuinely 404. The
  primitive is what downstream Goals (G3 / G4 / G5 / G7 / G8 / G9)
  apply to write/admin handlers as they land — T4 only ships the
  primitive plus the verification surface.
* Approve-only capability, decoupled from dispatch (#3243) — `auth/rbac.py`
  also ships `require_approvals_access`, a plain dependency (no
  minimum-role parameter) that gates the approvals plane
  (`/api/v1/approvals*` except the principal-scoped `/result` read). It
  admits a principal that is **either** `operator`-or-higher on the linear
  `_ROLE_ORDER` lattice **or** carries the orthogonal `approver` capability
  (`Operator.approver`; MEHO does not read the `approver` JWT claim in any
  token form). MEHO keeps the flag in the code. No role gives it today;
  roles that customers define come later. This
  decouples the *decide* right from the *dispatch* right: a `read_only`
  principal with `approver=true` would clear a
  four-eyes gate yet is refused `POST /api/v1/operations/call` (still
  `require_role(TenantRole.OPERATOR)`, and `read_only` ranks below
  `operator`). The flag never widens the linear lattice — dispatch, admin,
  and every other `require_role`-gated surface are untouched. A refused
  attempt returns HTTP 403 `insufficient_role` (the same wire token
  `require_role` returns) plus a structured `insufficient_approvals_access`
  log line carrying `operator_sub`, `actual_role`, and `approver`. The gate
  has a service-layer twin — `operations/approval_queue.py::_check_reviewer_role`
  applies the same "operator-or-approver" rule so a caller reaching the
  queue directly (agent runtime, tests) sees the same access model — and
  the `sub`-keyed self-approval refusal (#1401) is unchanged (an approver
  cannot approve a request it parked). No new MCP tool: the
  approval-decision verbs stay human-only (console / CLI / REST), so the
  working surface and the tool inventory are untouched. See
  [`approvals.md`](approvals.md) "Access model". MEHO does not read an
  `approver` claim, so the realm needs no claim recipe for it.
* Vault forward-auth — `VaultConnector` (`connectors/vault/connector.py`,
  Task #244 G0.2-T5, refactored under G0.6-T-Refactor-Vault #390) is
  the canonical abstraction for the Vault integration. It wraps
  `vault_client_for_operator` from `auth/vault.py` and exposes
  `fingerprint`, `probe`, and `execute` per the `Connector` ABC.
  Post-G0.6 the connector registers via `register_connector_v2(...)`
  under `(product="vault", version="1.x", impl_id="vault")` rather
  than the v1 single-product entry point; per-op handlers
  (`vault_kv_read` in `connectors/vault/ops.py`) land as
  `endpoint_descriptor` rows via `register_vault_typed_operations()`
  at lifespan startup. The Vault readiness probe registered in
  lifespan delegates to `VaultConnector.probe()` and flips `/ready`
  red when `/sys/health` is unreachable, sealed, or uninitialized.
* Federation-proof endpoint — `GET /api/v1/health` (auth-required,
  **OPERATOR-gated**) is the load-bearing integration point where the
  entire JWT → Vault chain runs on every call (Task #24, refactored
  to dispatch under G0.6-T-Refactor-Vault #390). Because every call
  federates a live per-operator Vault credential and reads a KV
  secret, the route is gated with
  `Depends(require_role(TenantRole.OPERATOR))` — a `read_only` caller
  gets 403 `insufficient_role` before any Vault interaction.
  Low-privilege / monitoring principals poll the companion
  `GET /api/v1/health/live` liveness probe instead: valid JWT
  required (any tenant role), reports operator identity +
  DB-migration liveness and the server's time in UTC (`LivenessResponse`,
  `server_time` since #5504), and its code path never
  touches Vault or the dispatcher (a source-level guard test in
  `backend/tests/test_api_v1_health_split.py` pins this). The
  `require_role` gate wraps the `verify_jwt_and_bind` dependency,
  which delegates to
  `verify_jwt` and — on success — binds `operator_sub` into structlog
  contextvars. The handler dispatches `vault.kv.read` via
  `dispatch(operator=..., connector_id="vault-1.x", op_id="vault.kv.read", ...)`
  (G0.6-T5 #396), reads the test secret at
  `secret/meho/test/federation` (KV v2), and returns a structured
  JSON document with operator identity, Vault status, and a DB
  migration placeholder. The handler raises
  `VaultClientError` subclasses on login-side failure and
  read-side exceptions on read-side failure; the dispatcher's
  `connector_error` branch records the exception class name in
  `extras["exception_class"]`, and the route string-matches against
  the known VaultClientError subclass set to render
  `login_failed: <Cls>` vs `read_failed: <Cls>`. All Vault
  failure modes surface as structured fields on a 200 response —
  the smoke test never sees a 5xx from this endpoint.
* Federation-chain failure-mode test suite (Task #25) — comprehensive
  pytest coverage that proves the chain *fails safely*: every JWT
  failure shape (expired / wrong-aud / wrong-iss / tampered signature /
  tampered payload / unknown-key / wrong-algorithm including HS256 +
  `none` / missing kid / kid not in JWKS / missing sub) returns 401
  with a centrally-defined detail string; every Vault failure shape
  (unreachable / DNS / timeout / role-denied / 4xx / 5xx / sealed /
  uninitialized / standby / DR / perf-standby) maps cleanly onto the
  documented `VaultClientError` hierarchy or the readiness-probe
  status; the cross-axis matrix on `/api/v1/health` (auth-broken-only
  vs Vault-broken-only vs both) preserves the documented contracts;
  and the bearer token, the issued Vault token, and the Vault secret
  value never appear in any captured log line. The suite extends the
  `tests/conftest.py` autouse `_no_secret_leak_sweep` fixture across
  every test in `tests/` — a `Bearer\s+<long>` / `password\s*[=:]` /
  `secret\s*[=:]` / `token\s*[=:]` / `api_key\s*[=:]` /
  `Authorization:\s*Bearer\s+\S+` regex pass over `capfd` + `caplog` (one-process; under xdist `caplog` + the structlog line list)
  on every test exit, fail-closed when any pattern matches.
  A test that checks that one value is not in the logs uses the
  `meho_logs` fixture of the same file: `meho_logs.text()` is all log
  output of the test (stdout, stderr, the structlog print logger lines
  and `caplog`). `caplog.text` alone does not hold MEHO's structured
  lines, because they go to stdout. `tests/test_meho_logs_helper.py`
  fails when the fixture stops seeing them.

* Broadcast substrate (G6.1-T1 #307) — `src/meho_backplane/broadcast/`
  houses the async Valkey client (`client.py`) and the
  `broadcast_readiness_probe` (`probe.py`). The lifespan hook
  registers the probe under the `"broadcast"` name and eagerly
  constructs the client so a malformed `BROADCAST_REDIS_URL` fails
  startup rather than the first `/ready` poll; redis-py is lazy about
  TCP so no socket opens until the probe issues its first `PING`.
  `Settings.broadcast_redis_url` accepts only the
  redis-py-supported schemes (`redis://`, `rediss://`, `unix://`) —
  Valkey is wire-compatible under `redis://`, and a `valkey://` typo
  would otherwise crash on first command. The probe distinguishes
  four observable outcomes in `ProbeResult.detail` (`reachable`,
  `timeout`, `unreachable: <ExcClass>`, `redis_error: <ExcClass>`)
  plus a `check_failed: <ExcClass>` safety net for unexpected
  failures, and never echoes the operator-supplied URL — same
  redaction contract as the Vault and DB probes. T3-T6 (#309-#312)
  build the publish-on-write hook, SSE endpoint, MCP resource, and the
  `meho status --watch` CLI on top of this foundation. T3 (publish-on-
  write) is now landed; T4-T6 (#310-#312) are the remaining subscribers.
* Broadcast event schema + PII classifier (G6.1-T2 #308) —
  `src/meho_backplane/broadcast/events.py` ships the `BroadcastEvent`
  Pydantic model + `classify_op` / `redact_payload` helpers. Today no
  code publishes a `BroadcastEvent`: Broadcast carries agent
  announcements only (see the next bullet). The model is frozen so downstream consumers (T4 SSE, T6 MCP resource)
  can't mutate events mid-pipeline. The classifier locks decision #3's
  conservative PII defaults: `credential_read` ops (`vault.kv.read`,
  `vault.kv.list`) and `audit_query` ops (`audit.*` prefix) broadcast
  aggregate-only — the credential path / key / value and the audit
  filter / matched rows never reach the stream. Everything else
  broadcasts in full. Per-op opt-in to flip a sensitive class to full
  detail is a G6.3 surface; T2 ships the conservative default.
* Broadcast publish path (G6.1-T3 #309, reshaped by #3758) —
  `src/meho_backplane/broadcast/publisher.py` ships
  `publish_agent_announcement`. Broadcast carries deliberate agent
  announcements only. MEHO publishes no event for REST calls, MCP
  calls or dispatches; the audit log is the record of those. The
  announcement is stored in the `agent_announcement` archive first
  (fail-loud), then one `XADD meho:feed:{tenant_id}` entry (trimmed with
  `MAXLEN ~`) wakes live watchers. Readers read the archive. A failed
  stream write is fail-soft: the call returns `delivery_pending=True`
  and bumps `broadcast_publish_errors_total`.
* Broadcast SSE feed endpoint (G6.1-T4 #310) —
  `src/meho_backplane/api/v1/feed.py` exposes
  `GET /api/v1/feed` as a `text/event-stream` Server-Sent Events
  endpoint. It reads agent announcements from the `agent_announcement`
  archive in commit order; the Valkey stream only wakes the reader
  early. The tenant comes from the validated JWT. Optional `op_class` /
  `principal` / `target` query parameters filter the events (`op_class`
  matches no announcement). Frames are
  `event: broadcast\ndata: <json>\nid: <watch checkpoint>\n\n`. Replay
  is driven by the SSE-standard `Last-Event-Id` header (preferred) or
  the explicit `since` query parameter (a watch checkpoint or an
  ISO-8601 time). With neither, a new connection first gets the newest
  announcements, then waits for new ones. Missed announcements are
  reported in one `event: gap` frame. The generator emits a comment
  heartbeat `: heartbeat\n\n` every 30s of inactivity to keep
  intermediaries from idle-timing-out the connection. RBAC requires
  `operator` role minimum; `read_only` operators get 403. A client
  disconnect is logged and re-raised. Subscribers are
  `meho status --watch`, `meho broadcast watch` and the console's
  `/ui/broadcast/stream` bridge.
* Broadcast override resolution (G6.3-T2 #379) —
  `src/meho_backplane/broadcast/overrides.py` ships
  `compute_effective_broadcast_detail` and the per-tenant override
  cache. Both publish hooks (HTTP `AuditMiddleware`, MCP `tools/call`
  and `resources/read`) consult the resolver *before* the audit row
  commits so the decision-origin (`request_override` /
  `tenant_rule:<id>` / `default`) lands in `audit_log.payload` under
  `broadcast_detail_origin` — the forensic signal that lets
  `meho audit query` answer "who flipped this credential read to
  full detail and when". Precedence ladder: per-call
  `request_override="full"` upgrades a sensitive class (opt-in only —
  a request to downgrade is filtered at `read_request_override`);
  most-specific matching `BroadcastOverride` row from the cache wins
  next; the static `classify_op` default is the fallback. Glob
  matching via `fnmatch.fnmatchcase` (case-sensitive, no regex). The
  cache is a module-level `dict[UUID, (rules, expires_at)]` with a
  60s TTL that mirrors the `broadcast.client` singleton precedent;
  `invalidate_tenant_cache(tenant_id)` is the hook T4's CRUD verbs
  (#381) call after every mutation. Fail-open by contract: a DB
  failure during cache load logs `broadcast_override_cache_load_failed`,
  returns an empty rule set (not cached — caching a degraded read
  would extend a transient failure into a 60s window), and the
  resolver drops to the default branch. `request_override` plumbing
  reads `structlog.contextvars.get_contextvars().get("broadcast_detail_override")`
  (returns `None` when unset);
  T3 (#380) binds the contextvar from the `X-Broadcast-Detail` header
  and MCP `_meta.broadcast_detail` field, T2 ships the read shim only.
* Broadcast per-call opt-in transport (G6.3-T3 #380) — two surfaces
  feed the resolver's `request_override` parameter:
  `BroadcastDetailMiddleware` in
  `src/meho_backplane/middleware.py` is a pure-ASGI middleware
  registered between `RequestContextMiddleware` (outer) and
  `AuditMiddleware` (inner). It parses the `X-Broadcast-Detail`
  HTTP header, accepts only the value `"full"` (case-insensitive),
  and binds the structlog contextvar `broadcast_detail_override`
  symmetrically (`bind_contextvars` on entry,
  `unbind_contextvars` in `finally`) for the duration of one
  request. Non-`"full"` values are logged at info under
  `broadcast_detail_invalid_header` and dropped silently — the
  request still succeeds with the default detail (the "weaken via
  header" path is forbidden by Initiative #376 DoD). The MCP path
  bypasses the contextvar: `handle_tools_call` and
  `handle_resources_read` extract `params["_meta"]["broadcast_detail"]`
  defensively via `_read_mcp_broadcast_detail` (malformed `_meta`
  → graceful `None`, no crash) and pass the value directly to
  `compute_effective_broadcast_detail`. Both audit paths also
  record `broadcast_detail_effective` on the audit row alongside
  the existing `broadcast_detail_origin`, so `meho audit query`
  (G8.1 #334) can answer both "who/what decided" and "what detail
  did they get". Both audit-only keys stay out of the broadcast
  event payload (the snapshot pattern T2 established).
* Broadcast override CRUD (G6.3-T4 #381) —
  `src/meho_backplane/api/v1/broadcast_overrides.py` exposes three
  `tenant_admin`-only routes under `/api/v1/broadcast/overrides`:
  GET lists the operator's tenant's rules (optional exact-match
  `op_id_pattern` filter); POST creates a rule and returns 201,
  mapping `IntegrityError` on the composite-unique index → 409;
  DELETE removes a rule and returns 204, returning 404 (NOT 403)
  when the id belongs to another tenant -- existence is not leaked
  across tenant boundaries. POST and DELETE also need a person: a
  service or agent login gets 403 `human_principal_required` (the
  person check runs before the role check; a runner is stopped earlier
  with `runner_scope_violation`). The console Overrides tab's create
  and delete refuse all three the same way. The MCP `set` / `remove`
  tools refuse service and runner logins through a `caller_check`
  (an agent is refused earlier by the role check), and their handlers
  check again; GET and the MCP `list` tool stay open to machine logins. Pydantic `BroadcastOverrideCreate` is
  `extra="forbid"` and runs two `model_validator(mode="after")`
  steps: the scope-pair invariant (`scope_field` and `scope_value`
  must both be set or both NULL) and the glob-not-regex blacklist
  on `op_id_pattern` (`[`, `(`, `\`, `+`, `?` etc. rejected with
  422). Every successful mutation calls
  `invalidate_tenant_cache(operator.tenant_id)` so the resolver
  picks up the change on the next publish without waiting for the
  60s TTL. Both mutations bind `audit_op_id`
  (`meho_broadcast_overrides_set` / `.remove`) and
  `audit_op_class="write"`; POST additionally binds the full
  override diff (`audit_override_op="set"` / `audit_override_id` /
  `audit_override_pattern` / `audit_override_detail`) while DELETE
  binds only `audit_override_op="remove"` and `audit_override_id`
  (the route doesn't read the row before deleting, so the pattern +
  detail aren't available without an extra SELECT). Either way the
  audit middleware writes a forensic row carrying operator + rule
  diff. No Broadcast event is published for the change.
  The Go CLI under `cli/internal/cmd/broadcast/` ships three
  matching verbs (`meho broadcast overrides list|set|remove`) with
  `--json` output, `--op-id-pattern` filter on list, and the same
  scope-pair check applied client-side so operators get an
  immediate error rather than a remote 422 round-trip.
* Admin MCP override-CRUD tools (G6.3-T5 #382) — three
  `tenant_admin` admin tools `meho_broadcast_overrides_list|set|remove`
  in `src/meho_backplane/mcp/tools/broadcast_overrides.py` that mirror
  T4's REST surface onto MCP. Each handler opens a transient
  `AsyncSession` via `get_sessionmaker()` and calls into the same `*_impl`
  functions T4 extracted from its route handlers
  (`list_overrides_impl` / `create_override_impl` /
  `delete_override_impl`), so audit-row binding, cache
  invalidation, and the cross-tenant 404 invariant behave
  identically across the REST and MCP transports.
  `HTTPException` raised by the impl (409 duplicate, 404 not
  found) translates to `McpInvalidParamsError` → JSON-RPC
  `-32602` "Invalid params" with the FastAPI detail string
  preserved (`broadcast_override_already_exists` /
  `broadcast_override_not_found`). The set handler re-runs
  arguments through `BroadcastOverrideCreate.model_validate` so
  the scope-pair invariant and the glob-not-regex blacklist run
  for MCP callers identically to REST callers. RBAC is enforced
  at two layers — `required_role=TenantRole.TENANT_ADMIN` hides
  the three tools from `tools/list` for non-admin operators via
  `registry.py::all_tools_for`, and `handlers.py::handle_tools_call`
  re-checks at call time so a non-admin that knows the literal
  tool name still gets `-32602` with detail `forbidden: …
  requires a higher role`. The override-management surface is
  deliberately outside the narrow-waist agent surface per
  CLAUDE.md postulate 5; pattern matches the existing
  `connector_admin.py` admin-namespace precedent.
* Broadcast-override E2E acceptance + resolver load test
  (G6.3-T6 #383) — the meta-task closing Initiative #376. Two
  test modules under `backend/tests/integration/`:
  `test_broadcast_overrides_e2e.py` drives the production
  `main:app` middleware stack against a real Postgres + a real
  Valkey 8 testcontainer, covering all seven Initiative-DoD
  scenarios (per-call header opt-in upgrading `audit_query` to
  full; tenant-rule downgrading a read op to aggregate;
  scoped-rule scope-miss falling through to default; DELETE
  invalidating the resolver cache end-to-end; origin tagging
  recording all three `broadcast_detail_origin` branches; RBAC
  blocking non-admin on REST + MCP; tenant A's rule not affecting
  tenant B). `test_broadcast_overrides_load.py` is the
  `@pytest.mark.load` resolver microbenchmark — seeds 100 rules
  under one tenant, warms the per-tenant cache, times 10 000
  `compute_effective_broadcast_detail` calls and asserts p99 <
  1 ms per the Initiative's DoD. The `load` marker is registered
  in `pyproject.toml` and the default `addopts = ["-m", "not load"]`
  excludes the harness from the always-on lane; `pytest -m load`
  (with `MEHO_RUN_LOAD_TESTS=1`) runs it. Operator + admin recipe
  ships as `docs/cross-repo/broadcast-overrides.md`; the same
  doc carries the `mcp-inspector --cli` one-liner for verifying
  the three admin tools end-to-end against a running backplane.
* Operation dispatch (G0.6-T8 #399) —
  `src/meho_backplane/api/v1/operations.py` exposes
  `POST /api/v1/operations/call`, the discovery routes
  (`GET /groups`, `GET /search`, `GET /{descriptor_id}`), and
  `POST /result-query`, `POST /preview` and `GET /governed-subops`. The handlers
  delegate to `operations.dispatch(...)` — the substrate's single entry
  point — which resolves the connector implementation via the v2
  registry, validates `params` against the stored
  `endpoint_descriptor.parameter_schema`, gates on policy, branches on
  `source_kind` (ingested / typed / composite), runs the JSONFlux
  reducer and writes the audit row before returning the
  `OperationResult` (a dispatch publishes no Broadcast event). The earlier v1 chassis route
  at `POST /api/v1/connectors/{product}/{op_id}` (G0.2-T6 #245) was
  deprecated and removed by G0.6-T11 (#412) once T8's substrate route
  shipped — two parallel dispatch surfaces violated CLAUDE.md
  postulate 5's narrow-waist contract.
* Session ended: sign in again once, never send a change twice —
  `operations/dispatcher.py` (`_handle_http_status_error`) and
  `operations/_session_expired_hook.py`. A 401 (or a status the
  connector's profile names) means "the session ended". A connector can
  also say that another 4xx answer means "the session ended", with an
  optional method `is_session_expired(response)`. The dispatcher asks it
  only for a 4xx answer: after a 5xx or a timeout the call may have run,
  so it is never repeated. Both cases follow one rule. The dispatcher
  drops the kept session (`invalidate_session`). It repeats the call once
  only when that cannot send a change twice
  (`may_resend_after_session_end`): the operation's risk level is `safe`,
  or it is an ingested operation that sent exactly one request (that
  request was refused, so nothing ran). A typed handler or a multi-step
  operation that is not `safe` may have sent a write before, so it is not
  repeated. A call that runs after a person's approval is repeated only
  when it is `safe`: one approval is one run of a change. When MEHO does not repeat, the caller gets
  `connector_auth_failed` (cause `session_ended_<status>_not_resent`)
  that says the change may or may not have been made, that a person must
  check the target first, and then make a new request. The result is stored as
  `uncertain` (`execution_outcome: uncertain`, `retry: false`), so the re-run
  route refuses it. A refused sign-in before anything was sent stays `failed`.
  An approved run of an operation that changes something starts with a fresh
  login: `drop_login_before_approved_change` calls the connector's
  `invalidate_session` hook once in `_dispatch_now`, before the send. It holds
  for ingested, typed and multi-step operations, and for every way an
  approved run starts (console, API, agent wait, re-run). A multi-step
  operation drops the login once for the whole run, not for each step. A
  read, and a change that did not wait for a person, keep the stored login. A
  connector without the hook has nothing to drop. The repeat never loops: at most two sign-ins
  per call. The audit row has `session_relogin` (MEHO dropped the kept
  session), `session_resent` (MEHO sent the operation again),
  `result_unknown` (true when MEHO did not send it again: the change may
  or may not have been made) and `session_relogin_status`; the trace has one `session_relogin` span.
  Details: `docs/architecture/connector-auth.md`.
* Spec ingestion + connector review (G0.7-T6 #406) —
  `src/meho_backplane/api/v1/connectors_ingest.py` exposes the twelve
  `/api/v1/connectors*` routes that drive the ingestion pipeline and
  the review-queue state machine: `POST /ingest` (run parse → register
  → group, tenant_admin), `GET /` (list visible connectors with status
  filter, operator), `GET /{id}/review` (full review payload,
  operator), `PATCH /{id}/groups/{key}` + `PATCH /{id}/operations/{op}`
  (operator edit overrides, tenant_admin), `POST /{id}/enable` + `POST
  /{id}/disable` (state transitions, tenant_admin), plus
  `GET /ingest/jobs/{job_id}`, `GET /catalog`,
  `DELETE /{id}/operation-overrides/{op_id}`, `POST /{id}/enable-reads`
  (always refused with `410`), `POST /{id}/groups/{key}/confirm-attributes`
  (a person confirms the attributes of a group, own module
  `api/v1/connectors_group_attributes.py`), `GET /imported-groups` (every
  group with imported operations, its confirmation and its counts, own
  module `api/v1/connectors_imported_groups.py`) and `DELETE /{id}`. Tenant scoping
  derives from the JWT — there is no body / query parameter that can
  override the operator's tenant; cross-tenant probes surface as 404.
  The same service layer (`IngestionPipelineService`,
  `list_ingested_connectors`, `ReviewService`) backs the CLI verbs
  (T5, #405) and the admin MCP tools (T7, #407) without HTTP-round-
  trip-through-self. Detailed module guide:
  [`docs/codebase/spec-ingestion.md`](spec-ingestion.md).
* Persistence layer (Task #27) — `src/meho_backplane/db/` houses the
  SQLAlchemy 2.x async engine (`engine.py`), the per-request
  session-factory dependency (`get_session`), and the
  DB-migration-state readiness probe (`migrations.py`). The probe
  compares the database's current Alembic revision (read from
  `alembic_version` via `MigrationContext.configure(...).get_current_revision()`)
  against the head defined by `ScriptDirectory.from_config(cfg).get_current_head()`;
  three failure modes (DB unreachable, table missing, revision
  diverged) collapse onto a single `ProbeResult` with `ok=False` and
  a structured `detail` string (`check_failed: <ExcClass>` /
  `current=<sha> head=<sha>` / `no_migrations: …`). The probe is
  registered as **async** against the readiness registry, which now
  accepts both sync and async probes via `register_probe` and is
  evaluated by `run_probes_async()` from `/ready`. The lifespan
  hook also **eagerly** instantiates the SQLAlchemy async engine
  (`get_engine()` is called before `yield`) so the pool is built and
  `DATABASE_URL` is validated at process boot rather than on the
  first incoming request — without the pre-warm the very first
  `/ready` poll would absorb the engine-construction cost. The
  shutdown path `await`s `dispose_engine()` so the asyncpg pool
  closes cleanly. `/api/v1/health.db.migrated` is no longer
  hardcoded `null`: it carries the probe's `ok` value (G2.2-T3's
  forward-looking placeholder is now wired through).
* Alembic configuration (Task #27) — `backend/alembic.ini` plus the
  async-aware `backend/alembic/env.py` follow the upstream Alembic
  cookbook's async pattern: `async_engine_from_config` + a sync
  inner `do_run_migrations` invoked through `run_sync`. The URL is
  not pinned in `alembic.ini`; `env.py` resolves it from the same
  `DATABASE_URL` env var the running backplane reads, so the
  migration runner and the request hot path can never drift. T28
  populates `target_metadata` with `meho_backplane.db.models.Base`
  so `alembic revision --autogenerate` diffs the model graph
  against the live schema. `alembic.ini` and the `alembic/` tree are
  also shipped as package data under `meho_backplane/` (via the
  `[tool.hatch.build.targets.wheel.force-include]` table in
  `backend/pyproject.toml`) so installed-wheel deployments resolve
  them via `importlib.resources.files('meho_backplane')` rather than
  needing the source tree on disk. The `find_alembic_ini` resolver
  walks four locations in order: `$ALEMBIC_CONFIG` env-var override
  (ops escape hatch), `importlib.resources` package data (wheel
  layout), the current working directory (matches the `alembic` CLI's
  rule), and the source-tree layout (`__file__.parents[3]` for the
  editable-install dev case).
* Audit-log persistence (Task #28) — `backend/alembic/versions/0001_create_audit_log.py`
  is the first revision on the schema, creating the `audit_log` table
  plus two b-tree indexes (`audit_log_occurred_at_idx`,
  `audit_log_operator_sub_idx`). The migration is dialect-aware: PG
  gets `gen_random_uuid()` / `now()` / `'{}'::jsonb` server defaults;
  SQLite (the dev/test driver via aiosqlite) skips them and lets the
  ORM Python-side defaults fire. Column types use SQLAlchemy's
  portable `Uuid` and `JSON().with_variant(JSONB(), "postgresql")`
  so the same migration runs cleanly on both dialects without
  branching the column shape itself. The
  `meho_backplane.db.models.AuditLog` ORM model carries the same
  field set with `Mapped[...]` typed-mapped annotations.
* Migration runner + CI guard (Task #29) — `backend/src/meho_backplane/db/migrate.py`
  is the one-file CLI entrypoint the Helm pre-install / pre-upgrade Job
  (G2.5-T3) runs before the Deployment rolls forward, or, with the
  built-in PostgreSQL, the backplane pod's `migrate` init container
  (#5233). Since #5233 it also waits for the database
  (`MIGRATION_DB_WAIT_SECONDS`), holds a PostgreSQL advisory lock on the
  connection that runs the migrations (hands it to `env.py` through
  `Config.attributes["connection"]`), and skips a database ahead of its
  head; see `docs/codebase/migrations.md` § "Where the migration runs".
  It reuses
  `alembic_config()` from `db/migrations.py` so the migration that
  *applies* and the readiness probe that *verifies* never disagree on
  which `alembic.ini` they targeted, then calls
  `alembic.command.upgrade(cfg, "head")` and exits 0 on success or 1
  on failure (with a `migration_failed: <ExcClass>: <msg>` line on
  stderr). The Dockerfile keeps a single `CMD ["uvicorn", ...]` for
  the serve mode; the migrate mode is reached by the Helm Job
  overriding `command: ["python"]; args: ["-m", "meho_backplane.db.migrate"]`
  — no second image, no second entrypoint script. The CI guard at
  `scripts/ci/check_migration_compat.py` runs on every PR touching
  `backend/alembic/versions/**` (`.github/workflows/migration-compat.yml`)
  and rejects destructive patterns inside the `upgrade()` function:
  `op.drop_column` / `op.drop_table` / `op.rename_table`,
  `op.alter_column(..., new_column_name=...)`,
  `op.alter_column(..., nullable=False)`, and any
  `op.execute(...)` whose payload matches `DROP COLUMN` /
  `DROP TABLE` / `RENAME TABLE` / `RENAME COLUMN` /
  `ALTER ... SET NOT NULL`. Detection is a dual AST-plus-regex pass
  so f-string and variable-arg payloads can't smuggle destructive
  SQL past the AST. `downgrade()` is intentionally exempt because
  production never invokes `alembic downgrade` (rollback is image-
  revert + forward-compat schema discipline, per Goal #11 DoD bullet
  3); the first migration's `downgrade()` legitimately drops the
  table it just created and a flat scan would trip on it.
* Forward-compat regression test (Task #30) —
  `backend/tests/migrations/test_migration_rollback.py` is the unit-test-level
  proof of Goal #11 DoD bullet 3's *code-side* discipline: the
  running backplane image must tolerate a schema *ahead* of it
  (revision N+1 columns the revision-N image doesn't know about).
  The test spins up `pgvector/pgvector:pg16` via testcontainers, runs
  `alembic upgrade head` to revision N, applies a synthetic
  additive migration from
  `backend/tests/fixtures/synthetic_n_plus_1.py` (two columns —
  `future_field text` and `future_jsonb_field jsonb`, both with
  PostgreSQL-side defaults), then drives a real authenticated
  `GET /api/v1/health` request through the production app. The
  load-bearing assertion is **negative**: the synthetic columns
  hold their PG-side defaults verbatim, proving the revision-N
  ORM/middleware never wrote to columns it should not know about
  (the property a `SELECT *`-shaped query or a future-aware column
  list would falsify). The synthetic migration deliberately lives
  outside `backend/alembic/versions/` so the production migration
  graph and the CI guard's path filter stay undisturbed. The test
  skips on agent sandboxes without Docker (same heuristic as
  `tests.test_db_engine.TestPostgresIntegration`); CI runs it on
  the runner pool that provisions Docker. The cluster-level proof
  of the same property — exercising real `helm rollback` against a
  running deployment — is Goal #11's G2.8-T3, intentionally out of
  scope here.
* Audit middleware (Task #28) — `backend/src/meho_backplane/audit.py`
  defines the **pure-ASGI** `AuditMiddleware` that writes one row to
  `audit_log` per authenticated request **before** the response yields
  back to the ASGI send chain. Pure-ASGI is required (not
  `starlette.middleware.base.BaseHTTPMiddleware`): `BaseHTTPMiddleware`
  runs the wrapped app inside an `anyio.create_task_group` /
  `task_group.start_soon` pair, which means contextvars set inside
  the handler — including the `operator_sub` bound by
  `verify_jwt_and_bind` — disappear from the dispatch task after
  `await call_next(...)`. Empirically verified against starlette
  1.0.0; the pure-ASGI shape preserves the binding intact. The
  middleware buffers the inner app's `http.response.start` /
  `http.response.body` send messages until the audit insert
  completes; on success it forwards them verbatim (`_send_buffered`,
  the one place where a buffered answer leaves MEHO: as its very last
  step it checks the answer deadline of the request,
  `answer_deadline.py`, and after the deadline it sends the stand-in
  answer of the deadline instead; it checks again right before each
  body goes on, the last point in the audit middleware, and after
  the deadline it keeps the body and ends the request; the middlewares
  outside it pass the body on, and none of them logs or stores it; each
  request starts with its own empty deadline), on failure it
  discards them and emits a fresh 500
  `{"detail": "audit_write_failed"}` (fail-closed contract — an
  unaudited action is an unallowed action). Skip rules: requests
  without `operator_sub` in contextvars (public surfaces, 401 paths,
  any unauthenticated request) bypass the audit write entirely.
* Middleware stack ordering (Task #28) — registration order in
  `main.py` is now load-bearing for both context propagation **and**
  audit semantics. Short form of the ASGI chain (the full list
  follows): `client → RequestContextMiddleware →
  BroadcastDetailMiddleware → AuditMiddleware → router → handler`. `main.py` registers, innermost
  first: `AuditMiddleware` → `BroadcastDetailMiddleware` →
  `RequestContextMiddleware` → `CSRFMiddleware` → `UISessionMiddleware`
  → `FragmentNavigationMiddleware` → `UIFramingHeadersMiddleware` →
  `RequestBodyLimitMiddleware` (per `add_middleware`'s
  last-added-is-outermost rule). The order
  ensures `request_id` is bound before audit reads it on entry, and
  `operator_sub` is bound by the handler before audit reads it on
  exit — and that the fail-closed 500 still carries
  `RequestContextMiddleware`'s `X-Request-Id` response header so the
  operator has a correlation crumb on the failure path.
  `RequestBodyLimitMiddleware` is registered last and so sits outside
  all of them: a request body above `HTTP_MAX_REQUEST_BODY_BYTES`
  (32 MiB by default) gets a `413` before anything reads it. See
  `docs/codebase/request-body-limit.md`.

* MCP Streamable HTTP transport entrypoint (Task #246, G0.5-T1) —
  `backend/src/meho_backplane/mcp/` is the new module hosting MEHO's
  Model Context Protocol server front. `mcp/schemas.py` defines the
  JSON-RPC 2.0 envelopes (`JsonRpcRequest`, `JsonRpcResponse`,
  `JsonRpcError`) plus the MCP 2025-06-18 lifecycle payloads
  (`InitializeRequest`, `InitializeResponse`, `ServerCapabilities`) as
  frozen Pydantic v2 models; `mcp/server.py` mounts the `APIRouter` at
  `POST /mcp`, exposes the module-level `register_method(name, handler)`
  dispatch-table API (mirroring `register_probe`'s shape), and ships
  three built-in handlers — `initialize`, `notifications/initialized`,
  and `ping`. The route follows the Streamable HTTP transport's
  single-response shape (no SSE in v0.2): requests get HTTP 200 with a
  single JSON-RPC envelope; notifications get HTTP 202 Accepted with
  no body per spec §"Sending Messages to the Server". JSON-RPC-level
  errors (parse, invalid request, method-not-found, invalid params,
  internal error) are encoded as 200 envelopes with the `error` member
  populated; transport-level failures flip the HTTP code (an
  unsupported `MCP-Protocol-Version` header → 400; missing or
  invalid Bearer → 401 — see Task #247 below). T3 (#248) layers the
  tool + resource registries (`register_mcp_tool`,
  `register_mcp_resource`); T4 (#249) populates them with the
  reference `meho_status` tool and `meho://tenant/<id>/info` resource;
  T5 (#250) replaces the chassis AuditMiddleware row (which now fires
  on every authenticated `/mcp` call thanks to T2 binding
  `operator_sub`) with a fail-closed MCP-specific audit path on
  `tools/call` + `resources/read`.

* MCP per-operation audit (Task #250, G0.5-T5) — every `tools/call` and
  `resources/read` invocation writes exactly one `audit_log` row via
  `backend/src/meho_backplane/mcp/audit.py::write_mcp_audit_row`. The
  chassis `AuditMiddleware` (`backend/src/meho_backplane/audit.py`) is
  taught to skip `/mcp` paths via the `_AUDIT_SKIP_PATH_PREFIXES`
  tuple — otherwise the JSON-RPC envelope would attribute the entire
  POST to a single row regardless of how many operations live inside,
  which is the wrong granularity for G8's audit queries. Each MCP
  handler wraps its body in a `try/finally` that derives a
  `status_code` (200 / 400 / 403 / 404 / 500) from the JSON-RPC
  outcome, packs a `payload` (`{op_id, params_hash, op_class}` for
  tools; `{uri, op_class: "read"}` for resources), and commits the
  row before propagating the result or exception. `params_hash` is
  the keyed audit hash of the canonical JSON arguments
  (`compute_audit_params_hash`: HMAC-SHA256 with a server key, with
  secret-named values left out) so G8 can answer "find all calls with
  these arguments" without persisting the arguments themselves —
  important for tools whose `arguments` reference secret paths (e.g. a
  future `vault.kv.read`). Fail-closed: an audit-write
  failure invalidates the operation; the MCP client sees JSON-RPC
  `-32603` Internal Error and the row's absence is the operator's
  signal to investigate the audit layer specifically.

* MCP reference tool + resource (Task #249, G0.5-T4) — the two
  reference implementations downstream G3-G9 connector tools and
  resources copy. `backend/src/meho_backplane/mcp/tools/meho_status.py`
  registers `meho_status` — a no-arg tool whose handler calls
  `meho_backplane.api.v1.health.build_health_response()` (the same
  helper the chassis `GET /api/v1/health` route uses post-T4) so the
  MCP transport returns wire-identical operator-identity + Vault +
  DB-migration data. The tool's `inputSchema` uses
  `additionalProperties: false` to reject extra arguments, and its
  `description` field is written to AI-engineering best-practice
  standards (precise about what / when / no-args). The companion
  `backend/src/meho_backplane/mcp/resources/tenant_info.py` registers
  `meho://tenant/{tenant_id}/info` as a `ResourceTemplateDefinition`
  whose handler binds `tenant_id` from the URI, validates it as a UUID,
  enforces tenant-boundary by checking the bound value equals
  `operator.tenant_id`, then queries the `tenant` table via
  `get_sessionmaker()` and returns `{id, slug, name, operator_role}`.
  Cross-tenant reads / invalid UUIDs / missing rows all surface as
  `McpInvalidParamsError` (-32602; a cross-tenant read raises its
  subclass `McpPermissionDeniedError`, same wire error) — the JSON-RPC transport carries
  error codes, not HTTP statuses, so every input-validation failure at
  this layer maps to INVALID_PARAMS. The tenant-boundary check runs
  *before* the DB query so a probe attempt against an arbitrary UUID
  cannot learn whether that tenant exists. `build_health_response()`
  was extracted from `authenticated_health()` in `api/v1/health.py`
  during T4 so the chassis route and the MCP tool share the same
  federation-proof probe chain rather than diverging.

* MCP tenant activity feed resource (G6.1-T6a, #312) —
  `backend/src/meho_backplane/mcp/resources/tenant_feed.py` registers
  `meho://tenant/{tenant_id}/feed` as a `ResourceTemplateDefinition`
  (required role: `operator`). The handler validates the URI-bound
  `tenant_id` against `operator.tenant_id` *before* any read
  (same boundary discipline as `tenant_info`), then reads the newest
  50 announcements from the `agent_announcement` archive
  (`latest_announcements`). Response shape:
  `{tenant_id, count, events: [<dump_event_wire(AgentAnnouncementEvent)>]}`.
  The MCP server advertises no `subscribe` capability (per the
  2025-06-18 spec, an omitted field declares no subscription
  support — the correct shape for a poll-only resource); clients
  needing live push use `GET /api/v1/feed` (SSE, T4) or
  `meho status --watch` (T5). T6 originally bundled a load-test acceptance + Valkey-restart
  chaos test on the same task; the `/auto-implement-issue` Phase 4
  pushback split T6 into T6a (this resource + onboarding doc) and a
  follow-up T7 that lands once chart-CI hardening (#347 follow-up)
  makes the helm-test job gating.

* Broadcast load harness (G6.1-T7 shape #1, #386) — removed in #3758.
  It drove the automatic publish path, which no longer exists; only
  rate-limited agent announcements reach the stream now.

* Broadcast chart-CI chaos test (G6.1-T9 shape #2, #433) — a
  kubectl-orchestrated step in `.github/workflows/chart.yml`'s
  `helm-test` job that verifies the helm-installed broadcast
  subchart can carry 1500 XADDs AND recovers from a forced
  Valkey-pod restart. The test runs entirely in-cluster: one Pod
  (`broadcast-load-runner`) issues 1500 `XADD` commands via
  `redis-cli` against the broadcast Service while a background
  subprocess kills the broadcast Pod mid-run; a second Pod
  (`broadcast-recovery-probe`) then asserts the AC #2 contract —
  Deployment returns to Ready within 30 s, post-restart `XADD`
  succeeds, post-restart `XLEN` returns the new entry. The chart's
  `save ""` + `appendonly no` config (per the v0.1 ephemeral-streams
  stance) means a pod restart drops 100 % of in-flight stream data;
  the test asserts **pipeline recovery**, not data preservation,
  which matches what the chart actually contracts (see the AC
  reframe note on #433). Runs as part of the `helm-test` required
  check in the chart-CI workflow (gating-posture hardened by #349).

* MCP tool + resource registries (Task #248, G0.5-T3) — the substrate
  every G3–G9 verb registers against. `backend/src/meho_backplane/mcp/registry.py`
  exposes `register_mcp_tool(definition, handler)` /
  `register_mcp_resource(definition, handler)` (mirroring the
  `register_probe` shape from `health.py`). Two parallel registries:
  `ToolDefinition` (active — `tools/call` invokes the handler with the
  operator + validated arguments) and `ResourceTemplateDefinition`
  (passive — `resources/read` matches a concrete URI against the
  registered RFC 6570 `{var}` templates and invokes the handler with
  the bound variables). Both definitions carry `required_role` (one
  of the three `TenantRole` values) and an optional
  `required_capability: str | None` (G4.5-T1 #1519); the list methods
  filter against the calling operator's role AND capability set, and
  `tools/call` / `resources/read` re-check both gates at call time.
  The role gate uses `role_at_least`; the capability gate uses
  `capability_satisfied` (a tool/template with `required_capability`
  set is *absent* from the list and 403s on the call for an operator
  whose `Operator.capabilities` frozenset lacks the key — true absence
  for an unprovisioned tenant, mirroring the connector enable model,
  not a packaging/entitlement system). MEHO-internal fields are
  stripped from the wire shape by `to_wire()`: `ToolDefinition` strips
  `required_role`, `op_class`, and `required_capability`;
  `ResourceTemplateDefinition` strips `required_role` and
  `required_capability` (the resource-template model has no `op_class`
  field — it's a tool-only audit-classification hint T5 will consume).
  `backend/src/meho_backplane/mcp/handlers.py` wires five JSON-RPC
  methods to the registries: `tools/list`, `tools/call`,
  `resources/list`, `resources/templates/list`, `resources/read`.
  Spec correctness note: the MCP 2025-06-18 spec separates concrete
  resources (`resources/list`) from templated ones
  (`resources/templates/list`). Templated resources surface via
  `resources/templates/list`; `resources/list` publishes the concrete,
  operator-specific resources a template opts into via its `list_uris`
  provider (registry `all_listed_resources_for`, #2746) — in practice the
  caller's own `meho://tenant/<tenant_id>/info`, so a discovery-driven
  client can offer the documented verify-step resource without knowing the
  tenant UUID. `tools/call`
  validates `arguments` against the tool's JSON Schema 2020-12
  `inputSchema` via `jsonschema` (4.26+); a violation surfaces as
  `INVALID_PARAMS` through `McpInvalidParamsError`.
  `eager_import_mcp_modules()` (called from the FastAPI lifespan)
  walks every module under `mcp/tools/` and `mcp/resources/` via
  `pkgutil.iter_modules` so the side-effect-only registration calls
  at the top of each module run before the first request arrives —
  both subpackages are empty in T3 (T4 adds the first tool /
  resource). The dispatcher's `_McpHandler` signature widened from
  `(params)` to `(operator, params)` so registry handlers can apply
  RBAC; built-in lifecycle handlers (initialize, ping,
  notifications/initialized) take the operator but ignore it. The
  initialize response now advertises non-empty `capabilities` again
  (`tools={"listChanged": false}`, `resources={"listChanged": false,
  "subscribe": false}`) — T1's empty-envelope stance was paired with
  "no handlers registered"; T3 flips them back.

* MCP OAuth 2.1 resource-server protection (Task #247, G0.5-T2) —
  layers spec-conforming auth on top of the T1 dispatcher.
  `backend/src/meho_backplane/mcp/auth.py` houses the
  `verify_mcp_jwt` / `verify_mcp_jwt_and_bind` FastAPI dependencies,
  which reuse the chassis JWKS chain through the new
  `verify_jwt_for_audience` seam in `auth/jwt.py` but validate against
  the **MCP canonical URI** instead of the chassis `KEYCLOAK_AUDIENCE`
  — RFC 8707 §2 audience binding, so a token issued for the HTTP API
  surface cannot be replayed at `/mcp` and vice versa. On every 401
  the wrapper attaches the RFC 9728 §5.1
  `WWW-Authenticate: Bearer resource_metadata="<url>", scope="<scopes>"`
  header (the scopes are `MCP_SCOPES_SUPPORTED`, with `offline_access`) so MCP
  clients can discover the resource-metadata document and walk the
  OAuth 2.1 + PKCE handshake against Keycloak. The unauthenticated
  metadata document lives at `/.well-known/oauth-protected-resource`
  in `backend/src/meho_backplane/api/well_known.py` — required fields
  per RFC 9728 §3 (`resource`, `authorization_servers`,
  `scopes_supported`, `bearer_methods_supported`) populated from the
  new `BACKPLANE_URL` + `MCP_RESOURCE_URI` settings. The dispatcher's
  `Depends(verify_mcp_jwt_and_bind)` runs before envelope parsing, so
  the request never reaches the JSON-RPC pipeline when auth fails;
  the binding side effect (`operator_sub` + `tenant_id` into structlog
  contextvars) is what makes `AuditMiddleware` write a row per `/mcp`
  request, replacing T1's implicit pass-through. T5 (#250) will layer
  MCP-specific audit semantics on `tools/call` / `resources/read`.
  Origin-header validation per the MCP transport DNS-rebinding warning
  is deferred to a later transport-hardening task — it needs
  `MCP_ALLOWED_ORIGINS` infrastructure that doesn't exist yet, and
  bundling it with T2 would over-scope the OAuth-RS work.

Database persistence lands progressively in subsequent G2.3 Tasks. The stack (FastAPI, Pydantic v2,
SQLAlchemy 2.x async, Alembic, structlog, prometheus_client, authlib
for JOSE) is locked by
ADR 0004.

The project follows the modern src-layout
(`backend/src/meho_backplane/...`) so tests resolve only the installed
package and never the in-tree source — a guardrail against accidental
PYTHONPATH-leak imports.

## Key types

| Symbol | Location | Purpose |
| --- | --- | --- |
| `app` (`fastapi.FastAPI`) | `src/meho_backplane/main.py` | ASGI application instance consumed by uvicorn / k8s probes. Title and `version` are populated from `__version__` so OpenAPI metadata stays in lock-step with the package. |
| `__version__` (`str`) | `src/meho_backplane/__init__.py` | Single source of truth for the running app version. The pyproject `[project].version` field mirrors this constant; the `test_version_constant_matches_pyproject` test acts as a tripwire if the two drift. |
| `root` (route) | `src/meho_backplane/main.py` | `GET /` returning `{"name": "meho-backplane", "version": "<x>"}`. Identity smoke-probe; coexists with `/healthz`. |
| `metrics` (route) | `src/meho_backplane/main.py` | `GET /metrics` returning the Prometheus exposition format from the default registry (process / GC collectors + the `http_requests_total` counter and the `http_request_duration_seconds` histogram). |
| `lifespan` | `src/meho_backplane/main.py` | FastAPI lifespan async context manager. At startup: `configure_logging()` runs once and the Keycloak / Vault / DB / broadcast / docs-backends readiness probes are registered; last, the built-in operation rows are written and the background loops started inside one `operation_catalog_write()` block, which commits only when every loop started (#5019). At shutdown: `await dispose_engine()` closes the SQLAlchemy async pool cleanly. |
| `ProbeFn` (alias) | `src/meho_backplane/health.py` | `Callable[[], ProbeResult] \| Callable[[], Awaitable[ProbeResult]]`. The registry accepts both sync and async probes; the `/ready` handler dispatches via `inspect.iscoroutinefunction`. |
| `ProbeResult` (`dataclass`) | `src/meho_backplane/health.py` | Frozen record `(name, ok, detail)` returned by every readiness probe. Surfaced verbatim in the `/ready` response body. |
| `register_probe` / `run_probes` / `run_probes_async` / `clear_probes` | `src/meho_backplane/health.py` | Public registry API. G2.2 (Vault, Keycloak) and G2.3 (DB migrations) call `register_probe` at startup. `run_probes()` returns the sync subset (test-friendly); `run_probes_async()` awaits async probes too and is what `/ready` calls. `clear_probes` is test-only. |
| `health.router` (`/healthz`, `/ready`) | `src/meho_backplane/health.py` | Liveness and readiness endpoints. `/healthz` is unconditional 200; `/ready` aggregates the probe registry and **fails closed on the empty default** (vacuous-truth trap explicitly guarded). |
| `version.router` (`/version`) | `src/meho_backplane/version.py` | Build identity. Reads `GIT_SHA`, `BUILD_DATE` (injected via `docker build --build-arg` by `image.yml` / `pr-smoke.yml`, #631) and `CHART_VERSION` (injected by the chart's Deployment from `.Chart.Version`, #631) env vars. `git_sha` / `build_date` fall back to `"unknown"` when unset or empty; `chart_version` falls back to `None`. The UI badge and the MCP `serverInfo.version` use `deployed_version_label()` instead: the image's own `MEHO_VERSION` (set by `image.yml` on a `v*` tag build), else a `CHART_VERSION` calver that names the image's commit, else the short `GIT_SHA` (#8359). `connector_packages` lists the connector packages the image carries, read once at start from the allowlist file (empty for the plain public image; #5036, see `connector-packages.md`). `agent_switches` lists each setting that changes what an AI agent sees, by env name with `true` / `false` or a whole number (#6178, see "Agent switches on `/version`" below). |
| `configure_logging` | `src/meho_backplane/logging.py` | Configures structlog: `merge_contextvars` → `add_log_level` → `TimeStamper(iso, utc)` → `ExceptionRenderer(ExceptionDictTransformer(show_locals=False))` → `JSONRenderer`, writing to stdout. Idempotent. The traceback transformer (the `dict_tracebacks` processor) runs with **`show_locals=False`** (#1488): structlog's default `show_locals=True` writes every frame's local variables into the log line, which is a credential-disclosure vector (CWE-532) — any secret held as a frame local on a captured traceback would be serialised to stdout verbatim. The motivating leak was a failed scheduled agent run (`scheduler_fire_failed`) rendering the agent's `client_credentials` secret as a frame local. Disabling locals keeps the structured frames (file / line / function / exception type + message) for triage while closing the vector for every frame across the backplane, including frames that must hold a secret as a plain `str` (the httpx form-post in `auth/agent_token.py`). The logger factory is constructed as `PrintLoggerFactory()` with **no `file=` argument** — structlog's `PrintLogger.msg` then resolves `sys.stdout` lazily at write time (calls `print()` with no `file=` keyword whenever `self._file is sys.stdout`). Tests under `pytest`'s `capfd` swap `sys.stdout` for a wrapped fd that gets closed on test teardown; the lazy shape avoids capturing that wrapped fd at lifespan-startup time and surviving into a later test as a closed-fd `ValueError` from `cache_logger_on_first_use=True`. Production behaviour unchanged because the real process `sys.stdout` does not get rebound at runtime. **Test convention — asserting on a module-level production logger:** because `configure_logging` sets `cache_logger_on_first_use=True`, the first emit through a module-level `_log = structlog.get_logger(__name__)` pins a `BoundLogger` to the *then-current* processor-list instance; any later `structlog.configure(...)` (a `TestClient` app boot, a per-test `configure` + `reset_defaults`, or another module's `configure_logging`) **replaces** that instance, orphaning the cached logger. `structlog.testing.capture_logs()` patches only the *current* instance, so under the `pytest -n 6 --dist loadscope` lane a logger warmed-and-orphaned by an earlier test on the same xdist worker is missed — the capture list comes back **empty** while the event still prints to stdout, and any negative assertion (e.g. "the JWT never appears") then passes vacuously. A test that asserts on events from such a logger therefore must **not** use bare `capture_logs`; instead bind a private capture — `capture = structlog.testing.LogCapture(); private_log = structlog.wrap_logger(structlog.PrintLogger(), processors=[capture])` — and `monkeypatch.setattr(<subject_module>, "_log", private_log)`, asserting on `capture.entries`. This is process-local, contextvar-free, immune to any concurrent `configure`, and auto-restored by `monkeypatch` on teardown. Established by #1254 (`tests/test_operations_register_ingested.py::test_check_version_covered_logs_orphan_when_no_class_registered`), then generalised to the remaining `test_operations_register_ingested.py` orphan-class assertions by #1712 and to `test_corpus_client.py::test_forwarded_jwt_never_logged` by #1622; the subject-side alternative is per-call logger resolution (`auth/jwt.py` / `retrieval/embedding.EmbeddingService`, #738). Do **not** "fix" this by disabling `cache_logger_on_first_use` — it is the intended production performance default. |
| `RequestContextMiddleware` | `src/meho_backplane/middleware.py` | Pure-ASGI middleware. Per request: extracts/mints a `request_id`, clears any leftover contextvars and binds the new `request_id`, mirrors it onto the `X-Request-Id` response header, records `http_requests_total{method,path,status}` (counter) **and** `http_request_duration_seconds{method,path,status}` (histogram, observed in seconds at the same seam), emits one `request_completed` JSON log line with method / path / status / duration_ms (which inherits any contextvars bound during the request, including `operator_sub` and `tenant_id` from `verify_jwt_and_bind`). The metric `path` label is the matched route template or the `__unmatched__` constant (`UNMATCHED_ROUTE_LABEL`) for 404s — bounded cardinality — while the *log* line keeps the literal request path for unmatched routes (forensics; a log is not a bounded label set). Metrics are recorded only on the normal-completion path; a handler that raises re-raises after the `request_failed` log without touching either metric (symmetric with the counter's pre-existing behaviour). |
| `verify_jwt_and_bind` | `src/meho_backplane/middleware.py` | FastAPI dependency wrapper around `verify_jwt`. On successful validation, binds `operator_sub` (the JWT's `sub` claim) and `tenant_id` (`str(operator.tenant_id)` — JSON renderer cannot serialise raw `uuid.UUID`) into structlog contextvars so every subsequent log line in the request scope carries both fields automatically. Authenticated routes use `Depends(verify_jwt_and_bind)` instead of `Depends(verify_jwt)` directly. Lives alongside the middleware because `RequestContextMiddleware`'s request-entry `clear_contextvars` call is what guarantees the bound keys do not leak across requests reusing the same asyncio task. `tenant_role` is intentionally *not* bound — it's enforced at the dependency layer (G0.1-T4 `require_role`) so handlers reach for the typed `Operator` instead of pulling roles out of contextvars. G0.8-T1 (#628): after binding contextvars the wrapper calls `tenancy.ensure_tenant(operator.tenant_id, …)` in its own short `get_sessionmaker()` session (the same own-session pattern `AuditMiddleware` uses), committed before the route runs so the row is visible to the route's transaction. This is the just-in-time tenant-seed seam — every authenticated route flows through this wrapper, and it is the first point `operator.tenant_id` is available as a verified value, so seeding here guarantees no tenant-scoped write hits `documents_tenant_id_fkey` on a fresh deploy. Initiative #2415 (#2502): the wrapper also hosts the runner **negative cage** — after binding contextvars (so the 403 is attributable) and before tenant seeding, a `principal_kind=runner` operator whose `request.url.path` is not under `RUNNER_ALLOWED_PATH_PREFIXES` (`/api/v1/gateway/`, `/api/v1/checks/`) is 403'd `runner_scope_violation`. The cage keys on the unforgeable `principal_kind` discriminator so a runner client missing any other mapper still cannot roam the read API. |
| `ensure_tenant` | `src/meho_backplane/tenancy/ensure.py` | G0.8-T1 (#628) just-in-time tenant seeding. `migration 0002` ships the `tenant` table empty and defers seeding; every tenant-scoped write (`documents` / `graph_node` / `graph_edge` / `broadcast_override`) carries a real `REFERENCES tenant(id)` FK, so a fresh v0.2 deploy's first real write failed `documents_tenant_id_fkey` until a row existed. Wired into `verify_jwt_and_bind`, so the **first authenticated request** of any kind (reads / `dry_run` included) seeds the row before the route runs. `ensure_tenant(tenant_id, session)` issues one dialect-native `INSERT INTO tenant (id, slug, name) … ON CONFLICT DO NOTHING` (dialect resolved via `conn.dialect.name`, same idiom as `targets.resolver`; PG uses `postgresql.insert`, SQLite uses `sqlite.insert`). **No named arbiter** (`index_elements` omitted) so `DO NOTHING` covers *every* unique index — the `id` PK *and* the `tenant_slug_idx` slug index. Naming only `id` as the arbiter was not race-safe: under concurrent same-tenant first-writes PostgreSQL raised a `unique_violation` on the non-arbiter `tenant_slug_idx` (the slug-index conflict bypassed the `id` arbiter's speculative-insertion wait), intermittently 500-ing one of the racing requests (#983, flaked `test_concurrent_first_writes_seed_exactly_one_tenant_row`). `slug` / `name` derive deterministically as `tenant-<full-uuid>` — the canonical hyphenated UUID, so the slug is bijective with the `id` PK; that bijection is what makes arbitrating against both indexes safe (a slug conflict ⟺ an `id` conflict). A truncated prefix would break the bijection and let two distinct tenants collide on the slug index. Overrideable later by the v0.3 provisioning API (the `ON CONFLICT DO NOTHING` never clobbers an existing operator-named row). `ON CONFLICT DO NOTHING` makes concurrent first-writes safe (idempotent, no `SELECT`-then-`INSERT` race, no advisory lock). The package keeps `auth/` import-clean; the caller (`verify_jwt_and_bind`) owns the transaction boundary. The console login callback (`ui/auth/routes.py::_persist_session_from_tokens`) calls it too, in the same transaction as the session row, so a first console login on a fresh install creates the row before any page reads it. **Not** a tenant-provisioning REST API — that's v0.3+, explicitly out of scope. |
| `SENSITIVE_HEADERS` | `src/meho_backplane/middleware.py` | `frozenset({b"authorization", b"cookie", b"x-api-key"})`. The middleware never logs the values of these headers; redaction is enforced by *not* logging request headers at all in v0.1, with a `tests/test_observability.py` regression test. |
| `HTTP_REQUESTS_TOTAL` | `src/meho_backplane/metrics.py` | Module-level `prometheus_client.Counter` registered against the default registry. Labels: `method`, `path`, `status`. `path` is the matched FastAPI route template, or the `__unmatched__` constant (`middleware.UNMATCHED_ROUTE_LABEL`) for unmatched routes (404s) — bounding label cardinality so an unauthenticated 404 scan cannot fan out the `path` label on the unauthenticated `/metrics` endpoint. |
| `HTTP_REQUEST_DURATION_SECONDS` | `src/meho_backplane/metrics.py` | Module-level `prometheus_client.Histogram` on the default registry (#2886). Same `method` / `path` / `status` label set and same middleware seam as `HTTP_REQUESTS_TOTAL`; observed in **seconds** (full-precision `time.monotonic` delta, not the log's rounded `duration_ms`). No explicit `buckets` → inherits `prometheus_client`'s default latency buckets (5 ms … 10 s, plus `+Inf`). Makes p50/p90/p99 request latency answerable from Prometheus via `histogram_quantile` instead of SQL over `audit_log.duration_ms`. `path` cardinality is bounded identically to the counter. |
| `render_metrics` | `src/meho_backplane/metrics.py` | Returns `(body, content_type)` for the `/metrics` route. Pins `text/plain; version=0.0.4; charset=utf-8` — the legacy Prometheus format every scraper accepts (`prometheus_client>=0.21` advertises 1.0.0 in `CONTENT_TYPE_LATEST`, but 0.0.4 stays universally compatible). |
| `Settings` / `get_settings` | `src/meho_backplane/settings.py` | Pydantic v2 model + `lru_cache`-singleton accessor for the Keycloak knobs (`KEYCLOAK_ISSUER_URL`, `KEYCLOAK_AUDIENCE`, `KEYCLOAK_JWKS_CACHE_TTL_SECONDS`, `KEYCLOAK_JWT_LEEWAY_SECONDS`, and the optional `KEYCLOAK_DISCOVERY_URL` — #4591: the realm base URL for the backplane's own discovery and token calls, e.g. the in-cluster Service of the built-in Keycloak; read through the `Settings.keycloak_discovery_base` property, which falls back to the issuer when it is empty, while the `iss` check keeps `KEYCLOAK_ISSUER_URL`), the per-tenant JWT-claim-name knobs (`JWT_TENANT_CLAIM_NAME` default `tenant_id`, `JWT_TENANT_ROLE_CLAIM_NAME` default `tenant_role`, `JWT_TENANTS_CLAIM_NAME` default `meho_tenants` — #5236, the person's tenant list read into `Operator.tenants`, `JWT_ROLE_GROUPS` default the five `MEHO-*` login groups — #4594, a blank value keeps the default, `JWT_SELF_APPROVER_GROUP` default `MEHO-SA-Operators` — the old group that MEHO reads as Operators (no self-approval), a blank value keeps the default, `JWT_PRINCIPAL_KIND_CLAIM_NAME` default `principal_kind` — G11.2-T1 #815, `JWT_CAPABILITIES_CLAIM_NAME` default `capabilities` — G4.5-T1 #1519, drives the MCP capability gate; absent/malformed claim → empty set, fail-closed), the Keycloak Admin API knobs (`KEYCLOAK_ADMIN_URL`, `KEYCLOAK_ADMIN_CLIENT_ID`, `KEYCLOAK_ADMIN_CLIENT_SECRET` — all default to empty string; required for the agent-principal register/revoke verbs; if unset the `AgentPrincipalService` raises 503 `keycloak_admin_not_configured`), the RBAC stub-route gate (`MEHO_ENABLE_RBAC_TEST_ROUTE` default `False`; only `1` / `true` / `yes` / `on` are truthy — anything else, including `disabled`, evaluates to `False` so a typo cannot silently mount the routes in production), the Vault knobs (`VAULT_ADDR`, `VAULT_OIDC_ROLE`, `VAULT_CHECK_RUNNER_ROLE`, `VAULT_OIDC_MOUNT_PATH`, `VAULT_NAMESPACE`, `VAULT_TIMEOUT_SECONDS` — `VAULT_ADDR` is optional since #2277: a GSM-backend (Vault-free) install leaves it unset/blank and `vault_addr` coerces to `None`, the readiness probe skips instead of failing, and the first actual Vault use raises `VaultNotConfiguredError`; `VAULT_CHECK_RUNNER_ROLE` is optional since #2757: unset keeps every JWT login on `VAULT_OIDC_ROLE` byte-for-byte, set routes only the logins that present the check-runner's token — background Sensor dispatch and the inbound event intake's secret read, the operators carrying the internal-only `Operator.check_runner_dispatch` marker — to a dedicated bounded role, fail-closed on denial; with a check-runner principal and `VAULT_ADDR` set, the check runner does not start unless it names a role other than `VAULT_OIDC_ROLE`), the `GSM_PARAM_ALLOWED_PROJECTS` list (Google Cloud projects whose `gsm:` secrets MEHO may read, as a target's own login or named in an operation parameter; empty by default, which refuses all of them), and the database knobs (`DATABASE_URL`, `DATABASE_POOL_SIZE`, `DATABASE_POOL_TIMEOUT`). `DATABASE_URL` is required and validated by a Pydantic `@field_validator` that rejects sync DSNs (`postgresql://`, `sqlite:///`, `postgresql+psycopg2://`) — only `postgresql+asyncpg://` and `sqlite+aiosqlite://` are accepted, matching ADR 0004's async-only mandate. Tests reset via `get_settings.cache_clear()`. |
| `create_engine_for_url` / `get_engine` / `get_sessionmaker` / `get_session` / `dispose_engine` | `src/meho_backplane/db/engine.py` | SQLAlchemy 2.x async engine + per-request session factory (Task #27). `get_engine` is lazy + cached; `get_session` is the FastAPI `Depends` that yields a transaction-bracketed `AsyncSession`. SQLite URLs (dev / aiosqlite) prune the `pool_size` / `pool_timeout` kwargs because StaticPool rejects them; Postgres URLs (asyncpg) keep them. `dispose_engine` is awaited from the lifespan shutdown so asyncpg's pool releases its connections cleanly. |
| SQLite: a savepoint sits inside a real transaction | `src/meho_backplane/db/engine.py` (`create_engine_for_url`, `_begin_real_sqlite_transactions`) | On SQLite the engine starts a real transaction (`BEGIN`) before the first savepoint (`session.begin_nested()`) when none is open yet. So a savepoint sits inside the outer transaction, and a rollback undoes every write of the transaction, as on PostgreSQL (`tests/test_savepoint_rollback.py`, `tests/test_settings_import_rollback.py`). Reads and `PRAGMA` statements before the first write or savepoint still run outside a transaction. Tests of a row lock (two requests at the same moment) run on PostgreSQL in `backend/tests/integration/`: SQLite holds no row lock, so such a test on SQLite proves nothing. |
| **Test convention: seed-then-read audit-window route tests** | `tests/conftest.py` autouse `_default_database_url` + `db/engine.py::reset_engine_for_testing` (engine isolation) · `tests/test_retrieval_usage.py` (the time-window convention) | Per-test DB isolation is provided by the autouse `_default_database_url` fixture: it copies the per-worker migrated SQLite template (`_schema_template_db`) to a fresh `tmp_path/default.db`, `monkeypatch.setenv("DATABASE_URL", …)`, then `get_settings.cache_clear()` + `reset_engine_for_testing()` so the process-wide memoized `_engine`/`_sessionmaker` rebind to *this* test's file before the body runs (and again on teardown). On teardown it also closes every engine that `create_engine_for_url` made during the test, also one that a test file's own fixture already dropped with `reset_engine_for_testing()`. So no aiosqlite connection is left for the garbage collector, which would close it after its event loop is gone and make aiosqlite raise "Event loop is closed" (#5677). The close waits at most 10 seconds and then warns, because a connection whose aiosqlite worker thread has stopped never closes. The fixture also keeps the `aiosqlite` logger at WARNING: that thread writes a DEBUG line after each database call, and when a test turned on DEBUG for all loggers and the write failed as the test ended, the thread stopped and the close waited until the 180-second test limit (#7523). That wiring is sound — a route test's seed write through `get_sessionmaker()` and the route's read through the same factory bind to the same per-test file even though the seed runs on pytest-asyncio's per-test event loop and the route runs on the `TestClient` portal's separate loop (verified: the route's connection attaches to the correct `default.db` and sees the seeded rows at the raw-SQL level). **The convention that bites is time, not engine binding.** A *route* test (one that drives `GET /api/v1/retrieve/usage` via `TestClient`, as opposed to the service-level tests that call `compute_usage(...)` directly) lets the route resolve its `since` window relative to the real wall clock (`datetime.now(UTC)`; default `30d`). So any audit row such a test seeds **must anchor `occurred_at` to `datetime.now(UTC)`**, never to a fixed module constant like `_NOW = datetime(2026, 5, 14, …)`: a fixed seed date falls out of the rolling `[now-30d, now]` window once the calendar advances past it, and `compute_usage`'s `WHERE occurred_at >= since` filter silently drops the rows, turning `total_searches` to `0` (#1722 — `test_route_audit_row_count_matches_total_searches`; presented as an xdist flake because the boundary crossed mid-day, but reproduced serially). Service-level `compute_usage` tests are exempt because they pass an explicit `since`/`until` pinned to `_NOW`, so seed and window share the same fixed timeline. The same fixed-seed mistake has a second, quieter failure mode: a route test that asserts an *expected-zero* (e.g. `test_rest_only_dogfood_zero_is_not_context_free`, which seeds `/api/v1/retrieve` rows and asserts `total_searches == 0` to prove REST is **excluded** from the counted surfaces, #632/#1734) does not flake when its seed ages out — it keeps passing, but **vacuously**: the rows drop out of the window before the surface-exclusion path runs, so the `0` is satisfied by window expiry instead of by exclusion, and a regression that wrongly counted REST rows would no longer be caught. Anchoring the seed to `datetime.now(UTC)` keeps the rows in-window so the zero genuinely exercises exclusion. **Rule, both variants: any route-window test must seed `occurred_at` window-relative (`datetime.now(UTC) - timedelta(...)`), never a fixed `_NOW`** — whether the assertion is a positive count or an expected-zero. Same family as the canary's "deterministic past timestamp instead of a 1-second TTL + sleep" rule and #983's per-test reset discipline. |
| `db_migration_probe` / `alembic_config` / `find_alembic_ini` / `_check_pgvector_extension` | `src/meho_backplane/db/migrations.py` | Async readiness probe + Alembic config helpers (Task #27, extended G0.4-T6 #263 with pgvector check). The probe compares `MigrationContext.configure(conn).get_current_revision()` against `ScriptDirectory.from_config(cfg).get_current_head()` over an `AsyncEngine.connect()`/`run_sync` pair; on the PostgreSQL dialect path it also runs `_check_pgvector_extension` (`SELECT 1 FROM pg_extension WHERE extname='vector'`) -- catches post-deploy drift where an operator manually dropped the extension or a backup restore brought back the schema without the catalog entry. Detail format: `revision=<sha>` on success (pgvector OK), `revision=<sha> pgvector=missing` when the extension is gone, `current=<sha> head=<sha>` on revision divergence, `check_failed: <ExcClass>` on connection / config errors (no operator-controllable URL substrings). SQLite dev/test driver skips the pgvector check (gated on `engine.dialect.name == "postgresql"`); the extension concept doesn't apply. |
| `Base` / `AuditLog` / `Tenant` / `Document` / `Target` / `OperationGroup` / `EndpointDescriptor` / `GraphNode` / `GraphEdge` / `BroadcastOverride` | `src/meho_backplane/db/models/` | SQLAlchemy 2.x `DeclarativeBase` plus the `AuditLog` model (Task #28), the `Tenant` model (Task #231, G0.1-T1), the `Document` model (Task #258, G0.4-T1), the `Target` model (Task #252, G0.3-T1), the G0.6 operation-substrate models `OperationGroup` + `EndpointDescriptor` (Task #392, G0.6-T1), the G9.1 topology-graph substrate `GraphNode` + `GraphEdge` (Task #448, G9.1-T1), and the G6.3 PII-override-rule model `BroadcastOverride` (Task #378, G6.3-T1). `BroadcastOverride` (migration `0008`) is the per-tenant rule table the G6.3 broadcast resolver (T2 #379) reads at publish time to downgrade normally-full-detail ops to `aggregate` -- `tenant_id` UUID NOT NULL with a real `REFERENCES tenant(id)` FK (same brand-new-table precedent as `Document`); `op_id_pattern` glob (e.g. `vault.kv.*`); optional `scope_field` / `scope_value` pair (NULL = op-wide, allowlist `"namespace"` / `"target_name"` enforced at the Pydantic layer in T4 #381 rather than as a DB CHECK so future scope fields land without a migration); `detail` ∈ `"full"` / `"aggregate"` (Pydantic Literal at the API layer); `created_by_sub` captures the writing tenant admin's JWT `sub` for audit-trail; composite uniqueness via named `broadcast_override_tenant_unique_idx` on `(tenant_id, op_id_pattern, scope_field, scope_value)` (T4's upsert target) plus `broadcast_override_tenant_idx` b-tree on `tenant_id` (T2's per-tenant cache hydration index). Columns use portable `Uuid`, `JSON().with_variant(JSONB(), "postgresql")`, and `JSON().with_variant(PG_ARRAY(Text), "postgresql")` types so models and migrations run cleanly on both PG (production) and SQLite (dev/test). `AuditLog` indexes: `occurred_at`, `operator_sub`, `tenant_id`, `target_id`, `parent_audit_id`, `agent_session_id`, `actor_sub` (all in `__table_args__`). `audit_log.actor_sub` (G11.2-T2 #816, migration `0021`) is the nullable RFC 8693 actor — the acting agent recorded alongside `operator_sub` on a user-initiated agent run's audit rows; NULL for direct human requests and for autonomous (`client_credentials`) runs where the agent is the subject. `audit_log.tenant_id`, `audit_log.target_id`, and `audit_log.parent_audit_id` are **nullable in v0.2** and ship **without FKs** (same soft-FK discipline — deferred to v0.2.next backfill migrations). The `parent_audit_id` column (G0.6-T7 #398, migration `0006`) carries the composite parent's `audit_log.id` for each recursive child row dispatched via `DispatchChild`; top-level dispatches leave it NULL. `Tenant` has `slug` UNIQUE NOT NULL with the named `tenant_slug_idx` b-tree index. `Document` is the per-tenant retrievable shared substrate for G4/G5 with a real `REFERENCES tenant(id)` FK, `_PortableVector384` embedding, and GIN/IVFFlat indexes (PG-only, migration-managed). `Target` has `(tenant_id, name)` UNIQUE via `targets_tenant_name_idx`, a `(tenant_id, product)` b-tree index, and a GIN index on `aliases` (PG only). G0.3-T1.5 (Task #477, migration `0009`) added two additive columns: `fingerprint` (nullable JSONB / portable JSON — cached `FingerprintResult` from the last successful probe; server-managed and written exclusively by `POST /api/v1/targets/{name}/probe` calling `Connector.fingerprint()`) and `preferred_impl_id` (nullable Text — operator override for the G0.6 resolver's tie-break ladder when multiple impls advertise overlapping `(product, version)` ranges). `TargetCreate` / `TargetUpdate` use `extra='forbid'` so clients that send `fingerprint` in a write body get 422; `preferred_impl_id` is patchable. G0.15-T6 (#1215, migration `0032`) adds a third additive column `version` (nullable Text) — operator-asserted product version (e.g. `"9.0"` for a vCenter, `"1.31.0"` for a K8s cluster) that the resolver consults as a fallback when `fingerprint.version` is absent (probed reality still wins when both are set). Editable via both `TargetCreate` and `TargetUpdate` so a fresh target can carry the version up-front (signal-6 close from the v0.7.0 dogfood); the resolver's wildcard tie-break is paired with sibling `(product, "", "")` registrations on every built-in typed connector (for example `vault`, `bind9`, `harbor`, `gcloud`, `hetzner`, `pfsense`) so an unfingerprinted target with `version=None` resolves cleanly. The wildcard candidate's match logic in `_filter_candidates` is keyed on the empty `(version, impl_id)` registry slot rather than the class's `supported_version_range` attribute, so the same Connector class can register both versioned + wildcard entries pointing at itself. Both `TargetCreate` / `TargetUpdate` also gained a `preferred_impl_id` validator that rejects unregistered impl_ids with a structured 422 (`kind: "unknown_preferred_impl_id"`) — the resolver silently ignored unknown values prior to this PR, so a typo'd `preferred_impl_id` left the operator believing they had pinned an implementation while every dispatch continued routing through the tie-break ladder's earlier steps. `OperationGroup` and `EndpointDescriptor` are the dispatcher-facing operation tables: `tenant_id` nullable (NULL = built-in/global, non-null = tenant-curated), bounded enums (`review_status` / `source_kind` / `safety_level`) enforced via CHECK constraints (portable across PG + SQLite), and uniqueness via **two partial unique indexes per table** (split on `WHERE tenant_id IS NULL` / `WHERE tenant_id IS NOT NULL`) so built-in and tenant-scoped rows with identical natural-key coordinates can coexist. `EndpointDescriptor.group_id` carries a real `REFERENCES operation_group(id) ON DELETE SET NULL` FK so deleting a group leaves descriptors dispatchable but ungrouped. `EndpointDescriptor.embedding` reuses the existing `_PortableVector384` decorator (same 384 dim as `Document.embedding`); nullable because T1 ships the column shape only and T4 populates it before retrieval. `GraphNode` and `GraphEdge` (migration `0007`) are the per-tenant topology-graph substrate in adjacency-list shape so PG 16's `WITH RECURSIVE … CYCLE` clause (§7.8.2.2 of the PG manual) can walk dependents / dependencies / paths without a graph extension: `graph_node.kind` is a closed enum (`target` / `vm` / `host` / `network` / `datastore` / `namespace` / `pod` / `service` / `ingress` / `node` / `principal` / `vault-role` / `vault-mount` / `volume`) enforced via `ck_graph_node_kind`; `(tenant_id, kind, name)` UNIQUE via `graph_node_tenant_kind_name_idx`; `target_id` carries a real `REFERENCES targets(id) ON DELETE SET NULL` FK (NULL for inner-graph nodes; SET NULL on target removal so the topology outlives the target row); `tenant_id` carries a real `REFERENCES tenant(id)` FK (NO ACTION — tenant deletion must clear the graph first). `graph_edge.kind` is the closed v0.2 ten-kind vocabulary — four auto-discoverable kinds (`runs-on` / `mounts` / `routes-through` / `belongs-to`) the refresh service writes, plus six curated-only kinds (`authenticates-via` / `depends-on` / `replicates-to` / `backed-up-by` / `routes-via` / `policy-binds`) operator annotation writes (G9.2-T1 #593, migration `0010` widens the CHECK from G9.1's four). The tuple is derived from the `GraphEdgeKind` `StrEnum` so the Python type and the DB CHECK cannot drift. The curated half is reached from three sibling fronts: the CLI verbs `meho topology annotate / unannotate / list-edges` (G9.2-T6 #599, `cli/internal/cmd/topology/`), the REST routes `POST/DELETE/GET /api/v1/topology/edges` (G9.2-T5 #597, `backend/src/meho_backplane/api/v1/topology.py`), and the admin MCP namespace `meho_topology_annotate` / `meho_topology_unannotate` plus the `query_topology { kind: "edges" }` facet (G9.2-T7 #598, `backend/src/meho_backplane/mcp/tools/topology.py`). Writes require `tenant_admin`; the listing surfaces require `operator`. The §6 conflict-resolution rules (same-kind/different-endpoint → sticky `superseded_by`; incompatible-kind/same-endpoint-pair → bidirectional `conflicts_with`) are implemented in `backend/src/meho_backplane/topology/annotate.py` and surfaced via `--conflicts` / `?conflicts=true` / `{ conflicts: true }` on the listing fronts. The operator-facing recipe (when to annotate, walkthrough, recovery flows) is documented in [`docs/cross-repo/topology-annotation.md`](../cross-repo/topology-annotation.md). `source` is `auto` / `curated`; both enforced via CHECK constraints. Endpoint FKs `from_node_id` / `to_node_id` cascade-delete (`ON DELETE CASCADE`) so a hard-deleted node does not leave dangling edges — refresh's soft-delete path nulls `last_seen` and leaves edges intact, so cascade only fires under tenant purges + test cleanup. `(tenant_id, from_node_id, to_node_id, kind)` UNIQUE via `graph_edge_tenant_endpoints_kind_idx`; `(tenant_id, from_node_id)` and `(tenant_id, to_node_id)` are named b-tree indexes that drive the recursive-CTE traversal in T4 (#451). `last_seen` is nullable on both tables — refresh writes a timestamp on each observation and nulls it once a node/edge has been absent past the threshold (the soft-delete signal kept queryable for G9.3 history replay but filtered out of default queries). |
| `AuditMiddleware` | `src/meho_backplane/audit.py` | Pure-ASGI middleware (Task #28, extended Task #233 G0.1-T3, extended Task #255 G0.3-T4). For every authenticated request (`operator_sub` present in contextvars) writes one `audit_log` row synchronously before yielding the response back to the send chain. Reads `tenant_id` off contextvars (bound by `verify_jwt_and_bind`) via `_resolve_tenant_id`, parses it back to `uuid.UUID`, and persists it to the `audit_log.tenant_id` column. G0.3-T4 (#255): also reads `target_id` via `_resolve_target_id` — bound by `resolve_target` at its single exit point (or by `create_target` directly for the POST route). `NULL` for routes that never call `resolve_target` (list, non-target routes). Missing or malformed `tenant_id` in contextvars logs `audit_missing_tenant_id` / `audit_malformed_tenant_id` at error level and writes the row with `tenant_id=NULL` rather than failing closed. Buffers `http.response.start`/`http.response.body` messages so the fail-closed path can replace them with a 500 `{"detail": "audit_write_failed"}` when the audit insert raises. Skips public surfaces and 401 paths by keying on the `operator_sub` contextvar's presence rather than path-matching. |
| `actor_delegation` / `resolve_actor_sub` + `get_client_credentials_token` | `src/meho_backplane/auth/delegation.py` + `src/meho_backplane/auth/agent_token.py` | G11.2-T2 (#816) resource-server delegation context. Keycloak has no RFC 8693 delegation token exchange (impersonation-only; keycloak#38279 open), so MEHO synthesises the `sub` (human) + `act` (agent) binding itself. `actor_delegation(actor_sub)` is a context manager that binds the acting agent's principal (the `AgentDefinition.identity_ref`) into structlog's contextvars; `resolve_actor_sub()` reads it at each of the three audit write paths (chassis `audit._write_audit_row`, dispatcher `operations/_audit.write_audit_row`, MCP `mcp/audit.write_mcp_audit_row`). A user-initiated `AgentInvoker.run` binds it around `asyncio.create_task` so the background loop task snapshots the actor for its whole life — every audit row its in-process tool calls produce records `operator_sub`=human + `actor_sub`=agent (no second token over the wire, no IdP `act` claim; `Operator` deliberately does **not** carry the actor — it is run context, not a token claim). `actor_delegation` fails closed on an empty ref. `get_client_credentials_token(issuer_url, client_id, client_secret, audience?)` is the autonomous-run auth primitive: the agent authenticates as itself via the Keycloak-supported `client_credentials` grant (so it is the subject, `actor_sub` stays NULL), with typed `AgentTokenError` (`network_error` / `http_<status>` / `missing_access_token`) and the client secret never logged directly. `AgentInvoker.run_scheduled` consumes it for `SCHEDULED`-trigger runs; the scheduler that fires them is G11.3. The agent `client_credentials` secret is threaded as a `pydantic.SecretStr` from `scheduler/loop.py`'s `_PreparedInvocation.agent_client_secret` through `run_scheduled`'s `agent_client_secret` parameter — masking to `'**********'` even as a bare frame local on a captured traceback (CWE-532) — and unwrapped via `.get_secret_value()` only at the single `get_client_credentials_token` call site (#1488; the first `SecretStr` in the backplane). The raw value still lands as a plain `str` inside `get_client_credentials_token` (httpx needs it for the form-post); that frame is covered by `configure_logging`'s `show_locals=False`. Supersedes the unimplementable RFC 8693 token-exchange of PR #1051. |
| `0021_add_audit_log_actor_sub` | `backend/alembic/versions/0021_add_audit_log_actor_sub.py` | G11.2-T2 (#816) migration. Adds the nullable `audit_log.actor_sub text` column + `audit_log_actor_sub_idx` b-tree index — soft-column discipline (no FK, no NOT NULL) mirroring `agent_session_id` (`0014`). Reversible round-trip (`downgrade` drops index then column). |
| `0001_create_audit_log` | `backend/alembic/versions/0001_create_audit_log.py` | First migration on the schema (Task #28). Creates the `audit_log` table plus `audit_log_occurred_at_idx` and `audit_log_operator_sub_idx`. PG gets `gen_random_uuid()` / `now()` / `'{}'::jsonb` server defaults; SQLite branches skip them and rely on the ORM Python-side defaults. Downgrade drops the table — the only revertible operation here because no production data exists yet; subsequent migrations land under the additive-only discipline enforced by Task #29's CI guard. |
| `0002_create_tenant_and_audit_tenant_id` | `backend/alembic/versions/0002_create_tenant_and_audit_tenant_id.py` | G0.1-T1 (Task #231) schema migration: creates the `tenant` table (id UUID PK, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL, created_at timestamptz) plus the `tenant_slug_idx` b-tree index, and adds the **nullable** `tenant_id uuid` column on `audit_log` plus the `audit_log_tenant_id_idx` b-tree index. Dialect-portable: PG gets `gen_random_uuid()` / `now()` server defaults on `tenant.{id,created_at}`; SQLite leaves them to the ORM. **No FK from `audit_log.tenant_id` to `tenant.id` in v0.2** — the soft column shape keeps the migration reversible without cascade choices and lets v0.2.next ship the backfill + NOT NULL + REFERENCES tightening as one coordinated change. `downgrade()` reverses everything in symmetric order (drop indexes → drop column → drop tenant table); the destructive ops are confined to `downgrade()` and the CI guard (`scripts/ci/check_migration_compat.py`) only inspects `upgrade()` so the discipline holds. |
| `0003_create_documents_with_pgvector` | `backend/alembic/versions/0003_create_documents_with_pgvector.py` | G0.4-T1 (Task #258) retrieval substrate. Enables the PostgreSQL `vector` extension (PG-only `CREATE EXTENSION IF NOT EXISTS vector`); creates the `documents` table — `id` UUID PK, `tenant_id` UUID NOT NULL with a real `REFERENCES tenant(id)` FK (unlike audit_log's soft column — `documents` is a brand-new table so the FK lands at create-time without backfill or cascade trade-offs), `source` / `source_id` / `kind` / `body` / `body_hash` text NOT NULL, `tokens` nullable int, `embedding` as `vector(384)` on PG / `Text` on SQLite (via `with_variant`), `metadata` JSONB on PG / JSON on SQLite, `created_at` / `updated_at` timestamptz. Installs four indexes: `documents_tenant_source_id_idx` unique composite (`tenant_id`, `source`, `source_id`) for upsert-by-natural-key, `documents_body_hash_idx` btree for change-detection short-circuit during refresh, plus **PG-only** `documents_body_fts_idx` GIN over `to_tsvector('english', body)` (BM25) and `documents_embedding_idx` IVFFlat with `vector_cosine_ops` and `WITH (lists = 100)` (cosine). The two PG-only indexes are emitted via raw `op.execute` (no clean Alembic API for expression-based GIN / IVFFlat operator-class + `WITH` parameters) and are deliberately **not** in `Document.__table_args__` so SQLite's `create_all` stays clean. The chassis Postgres image must ship the extension — `pgvector/pgvector:pg16` (or equivalent managed-PG offering: RDS, Cloud SQL, Azure DB) — so the testcontainers suites and the integration conftest pin that image; the v0.1 `postgres:16-alpine` image fails fast on the `CREATE EXTENSION` step (the deploy prerequisite surfaces at migration time, not first retrieval). Downgrade drops the table + its indexes; the `vector` extension is **deliberately left installed** (other tenants of the same PG cluster may share it, and `DROP EXTENSION CASCADE` would silently drop their vector columns). IVFFlat against an empty table produces non-useful centroids until backfill — T3/T4's runbook documents the `REINDEX INDEX documents_embedding_idx` step after the first batch. |
| `0006_add_audit_log_parent_audit_id` | `backend/alembic/versions/0006_add_audit_log_parent_audit_id.py` | G0.6-T7 (Task #398) audit-tree linkage. Adds `audit_log.parent_audit_id uuid NULL` + `audit_log_parent_audit_id_idx` b-tree index. Soft column (no FK to `audit_log.id` in v0.2 — self-referential FKs on append-only audit tables are painful to retrofit, so the v0.2.next tightening migration handles backfill + `ALTER TABLE ... ADD CONSTRAINT ... NOT VALID` + `VALIDATE CONSTRAINT` in one atomic change). Populated by the G0.6 dispatcher when a composite handler issues a recursive `dispatch_child(...)` call; top-level dispatches leave it NULL. Drives recursive-CTE traversal at audit-replay time (G8.1 / G8.2). |
| `0005_create_endpoint_descriptor` | `backend/alembic/versions/0005_create_endpoint_descriptor.py` | G0.6-T1 (Task #392) operation-substrate schema. Creates `operation_group` (per-product/version/impl-id grouping; carries the LLM-summarised `when_to_use` blurb the `list_operation_groups` meta-tool returns) and `endpoint_descriptor` (one row per operation the dispatcher can route — `source_kind` ∈ `ingested` / `typed` / `composite`, with `method`+`path` for ingested HTTP ops and `handler_ref` for typed/composite; `parameter_schema`/`response_schema` JSONB for validation; `safety_level` + `requires_approval` for the policy gate; `embedding vector(384)` on PG / `Text` on SQLite via `_PortableVector384` for hybrid retrieval). Bounded enums (`review_status` / `source_kind` / `safety_level`) enforced via CHECK constraints — same portable pattern `ck_targets_auth_model` uses. Uniqueness via **two partial unique indexes per table** split on `WHERE tenant_id IS NULL` (built-in / global rows) and `WHERE tenant_id IS NOT NULL` (tenant-scoped rows, with `tenant_id` in the key for cross-tenant isolation); a single composite `UNIQUE (tenant_id, ...)` would not catch duplicate built-in rows because SQL NULL != NULL. `endpoint_descriptor.group_id` carries `ON DELETE SET NULL` so deleting an `operation_group` leaves descriptors dispatchable but ungrouped. Lookup index `endpoint_descriptor_lookup_idx` btree on `(product, version, impl_id, group_id, is_enabled)` drives the group-scoped query the dispatcher / `search_operations` meta-tool issues. **PG-only** `endpoint_descriptor_bm25_idx` GIN over `to_tsvector('english', coalesce(summary, '') \|\| ' ' \|\| coalesce(description, ''))` and `endpoint_descriptor_embedding_idx` IVFFlat with `vector_cosine_ops` / `WITH (lists = 100)` — same dialect-guarded raw-SQL pattern migration `0003` uses. Downgrade drops both tables + every index in reverse order; the FK on `endpoint_descriptor.group_id` drops with the table so the `operation_group` table can be removed last. T1 ships **the empty schema**; population is T4 (`register_typed_operation()`) + G0.7 (spec ingestion) territory. |
| `0011_backfill_operation_group_when_to_use` | `backend/alembic/versions/0011_backfill_operation_group_when_to_use.py` | G0.9.1-T2 (Task #774, Signal #5 refined) data migration backfilling curated `when_to_use` strings onto pre-existing `operation_group` rows. PR #731 killed the auto-derive default at the Python boundary and PR #732 curated the per-group strings in source for the four typed connectors shipped at v0.3.1, but the first-write-wins contract on `_resolve_or_create_group` means existing rows in a live DB are never overwritten on connector re-registration — every v0.3.0-era deployment kept serving the kill-switched template (`Operations grouped under '<key>' for <product> <impl>.`) on `list_operation_groups`. This migration closes the gap: one UPDATE per natural-key tuple `(product, version, impl_id, group_key)` over `tenant_id IS NULL` rows whose `when_to_use` still matches the template prefix (`LIKE 'Operations grouped under%'`); operator-edited rows (via `meho_connector_edit_group`) and tenant-scoped rows are left untouched by the predicate. Covers the 22 built-in groups across bind9 (`identity` / `zone` / `record` / `config`), kubernetes (`cluster` / `inventory` / `workload` / `network` / `config` / `events` / `logs`), vault (`kv` / `auth` / `sys`), vmware-rest (`cluster` / `events` / `performance` / `storage` / `networking` / `vm` / `host`), plus the harbor `robot` group whose placeholder PR #732 missed. Curated strings are inlined verbatim in the migration (self-contained discipline — migrations cannot import connector modules without coupling history-replay to the modules' current API). `downgrade()` is a documented no-op: reconstructing the template per row carries no operator value and would require remembering each row's pre-upgrade value. Idempotent: re-running is a no-op because the `LIKE 'Operations grouped under%'` predicate no longer matches after the first pass. Test coverage: `backend/tests/migrations/test_migration_0011_backfill_when_to_use.py` exercises template-row → curated, operator-edit → preserved, tenant-scoped → preserved, unmapped natural key → preserved, and the second-run no-op. |
| `meho_backplane.db.migrate.main` | `backend/src/meho_backplane/db/migrate.py` | Migration entrypoint (Task #29): the Helm pre-install / pre-upgrade Job, or the backplane's `migrate` init container with the built-in PostgreSQL (#5233). Waits for the database, takes the advisory lock `MIGRATION_LOCK_KEY`, skips a database ahead of its head, then calls `alembic.command.upgrade(cfg, "head")` on that connection against the `alembic_config()` resolved by `db/migrations.py`. Returns 0 on success / 1 on failure with `migration_failed: <ExcClass>: <msg>` on stderr. No CLI flags by design — schema target is always `head`, and forward-only is enforced by not exposing `downgrade`. |
| `check_migration_compat` | `scripts/ci/check_migration_compat.py` | CI guard (Task #29). Scans every `backend/alembic/versions/*.py` migration's `upgrade()` function for destructive patterns via a dual AST + regex detector; exit 0 on a clean tree, 1 on any violation. Honours an optional positional argument (a versions directory) so the test suite can point the guard at synthetic fixtures without monkeypatching module state. Workflow trigger is path-filtered to `backend/alembic/versions/**` plus the script itself. |
| `backend/alembic.ini` + `backend/alembic/env.py` + `backend/alembic/script.py.mako` | repo paths | Alembic configuration (Task #27). `env.py` follows the upstream async cookbook: `async_engine_from_config` + `connection.run_sync(do_run_migrations)`. URL is sourced from `DATABASE_URL` so the migration runner and the running backplane share one knob. `versions/` ships empty; first migration lands in T28. |
| `Operator` | `src/meho_backplane/auth/operator.py` | Frozen pydantic v2 model carrying validated claims (`sub`, `name`, `email`, `raw_jwt`, `tenant_id: UUID`, `tenant_role: TenantRole`, `principal_kind: PrincipalKind`, `capabilities: frozenset[str]`, `platform_admin: bool`, `runner_id: UUID | None`, `tenants: tuple[TenantMembership, ...]`). Returned by `verify_jwt`; consumed by every authenticated route from G2.2-T3 onward. `raw_jwt` is preserved verbatim for G2.2-T2's Vault forward-auth. `tenant_id` / `tenant_role` (G0.1-T2) are required — the model can no longer be constructed without them, so any future regression that drops the claim extraction surfaces as a pydantic `ValidationError` rather than a silent anonymous request. `capabilities` (G4.5-T1 #1519) is the tenant's provisioned capability-key set, lifted from the `JWT_CAPABILITIES_CLAIM_NAME` claim (default `capabilities`); it drives the MCP capability gate (`ToolDefinition.required_capability`) and defaults to the empty set (fail-closed) so pre-G4.5 tokens see no capability-gated tools. Being a `frozenset` keeps the frozen model immutable and the gate membership test O(1). `platform_admin` (#1638) is the cross-tenant capability flag (default `False`, fail-closed); it derives from the boolean claim named by `JWT_PLATFORM_ADMIN_CLAIM_NAME` and, when the optional `JWT_PLATFORM_ADMIN_ROLE_NAME` setting is set, is OR-granted by an exact-match realm role under `realm_access.roles` (both sources fail-closed; see `jwt._extract_platform_admin`). It counts for a person only: a machine login (agent, service, runner) never gets it, whatever its token says, and keeps the rights of its own role in its own tenant. `runner_id` (Initiative #2415 #2502) is the satellite-runner principal's row UUID, lifted from `JWT_RUNNER_ID_CLAIM_NAME` (default `runner_id`) and defaulting to `None` for every non-runner token; a `principal_kind=runner` token that carries no `runner_id` is rejected 401 `missing_runner_id_claim` (fail-closed kind/claim pairing in `_operator_from_claims`). `tenants` (#5236) lists every tenant the person is in, read by `jwt._extract_tenants` from the `JWT_TENANTS_CLAIM_NAME` claim (default `meho_tenants`). Each entry is `<tenant-uuid>:<tenant>:<RoleGroup>` and becomes a frozen `TenantMembership(tenant_id, name, group)`; `group` is a `RoleGroup` (`Readers` / `Operators` / `SA-Operators` / `Admins` / `Approvers`). `group_grant(group)` in `auth/operator.py` is the one table from group kind to role, `approver` and `self_approval`, the same as `docs/decisions/login-role-groups.md`. A bad entry is left out and logged (`malformed_tenant_entry`); a claim that is not a list gives `()` and logs `malformed_tenants_claim`. No claim gives `()`, and a machine login (agent, service, runner) always gets `()`. When `tenants` is not empty, `tenant_id` / `tenant_role` / `approver` / `self_approver` hold the current tenant's values, picked per request by `auth/current_tenant.py` (#5239); `tenant_chosen` is `False` only for a status answer without a chosen tenant, and `role_from_platform_admin` marks a platform admin acting as `tenant_admin` in a tenant without a role group (design: `docs/decisions/2026-10-28-several-tenants-per-person.md`). `self_approver` says the login group of the current tenant gives self-approval; no default group does (MEHO reads SA-Operators as Operators). `jwt._extract_self_approver` reads it: with a `meho_tenants` claim, from the one entry for the current `tenant_id` (`group_grant(...).self_approval`; an entry of another tenant never counts, a bad list gives `False` in every tenant and sets `tenants_claim_malformed`); without that claim, `False` (the `groups` claim does not set it). When the request names another tenant of the list, `current_tenant.with_membership` reads it again from that tenant's entry; a platform admin in a tenant without a role group never gets it. Off by default, and a machine login (agent, service, runner) never gets it. The approval checks ask the property `Operator.may_self_approve`, which also refuses every machine kind and a status answer without a chosen tenant. |
| `TenantRole` | `src/meho_backplane/auth/operator.py` | `StrEnum` (stdlib 3.11+) with exactly three values in v0.2: `tenant_admin` / `operator` / `read_only`. Closed-set so the RBAC primitive (Task #234, `require_role`) can match exhaustively. Widening is a v0.2.next decision; a regression test in `test_auth_jwt.py` pins the spelling so accidental additions surface in CI. |
| `PrincipalKind` | `src/meho_backplane/auth/operator.py` | G11.2-T1 (#815) discriminator `StrEnum` added to `Operator` distinguishing what authenticated a request. Four values: `user` (human via device-code flow — default when no `principal_kind` claim is present, so all pre-G11.2 tokens are unaffected), `service` (non-interactive service-account client-credentials flow that is not a MEHO-managed agent), `agent` (Keycloak client registered by `meho agent-principal register`; token carries `principal_kind=agent`), and `runner` (Initiative #2415 #2502 — a satellite runner's read-only service principal registered by `meho runner-principal register`; token carries `principal_kind=runner` + a `runner_id` claim). The claim name is settings-controlled via `JWT_PRINCIPAL_KIND_CLAIM_NAME` (default `principal_kind`). `_extract_principal_kind` in `auth/jwt.py` grace-falls-back only for an **absent** claim (→ `USER`, the pre-G11.2 legacy contract); a present-but-unrecognised value fails closed with a 401 (`unknown_principal_kind`, structured-log warning first), mirroring the unknown-`tenant_role` handling — the discriminator drives agent-vs-human authorization, so an out-of-enum value is rejected rather than coerced to the human default. G11.2-T2 / T3 branch on this discriminator to enforce per-principal permission models and the resource-server delegation context (#816). A `runner`-kind token is caged: `verify_jwt_and_bind` fail-closed 403s it on every authenticated REST route outside `RUNNER_ALLOWED_PATH_PREFIXES` (`/api/v1/gateway/`, `/api/v1/checks/`) and the MCP surface (`verify_mcp_jwt_and_bind`) rejects it outright — both with `runner_scope_violation`; the fine-grained per-runner binding lives in `auth/runner_guard.py` (`require_runner` + `assert_runner_scope`). |
| `verify_jwt` | `src/meho_backplane/auth/jwt.py` | FastAPI dependency: parses `Authorization: Bearer ...`, fetches/caches Keycloak's JWKS, validates signature + `iss` + `aud` + `exp` + `sub` (all four essential; `sub` REQUIRED per RFC 9068 §2.2.1), refreshes JWKS on a kid miss, The `iss` check accepts the configured `KEYCLOAK_ISSUER_URL` with or without a trailing slash (#4273): Keycloak publishes its issuer without one, authentik always with one, and OIDC Discovery §4.3 makes `iss` identical to the published form, so a single exact value could only ever serve one of the two. Any other issuer still fails `invalid_issuer`; the slash is stripped only where the code builds the discovery URL. The `/.well-known/oauth-protected-resource` and `/api/v1/auth-config` routes return the issuer exactly as configured for the same reason (RFC 8414 §3.3 byte-for-byte comparison on the client side). extracts `tenant_id` (UUID) and `tenant_role` (`TenantRole`) under the settings-controlled claim names, and returns an `Operator`. Every failure mode surfaces a structured 401. **Decode-stage** failures dispatch through `_classify_decode_error` into specific codes — `invalid_audience` / `invalid_issuer` / `missing_sub` / `token_expired` / `signature_verification_failed` / `token_not_yet_valid` / `invalid_claim` / `missing_claim` / `malformed_jws` — each paired with a structlog event carrying the diagnostic value (expected audience, expected issuer, claim name, authlib `DecodeError` description); the 401 body carries only the code, never the expected value, mirroring the existing `malformed_tenant_claim` body-vs-log split (RFC 6750 §3.1 — public response is machine-readable error code only). The residual `invalid_token` covers only the small set of failures that aren't `DecodeError` (`alg: none` via `UnsupportedAlgorithmError`, future `JoseError` subclasses, post-refresh kid miss). **Post-decode** tenant-claim failures keep their existing four codes (`missing_tenant_claim` / `missing_tenant_role_claim` / `malformed_tenant_claim` / `unknown_tenant_role`) with the same body-vs-log split. `missing_tenant_claim` adds an explanation after the code (`missing_tenant_claim: this login has no tenant. …`, #3872), like `multiple_role_groups`: it names the usual cause (no role group) and links the tenant guide, so match it by prefix. The decode-stage promotion was G0.9.1-T12 / #797 (consumer Addendum II Ask #1 — walls #2 + #3); `malformed_jws` was G0.13-T1 / #1131 (v0.6.0 dogfood signal — the consumer's `Bearer not-a-real-jwt` probe still surfaced bare `invalid_token` because `DecodeError` was the unclassified residual); the tenant-claim codes are G0.1-T2 / #232. |
| `keycloak_readiness_probe` | `src/meho_backplane/auth/jwt.py` | Synchronous probe registered with the readiness registry at app lifespan startup. Hits `{issuer}/.well-known/openid-configuration` then `jwks_uri`; failure detail surfaces only the exception class name to avoid leaking issuer URLs into 503 payloads. |
| JWKS cache | `src/meho_backplane/auth/jwt.py` (`_jwks_cache`, `_jwks_fetched_at`, `_jwks_lock`, `_last_forced_refresh_at`, `_negative_kids`) | Module-level dict + monotonic-fetched timestamp + asyncio lock. TTL-bounded (default 5 min) and kid-rotation refreshed on a kid miss. The forced re-fetch is **bounded across requests** (S22 / #310): authlib resolves `kid`→key *before* signature verification, so a well-formed but unsigned bearer token carrying a random `kid` reaches the refresh path — unbounded, a stream of them would force one Keycloak discovery+JWKS round-trip *per request*. Two guards gate the `force_refresh=True` call in `_decode_with_kid_rotation`: a cooldown (`_FORCE_REFRESH_COOLDOWN_SECONDS`, refuses a second live refresh within the window, timed from the last *permitted forced refresh* — not from an ordinary cache-fill, so the bounded single-retry and genuine-rotation contracts hold) reserved under `_jwks_lock` so concurrent misses reserve at most one slot, plus a size- and TTL-bounded negative-`kid` cache (`_negative_kids`, keyed on the JWS header `kid` peeked without verification via `_peek_kid`; a `kid` confirmed absent after a forced refresh is remembered so a slow replay is short-circuited past the cooldown, and entries expire after `_NEGATIVE_KID_TTL_SECONDS` so a `kid` Keycloak later publishes recovers within the JWKS staleness envelope). Net: a burst of unknown-`kid` tokens forces at most one round-trip per window, while a genuine rotation still refreshes once and authenticates. Both the chassis (`verify_jwt`) and MCP (`verify_mcp_jwt`) chains inherit the bound through the shared `_decode_with_kid_rotation`. Single-worker design; v0.2 may move to Redis when multi-worker uvicorn is needed. |
| `vault_client_for_operator` | `src/meho_backplane/auth/vault.py` | Async context manager: builds an `hvac.Client` from settings, performs `client.auth.jwt.jwt_login(role, jwt, path)` against the configured mount path, yields the authenticated client, and revokes the issued token on exit (best-effort). Every blocking hvac call runs through `asyncio.to_thread` because hvac is `requests`-based and FastAPI does not auto-offload sync I/O inside `async def` callables. Per-request login by design (v0.1); v0.2 may add a per-operator cache. |
| `vault_readiness_probe` | `src/meho_backplane/auth/vault.py` | Readiness probe registered at app lifespan startup. Delegates to `VaultConnector().probe(VaultTarget())` (T5 G0.2-T5 refactor; lazy import avoids circular dependency). Returns `ProbeResult(name="vault", ok=..., detail=connector_probe.reason)`. Flips `/ready` red when `/sys/health` is unreachable, sealed, or uninitialized. |
| `VaultClientError` / `VaultUnreachableError` / `VaultRoleDeniedError` | `src/meho_backplane/auth/vault.py` | Backplane-side exception hierarchy. Callers catch `VaultClientError` for a single error response shape, or one of the subclasses to map to specific HTTP statuses. The hierarchy lets consumers avoid importing `hvac` directly. |
| `Connector` (ABC) | `src/meho_backplane/connectors/base.py` | Abstract base for every MEHO connector. Two abstract async methods: `fingerprint(target) -> FingerprintResult` and `probe(target) -> ProbeResult`. `execute(target, op_id, params) -> OperationResult` has a default that refuses a direct call: the dispatcher runs registered operations, never `execute`. Subclasses set `product` (e.g. `"vsphere"`, `"vault"`, `"bind9"`); the G0.6-T3 (#394) registry v2 metadata adds four backward-compatible class attrs that defaulted-subclasses inherit unchanged: `version: str = ""`, `impl_id: str = ""`, `supported_version_range: str \| None = None` (PEP 440-style, e.g. `">=8.5,<10.0"`), `priority: int = 0` (resolver tie-break — higher wins). Defaults preserve v1 single-product registry behaviour so shipped `VaultConnector` / `KubernetesConnector` keep working without modification; G3.x reframe Initiatives override these as connectors gain version/impl discrimination. G0.6-T4 (#395) `register_typed_operation()` populates per-op metadata on top of the class-level advertisements. The `Target` type annotation is a forward reference — resolved in G0.3 when the Target model lands. |
| `Connector.summary` | `src/meho_backplane/connectors/base.py` | Optional class attribute (`str \| None`, default `None`): one plain sentence on what the connector does. `backend/scripts/generate_reference_docs.py` prints it in the "What it does" column of `docs-site/reference/connectors.md`, and leaves the cell empty when it is unset. The same page has a second table for evoila's enterprise pack. Its rows come from the fixed list `_ENTERPRISE_PACK` in the script, not from the registry: change that list by hand when the pack gains or loses a connector. |
| `VaultConnector` / `VaultTarget` | `src/meho_backplane/connectors/vault/connector.py` | G0.2-T5 reference implementation (#244). `product="vault"`. `fingerprint` calls `_build_client` + `_to_thread_read_health` and returns `FingerprintResult(vendor="hashicorp", product="vault", version=..., extras={cluster_id, sealed, standby, ...})`. `probe` calls the same unauthenticated health endpoint and classifies the response via `_classify_health_response`. `execute` dispatches `vault.kv.read` (and future ops) via `OP_MAP`. Auth model: `shared_service_account` — every operator's JWT is forwarded to Vault's JWT/OIDC auth method via `vault_client_for_operator`. `VaultTarget` is a pre-G0.3 stand-in (only `raw_jwt: str \| None`); replace with the G0.3 `Target` model when #224 lands. |
| `OP_MAP` / `vault_kv_read` | `src/meho_backplane/connectors/vault/ops.py` | Vault op-map for G0.2-T5. `vault.kv.read` reads a KV v2 secret via OIDC-forwarded JWT; returns `OperationResult(status="ok", result=<data dict>, extras={"version": N})` on success. Login failures (`VaultClientError`) return `extras["phase"]="login"`; read failures return `extras["phase"]="read"`. Future ops (`vault.kv.write`, `vault.kv.list`, `vault.policy.read`, `vault.transit.encrypt`) are out of scope for T5. |
| `connectors/vault` package registration | `src/meho_backplane/connectors/vault/__init__.py` | Auto-registers `VaultConnector` under `"vault"` in the connector registry when the package is imported. `_eager_import_connectors` at lifespan startup triggers this via `importlib.import_module`. |
| `tests/test_connectors_vault.py` | `backend/tests/test_connectors_vault.py` | G0.2-T5 (#244) unit suite. Covers registry registration, fingerprint shape from `/v1/sys/health`, probe ok/sealed/uninitialized/standby/unreachable, `execute` happy path (`vault.kv.read`), unknown op-id, missing/non-string path param, login-phase errors (`VaultUnreachableError` / `VaultRoleDeniedError`), read-phase errors, and malformed hvac payload (`KeyError` → read-phase error). All 19 tests use `monkeypatch.setattr(vault_module, "_build_client", ...)` as the single seam — no real HTTP, no Vault container. |
| `register_connector` / `get_connector` / `all_connectors` | `src/meho_backplane/connectors/registry.py` | Module-level connector registry (G0.2-T2). `register_connector(product, cls)` maps a product slug (e.g. `"vsphere"`) to a `Connector` subclass; duplicate registration raises `RuntimeError` (programming bug — fail fast at deploy). `get_connector(product)` returns the registered class or `None`. `all_connectors()` returns a snapshot dict for diagnostics. Each successful registration emits a `connector_registered` structlog line with `product` and `cls` fields. All three are re-exported from `meho_backplane.connectors` (package root). G0.6-T2 (#393) bridges to v2: every v1 registration now also writes `(product, "", "")` into the v2 table and emits a `connector_registered_v1_compat` deprecation log line pointing at `register_connector_v2`. |
| `register_connector_v2` / `all_connectors_v2` / `list_connector_impls` | `src/meho_backplane/connectors/registry.py` | G0.6-T2 (#393) v2 registry keyed on `(product, version, impl_id)` so multiple implementations per product can coexist (e.g. `vmware-pyvmomi-7.0` + `vmware-rest-9.0`). `register_connector_v2(*, product, version, impl_id, cls)` is keyword-only — three positional strings invite ordering bugs. Duplicate three-tuple raises `RuntimeError`. `all_connectors_v2()` returns the full snapshot (including v1 entries as `(product, "", "")`); `list_connector_impls()` returns the sorted key list for diagnostics. v2-only entries are invisible to v1 `get_connector` (which keys on product alone); they're only resolvable via `resolve_connector`. |
| `resolve_connector` / `NoMatchingConnector` / `AmbiguousConnectorResolution` | `src/meho_backplane/connectors/resolver.py` | Target → connector class resolver. Reads `target.product`, `target.fingerprint.version`, and `target.preferred_impl_id` (read via `getattr`). Filters the v2 registry on product + `supported_version_range` membership (via `packaging.specifiers.SpecifierSet`), then runs the tie-break ladder: (1) most-specific-version-match — bounded ranges beat half-bounded beat unbounded; among bounded, smaller `(upper - lower)` span wins; (2) operator/tenant preference — `target.preferred_impl_id` selects when specificity ties; (3) class `priority` — higher wins as final tie-break. A wildcard row of a class with `strict_version_range` does not match a known version outside its range (a probe passes `for_probe=True` and skips that check). A class with `fingerprint_products` matches only a target whose probed product is in that set. Zero candidates → `NoMatchingConnector(LookupError)`, whose message names the ranges the product's connectors declare; ≥2 after the full ladder → `AmbiguousConnectorResolution(LookupError)` with a sorted `candidates: list[tuple[str, str, str]]` for diagnostics. Both are `LookupError` subclasses so broad `except LookupError` patterns keep working. Emits a `connector_resolved` structlog line with `tie_break=<reason>` on success. See [docs/architecture/connector-resolution.md](../architecture/connector-resolution.md) for the diagrammed ladder + three worked examples. |
| `_eager_import_connectors` | `src/meho_backplane/connectors/registry.py` | Called from the app lifespan at startup. Uses `pkgutil.iter_modules` to discover every subpackage under `meho_backplane.connectors/`, then `importlib.import_module` to import each one. Import side-effects (`register_connector(...)` at module top-level in each product's `__init__.py`) populate the registry before the first request arrives. No-ops gracefully when no connector subpackages are present (current state until G0.2-T5+). |
| `AuthModel` (StrEnum) | `src/meho_backplane/connectors/schemas.py` | Per-target identity model: `IMPERSONATION` / `SHARED_SERVICE_ACCOUNT` / `PER_USER`. String values are the canonical v0.1-spec identifiers (`"impersonation"`, `"shared_service_account"`, `"per_user"`). Stored on the Target model (G0.3); per-product defaults; per-target override. |
| `FingerprintResult` / `ProbeResult` / `OperationResult` / `ResultHandle` | `src/meho_backplane/connectors/schemas.py` | Frozen pydantic v2 result models for the three connector operations plus the JSONFlux result-handle. `FingerprintResult` carries the full product identity shape (vendor / product / version / build / edition / reachable / probed_at / probe_method / extras). `ProbeResult` is the lightweight reachability + auth-challenge verdict (ok / reason / latency_ms / probed_at). `OperationResult` carries the typed op result as raw JSON dict or list (`result` field) plus status / op_id / error / duration_ms / extras, **and** an optional `handle: ResultHandle \| None = None` field — set by the default JSONFlux-aware reducer (`JsonFluxReducer`, G0.6.1 #750) when the response is large enough to materialize out-of-band; small / scalar payloads leave it `None`. `ResultHandle` (G0.6-T6, #397) is the addressable reference to a spilled payload: `handle_id` (UUID), `summary_md` (reduced markdown summary), `schema_` (JSON Schema 2020-12 of the underlying payload — trailing underscore avoids collision with Pydantic's deprecated `BaseModel.schema()`), `total_rows` (optional row count), `sample_rows` (optional first-N preview), `ttl_seconds` (handle lifetime in the backing store). The model lives here rather than in `operations/reducer.py` so `OperationResult` can carry it as a first-class field without an `operations → connectors → operations` import cycle; `operations.reducer` re-exports `ResultHandle` for the documented public path. All four are importable from `meho_backplane.connectors` (package root). Note: `connectors.ProbeResult` is distinct from `health.ProbeResult` (the readiness-probe dataclass). |
| `Target` / `TargetSummary` / `TargetCreate` / `TargetUpdate` | `src/meho_backplane/targets/schemas.py` | Pydantic v2 schemas for the G0.3 targets surface (Task #253). `Target` is the full read shape (all columns, frozen). `TargetSummary` is the short list shape (id / name / aliases / product / host, frozen). `TargetCreate` is the POST body with field validation (`name` min_length=1, `port` ge=1 le=65535). `TargetUpdate` is the PATCH body — all fields optional; `name` and `product` are absent (rename = delete + create). `AuthModel` is re-exported from `meho_backplane.connectors.schemas` so consumers can import it from either location. All four schemas importable from the package root (`meho_backplane.targets`). |
| `resolve_target` / `TargetNotFoundError` / `AmbiguousTargetError` | `src/meho_backplane/targets/resolver.py` | Universal `query → Target ORM row` resolver (Task #253, extended G0.3-T4 #255). Algorithm: (1) exact name match `WHERE tenant_id = ? AND name = ?`; (2) element-equality alias match (`query = ANY(aliases)` on PG, Python-side `in` on SQLite); (3) prefix-ILIKE near-miss (up to 5, name + aliases on PG, name-only on SQLite) → `TargetNotFoundError`. `AmbiguousTargetError` (HTTP 409) fires when multiple rows match the alias step. T4 refactored to a single exit point: on every successful return `structlog.contextvars.bind_contextvars(target_id=str(target.id))` is called + a `target_resolved` log line emitted. `AuditMiddleware` reads this contextvar to populate `audit_log.target_id`. Both error classes extend `HTTPException` for clean FastAPI propagation; CLI verbs catch them and render human-readable suggestions. |
| `HttpConnector` | `src/meho_backplane/connectors/adapters/http.py` | Abstract HTTP-API connector base (G0.2-T3). Every HTTP-based vendor connector (vSphere, NSX, Harbor, Hetzner Robot, etc.) inherits this and overrides `auth_headers(target, operator) -> dict[str, str]` plus the three ABC methods. The auth surface threads the full frozen `Operator` (G3.9-T1, not just `operator.raw_jwt`) from `dispatch_ingested` through `_request_json` / `_post_json` / `mount_op_path` to `auth_headers`, so a connector's credential loader can read its per-target secret under the operator's identity (`vault_client_for_operator`). Operator-less probe paths (`fingerprint` / `probe`) synthesise a system operator via `connectors/_shared/system_operator.py`. Provides: (1) per-target `httpx.AsyncClient` pooling — one client per `_client_cache_key(target)` (`target_cache_key(target)` = `(tenant_id, id)` plus `extra_cache_dimensions(target)` = `(verify_tls, ca_pin_digest, base_url)`), not per `target.name`, so a client is never reused across tenants, across a TLS-trust change, or across a base-URL change — a PATCH to `extras.scheme` / `host` / `port` rotates the pool entry because `base_url` is baked into the client at construction, and the `_base_url` read is polymorphic so a subclass override (Prometheus/Loki plain-HTTP) rotates the key too; created lazily, reused across all ops, closed via `aclose()`; (2) retry policy — 3 retries on idempotent verbs (GET, HEAD, OPTIONS) with exponential backoff (0.5 s → 1 s → 2 s) via `tenacity`; 4xx responses are not retried, 5xx + connection errors are; (3) cert-bundle passthrough — `httpx` honours `SSL_CERT_FILE` natively so no custom cert logic is needed; (4) `_get_json()` / `_post_json()` helpers — `_get_json` routes through the retried `_request_json`; `_post_json` calls the client directly (no automatic retry for non-idempotent verbs); (5) **same-origin-only redirect following** — the pooled client is a `_SameOriginRedirectClient` (an `httpx.AsyncClient` built with `follow_redirects=False`) that re-implements a bounded redirect loop in `send()`: a benign **same-origin** `3xx` (the vendor trailing-slash `301` that vcsim's `/rest` mount and some appliances emit) is still followed so no vendor flow regresses, but a **cross-origin** `Location` is refused and the `3xx` is returned unfollowed — the request is never replayed off-origin, so neither NSX's `X-XSRF-TOKEN` header nor a login credential body is sent to a redirect target on another origin. The default `follow_redirects=True` would have forwarded them: `httpx` strips `Authorization` cross-origin but not vendor auth headers or a method-preserving `307`/`308` body. The refusal logs `connector_redirect_not_followed_cross_origin` with host names only and one fixed `reason` (`other host`, `other scheme`, `other port` or `unreadable address`). The address of a followed hop is the vendor's choice, so a transport error of that hop carries the first request (which keeps the method of the failed hop in `request.extensions["meho_failed_method"]` for the trace), and the answer carries the first address in `response.extensions["meho_first_request_url"]` for the trace span. The hop request carries the same mark in `request.extensions`, so the error span of a streamed body that fails after `send` returned names the first address too. A `Location` that httpx cannot read raises an error of the exact class httpx raised, whose text holds one fixed sentence. The error text of a refused 3xx, `extras.exception_message`, holds only host names (`docs/codebase/error-message-shape.md`). The redirect rule depends on the kind of request. A read (GET, HEAD, OPTIONS) and a named login follow a redirect on the same origin. The code names a login in one of two ways: it sends it inside `login_request()` (`connectors/_shared/login_mark.py`), or it sends it while the core asks the connector for its auth headers (`HttpConnector.__init_subclass__` wraps each connector's own `auth_headers`). No rule guesses a login from its path or address. Every other request gets the change rule when the client has it (`_SameOriginRedirectClient.change_rule`): at most two sends, and a second send only after a `307` or `308` to the same path (compared still percent-encoded, apart from a trailing slash or letter case) with the same query, never twice to the same address (the fragment and a user name do not count, because HTTP never sends them). Every other redirect after a change ends the call. `_build_http_client` sets `change_rule` from `HttpConnector.uses_change_rule()`: on for every connector that comes with MEHO, and for a connector package that declares `names_its_logins = True`. A package without that mark keeps the rule of a read for every request, and the dispatcher keeps its resend rule for it, so a login that the package sends outside `auth_headers` still follows a redirect on the same origin. The logins of MEHO's own connectors are named with `login_request()` (the shared `vcf_session_login`, a profiled connector's login, FreeIPA, Keycloak's admin token and its login check, phpIPAM, the Proxmox ticket); `tests/cross/test_connectors_direct_requests_named.py` walks every connector module and fails on a direct request that is not a read, outside a login block. A typed connector sends its own write through `_send_traced` (Argo CD and Proxmox `_write_json`, the Harbor robot delete, the Hetzner Robot form POST, Keycloak's `_write_admin`, both sends of Google Cloud's `_send_change_abs`). `_send_traced` reads the answer through `_read_capped_json_response`, so it has the same byte cap and one-coding rule as `_post_json`. The Hetzner Robot GET, the Proxmox ticket login and the phpIPAM login and fingerprint read under the same cap. The answer of a change that ends on a redirect MEHO did not follow depends on the switch `REDIRECT_ON_CHANGE_RESULT` (off by default). With the switch off, the answer is the generic `connector_error` answer for that status. With the switch on, the result says what the HTTP code means (`result_connector_redirect_on_change`): a `307` or `308` asks for the call at another address, a `303` directs MEHO to another resource and the operator checks whether the change ran, a `301` or `302` leaves it open; a `301`, `302` or `303` on an operation that may change the target also gets `execution_outcome`, `retry` and `remediation`. That answer is built from the status, the method and the host names of the two addresses, never from the redirect body; for an operation that sends a secret it leaves out the redirect address. With the switch on or off, the answer of a refused change redirect names each address only by its host name, in `error` and in `extras.exception_message`. A `307` or `308` with no `Location` gives the plain refusal of a redirect that MEHO does not follow, with the switch on or off, and asks for no approval, because there is no address to approve. In both modes the audit row of a `301`, `302` or `303` after such a change has `execution_outcome: uncertain` (`dispatcher._audit_error_and_return`), because the target may have run the change; a `307` or `308` gets no mark. A named login that ends on a redirect MEHO did not follow (to another origin, or without a `Location`) is never read as a login: with the switch on, the client raises `SessionLoginRedirectError` (a fixed sentence with only the HTTP status, kept also for an operation that sends a secret) before the login code reads the answer; with it off, the login code gives its own error for the status (phpIPAM refuses a `3xx` login answer without reading its body). The log line of a redirect that a change does not follow names the two host names only. A followed redirect stays on the last answer as `response.history`, so after "the login ended" MEHO does not send a change a third time. When MEHO sends an operation again after "the login ended", the repeat runs inside `change_sent_once_before()`, so the operation's own change request follows no redirect there; a fresh login in that repeat follows a redirect on the same origin. An operation that reads only the path it was given sends its requests inside `follow_no_redirect()`: a redirect answer comes back unfollowed, and MEHO closes it without reading its body (the caller gets the status and the `Location` only), so the call ends with the plain refusal of a redirect that MEHO does not follow (host names only) after exactly one request; a login inside the block keeps the normal rule. `proxmox.api.get`, `tempo.get` and `prometheus.get` use it; every other request keeps the rule above. Each request a connector client sends, also each request of a followed redirect, first passes the block check of the caller's login (the request hook `check_before_send`, which runs `raise_if_send_refused`), so a login blocked in between gets no second request. `_request_json`, `_post_json` and `_send_traced` put one trace entry for each request that was sent, with its own method; a login stays out of the trace. Each entry names the address MEHO asked for (the first request of the call), with the path mask on it, also the entry of a followed redirect and of the second send of a change. When a followed request fails with a network error, its error entry has the method of that request (a GET after an OPTIONS that got a `303`) and the address MEHO asked for. The entry of a followed redirect holds only the fixed sentence `REDIRECT_TEXT_WITHHELD` as its body, because the body of a redirect answer does not pass the connector's own masking (`trace_response_body`). Each trace entry keeps the scheme, host, port and path of its address; for an operation that sends a secret, each path segment that holds a value of a parameter of the call is replaced by a fixed mark (`flight_recorder/capture.py::_span_url`). For an ingested operation these are the segments where its path template puts a parameter, in any letter case; for a typed operation that fills its path from a template (`FilledPath`, such as Keycloak's `fill_path`), the segments it filled; for any other typed operation, the segments that hold a value of the call that the request body does not carry, in any letter case (see `docs/codebase/redaction.md`). The host and port are kept as sent (HTTPX's `netloc`). (6) **a stop does not cut the close of an answer** — the pooled client's `send` (so every request, also a direct `client.request(...)`) and `_read_capped_json_response` (whose stream is read and closed after `send` returns) run their work in their own task inside an anyio cancel scope (`_run_stop_safe`; a nested call adds no second task). httpcore closes an answer inside a shield that holds against anyio scopes but not against a plain `task.cancel()`, so the scope is needed. A stop on the caller cancels the scope, the close runs to its end, and then the caller gets `CancelledError`. A streamed answer of a direct `client.stream(...)` is closed later by the caller, so `send` wraps its stream (`_StopSafeCloseStream`): each body read and that close run in a protected task too (a failed body read, for example after a time limit, makes httpcore close the connection inside the read); when the stop reaches the caller just after the answer is ready, `send` closes the answer the caller never gets. Pinned by `tests/test_http_client_cancel_during_close.py`. Auth-bearer plumbing per `target.auth_model` is vendor-specific — `auth_headers()` raises `NotImplementedError` on the base; per-vendor overrides land in G3.1+ connectors. |
| `KubernetesConnector` / `product_from_git_version` | `src/meho_backplane/connectors/kubernetes/connector.py` | G3.2-T1 (#321) canary skeleton, refactored against the G0.6 substrate by #391 and realigned in the G3.2-T6 precursor (#326) to the single-impl `impl_id == product` shape Vault already uses. Subclasses `Connector` with the v2 triple `product="k8s"` / `version="1.x"` / `impl_id="k8s"` (the library name `kubernetes_asyncio` lives in the package layout + `pyproject.toml` dependency, not the registry triple). `fingerprint(target)` calls `VersionApi.get_code()` against a cached `ApiClient` and maps the returned `gitVersion` suffix to a distribution slug (`rke2` / `k3s` / `eks` / `gke` / `aks` / `vanilla`) via `product_from_git_version`. `probe(target)` is **kubeconfig-free**: TLS GET against `https://{host}:{port or 6443}/readyz` with `verify=False` (probe is reachability, not auth — 200 / 401 both count as ok; auth surfaces at op time). `about(target, params)` is the canary typed op registered against the G0.6 substrate — reuses `VersionApi.get_code()` and returns a flat dict with the cluster's product / gitVersion / platform / build_date. `register_operations()` classmethod walks `KUBERNETES_OPS` and upserts each row via `register_typed_operation()`; called from the lifespan after `_eager_import_connectors()`. `execute(target, op_id, params)` is the dispatcher shim — global `endpoint_descriptor` lookup, JSON Schema validation via the dispatcher's helpers, `import_handler` + bound-method rebind for the resolved handler, then `(target, params)` invoke. Unknown op_ids return the dispatcher's structured `unknown_op` envelope (`error_code=unknown_op`, `known_op_count=<int>`). Per-target `ApiClient` cache guarded by a single `asyncio.Lock`; `aclose()` closes every cached client and clears the cache (idempotent). |
| `KubernetesTargetLike` / `KubeconfigLoader` / `load_kubeconfig_from_vault` / `parse_kubeconfig_yaml` | `src/meho_backplane/connectors/kubernetes/kubeconfig.py` | Auth-flow plumbing for the Kubernetes connector. `KubernetesTargetLike` is a structural `Protocol` capturing the minimum target shape the connector reads — `name`, `host`, `port`, `secret_ref` — so it can land ahead of the concrete `Target` model (G0.3 / #224). `KubeconfigLoader` is the async callable type the connector takes as a constructor argument; tests inject a mock returning a pre-built dict, production injects a wrapper around `load_kubeconfig_from_vault`. The default `load_kubeconfig_from_vault` raises `NotImplementedError` until G0.3 lands + the operator-context Vault read path is wired (T2+); the error message names the missing dependency and the override point so the failure mode is self-documenting. `parse_kubeconfig_yaml` is the YAML-text → kubeconfig-dict helper; rejects non-mapping YAML (empty file, scalar) with `ValueError`. |
| `connectors/kubernetes` package registration | `src/meho_backplane/connectors/kubernetes/__init__.py` | Imports the public surface (`KubernetesConnector`, `product_from_git_version`, the kubeconfig types, `KUBERNETES_OPS` / `KubernetesOp`) and registers the connector against both the v1 (`register_connector("k8s", ...)`) and v2 (`register_connector_v2(product="k8s", version="1.x", impl_id="k8s", ...)`) registries. v1 stays for `get_connector("k8s")` callers (Kubernetes resolver tests, the `/api/v1/health` Vault federation probe shape); v2 is the dispatcher-facing entry. The deprecated v1 chassis route `POST /api/v1/connectors/{product}/{op_id}` was removed by G0.6-T11 (#412); the canonical dispatch surface is now `POST /api/v1/operations/call`. |
| `KUBERNETES_OPS` / `KubernetesOp` | `src/meho_backplane/connectors/kubernetes/ops.py` | Typed-op metadata table for the K8s connector. Each `KubernetesOp` dataclass row carries the kwargs `register_typed_operation()` consumes: `op_id`, `handler_attr` (the connector method name), summary / description / parameter_schema / response_schema, `group_key`, `tags`, `safety_level`, `requires_approval`, `llm_instructions`. v0.2 ships one entry: `k8s.about`. The full 13-op read surface (`k8s.pod.list`, `k8s.deployment.list`, etc.) lands in G3.2-T2..T5 (#320) against the same pattern. |
| `tests/test_connectors_k8s_auth.py` | `backend/tests/test_connectors_k8s_auth.py` | G3.2-T1 (#321) unit suite, updated for #391. Covers `product_from_git_version` across all six distro mappings, the fingerprint shape against a mocked `VersionApi.get_code()` response, probe ok/not-ok across HTTP 200 / 401 / 503 / transport-error, the default-port fallback when `target.port is None`, `execute` returning the dispatcher's structured `unknown_op` envelope (`error_code=unknown_op`, `known_op_count=<int>`) for an op_id with no descriptor row, `_get_api_client` caching (same target reuses, different targets get distinct clients, loader called once per target), `aclose` closing every cached client and being idempotent, and `parse_kubeconfig_yaml` rejecting non-mapping YAML. The `kubernetes_asyncio` and `httpx` modules are mocked via `unittest.mock.patch` on the import path inside the connector module so the gate runs without Docker. The default `load_kubeconfig_from_vault` is exercised once to lock its `NotImplementedError` contract until G0.3 / the live override lands. |
| `tests/test_connectors_k8s_dispatcher_shim.py` | `backend/tests/test_connectors_k8s_dispatcher_shim.py` | G0.6 refactor (#391) unit suite covering the dispatcher-shim contract: registry v2 class attrs, both-registry-layers package registration, `register_operations` upsert + idempotency (mocked embedding), and the four shim branches via the `k8s.about` op (`unknown_op` / `ok` happy path / `invalid_params` on schema fail / `connector_error` on handler raise). The embedding service is patched at the `typed_register.encode_endpoint_text` seam so the test never touches fastembed. |
| `tests/integration/test_connectors_k8s_k3d.py` | `backend/tests/integration/test_connectors_k8s_k3d.py` | G3.2-T1 (#321) live integration suite. Boots a `rancher/k3s` container (once for each tag in `MEHO_TEST_K3S_TAGS`: 1.32, 1.35, 1.37) via `testcontainers.k3s.K3SContainer` (image name env-overridable via `MEHO_TEST_K3S_IMAGE`), pulls the kubeconfig the container exposes, parses it via `parse_kubeconfig_yaml`, and exercises fingerprint / probe / `_get_api_client` caching against the running API server. Four tests: (1) fingerprint maps to `product="k3s"` with a populated `gitVersion`; (2) probe returns `ok=True` against the live `/readyz`; (3) probe against an unreachable host (port 1) returns `ok=False` with an informative reason; (4) second fingerprint call against the same target reuses the cached `ApiClient`. Skip path mirrors `tests/integration/conftest.py`: Docker socket missing → skip; k3s container start failure (no privileged, cgroup mismatch) → skip with the underlying exception class name. The integration job that runs this in CI ships with T6 of #320; today the test collects + skips on no-Docker sandboxes and runs to completion on Docker-having runners. |
| `api/v1/health.router` (`/api/v1/health`) | `src/meho_backplane/api/v1/health.py` | Authenticated federation-proof endpoint (Task #24, extended in Task #27 and T5 G0.2-T5). `GET` handler runs through `Depends(verify_jwt_and_bind)`, dispatches `vault.kv.read_hidden` through `dispatch` with `{"path": "meho/test/federation"}` (the read that returns the key names and the version, never a value; it is `safe`, so the proof runs at once), invokes `db_migration_probe()` to populate `db.migrated`, and returns `HealthResponse` (operator identity + vault status + db status). Vault unreachable / role denied / read failure / DB unreachable / revision diverged all surface as structured fields on a 200 response — never 5xx. |
| `require_role` | `src/meho_backplane/auth/rbac.py` | RBAC primitive (Task #234, G0.1-T4): function factory returning a FastAPI dependency that runs after `verify_jwt_and_bind` and rejects operators below a minimum `TenantRole` with HTTP 403 `insufficient_role` plus a structured `insufficient_role` log line carrying `operator_sub` / `actual_role` / `required_role`. Role ranking is **explicit** (a private `_ROLE_ORDER` tuple — `read_only` < `operator` < `tenant_admin`), not implicit in the StrEnum, so a future enum reorder cannot silently invert ranking. The minimum-role rank is resolved at factory call time so a typo or an enum widening that misses `_ROLE_ORDER` surfaces as an import-time `ValueError` rather than a per-request 500. Returns the validated `Operator` so handlers that need both the role gate and the operator instance can declare a single `Depends`. |
| `api/v1/rbac_test.router` (`/api/v1/rbac-test/*`) | `src/meho_backplane/api/v1/rbac_test.py` | End-to-end stub for `require_role` (Task #234): two GET endpoints (`/api/v1/rbac-test/admin` gated by `require_role(TENANT_ADMIN)`, `/api/v1/rbac-test/operator` gated by `require_role(OPERATOR)`). Mounted only when `Settings.enable_rbac_test_route` is `True` (env var `MEHO_ENABLE_RBAC_TEST_ROUTE=1`); production deploys leave the routes genuinely unmounted (404), CI flips the flag for the RBAC integration job. The flag is read at FastAPI app construction time — flipping it post-import has no effect; tests that need the routes build their own `FastAPI`. |
| `api/v1/targets.router` (7 routes under `/api/v1/targets`) | `src/meho_backplane/api/v1/targets.py` | CRUD surface for the G0.3 targets registry (Task #254). 7 routes, all tenant-scoped via `operator.tenant_id` from the JWT — cross-tenant reads are impossible by construction. `GET /api/v1/targets` lists targets as `list[TargetSummary]`, keyset-paginated (`?cursor=<last-name>`, `?limit=`, `?product=` filter); gated on `require_role(OPERATOR)`. `GET /api/v1/targets/{name}` resolves via `resolve_target` (alias-aware, near-miss 404 detail); same gate. `POST /api/v1/targets/{name}/probe` resolves the target then calls `get_connector(product).fingerprint(target)` (per the 2026-05-14 amendment to #224 / Task #477 — the probe verb returns the connector's `FingerprintResult`, persists `model_dump(mode='json')` to `targets.fingerprint`, and refreshes `updated_at` via `session.flush()` so the G0.6 resolver can read the cached value without re-probing); 501 when no connector registered (DB row untouched); connector raises propagate (outer `session.begin()` rolls back, DB row untouched — the column always reflects the *last successful* probe); same gate. `POST /api/v1/targets` creates a target (201 / 409 on duplicate name); gated on `require_role(TENANT_ADMIN)`. `PATCH /api/v1/targets/{name}` partially updates via `body.model_dump(exclude_unset=True)` and always refreshes `updated_at`; `name` and `product` are absent from `TargetUpdate` (rename = delete + create, per v0.2 decision); same admin gate. Routes that call `resolve_target` have `target_id` bound into contextvars at the resolver's single exit point (G0.3-T4 #255). `create_target` binds `target_id=str(t.id)` directly after adding the new row. `list_targets` does not call `resolve_target`, so `audit_log.target_id` is `NULL` for list requests — the slot is initialised to `None` by `verify_jwt_and_bind`. `model_dump(mode="json")` is used in `TargetNotFoundError` / `AmbiguousTargetError` so UUID fields in the `matches` list are JSON-safe strings when FastAPI serialises the 404/409 detail. |
| `list_operation_groups` / `search_operations` / `call_operation` / `describe_descriptor` (meta-tools) + `api/v1/operations.router` (7 routes) + `mcp/tools/operations` (4 MCP tools) | `src/meho_backplane/operations/meta_tools.py` (+ `_search.py`), `src/meho_backplane/api/v1/operations.py`, `src/meho_backplane/mcp/tools/operations.py` | G0.6-T8 (#399) operation meta-tool surface. Three async meta-tool handlers ship in `meta_tools.py`: `list_operation_groups(operator, {"connector_id"})` returns enabled `OperationGroup` rows for the connector's `(product, version, impl_id)` triple — tenant-scoped (this tenant's own rows when it has a row for the connector, otherwise the built-in NULL rows; `_lookup.visible_scope_clause`, #3870) — with an `operation_count` per group sourced from a single follow-up `SELECT group_id FROM endpoint_descriptor WHERE group_id IN (...) AND is_enabled` aggregated in Python (one SQL round-trip, group-by in-process for PG/SQLite portability). Unknown `connector_id` returns `{"groups": []}` rather than 404 — empty is operationally meaningful for the agent. `search_operations(operator, {connector_id, query, group?, limit?})` runs hybrid BM25 + cosine RRF over `endpoint_descriptor` via `_search.hybrid_search`: dialect-aware (PG path uses `ts_rank_cd(to_tsvector(...))` against the `endpoint_descriptor_bm25_idx` GIN expression index + an exact `embedding <=> CAST(:emb AS vector)` search over the rows of the connector, without the IVFFlat index; SQLite fallback ranks by substring-term count + Python-side cosine over each row's stored embedding), tenant boundary enforced by the same `visible_scope_clause` dispatch uses (#3870), optional `group` filter resolves to `operation_group.id` in that same visible scope and short-circuits to `{"hits": []}` on unknown key. RRF fusion math matches `retriever._rrf_fuse` (`1.0 / (RRF_K + rank)`, 1-based ranks, `RRF_K=60`, `CANDIDATE_LIMIT=50`); per-signal `bm25_score` / `cosine_score` surface in `OperationSearchHit` so operators can debug ranking quality, but only for a `tenant_admin` caller who sets `include_scores`; everyone else gets the slim hit, and an `op_id` argument returns one operation's call contract instead (#3668, see `mcp.md`). `limit` is clamped to `SEARCH_LIMIT_MAX = 50`. `call_operation(operator, {connector_id, op_id, target?, params})` resolves a partial `{"name": ...}` target descriptor via `targets.resolver.resolve_target` (alias-aware, tenant-scoped) then invokes `operations.dispatch` — the substrate's single entry point — and returns `OperationResult.model_dump(mode="json")` verbatim (structured-error envelope rides on a successful HTTP response; never raises). Missing `target.name` (sent as `{"target": {}}`) raises `ValueError` which the route layer surfaces as 400. `describe_descriptor(operator, descriptor_id)` returns the full `EndpointDescriptor` row joined to its `OperationGroup.group_key`, **omits `embedding`** (384-floats add wire bulk without operator value) but **includes `llm_instructions`** (the per-op agent prompt), tenant-gated (cross-tenant rows collapse to `None` → 404 so the route can't be used as an existence oracle). `api/v1/operations.router` (7 routes mounted at `/api/v1/operations`; `POST /result-query`, `POST /preview` and `GET /governed-subops` are covered elsewhere on this page and in `dispatch-request-preview.md`): `GET /groups` + `GET /search` + `POST /call` are gated on `require_role(OPERATOR)`; `GET /{descriptor_id}` is gated on `require_role(TENANT_ADMIN)` because `llm_instructions` is prompt material. `CallOperationBody` is the Pydantic v2 frozen request body for `POST /call`. `mcp/tools/operations.py` registers four MCP tools (`list_operation_groups`, `search_operations`, `call_operation`, `preview_operation`) against the G0.5 registry with full JSON-Schema 2020-12 `inputSchema` + `outputSchema` pairs (`additionalProperties: false` on every input), `required_role=OPERATOR`, and load-bearing agent-facing descriptions naming when to call + when NOT to call each tool (the nudge from `call_operation`'s description back to `search_operations` is the recipe scaffold the agent follows). MCP and REST handlers share the meta-tool functions verbatim — wire-shape parity across transports is the contract. `_search.py` carries the SQL + RRF math (kept separate so `meta_tools.py` stays under the code-quality 600-line block). |
| `api/v1/retrieve.router` (`POST /api/v1/retrieve`) | `src/meho_backplane/api/v1/retrieve.py` | Operator-facing diagnostic retrieval surface (G0.4-T5, Task #262). Wraps `meho_backplane.retrieval.retriever.retrieve` with a FastAPI route gated on `require_role(TenantRole.OPERATOR)` -- `read_only` JWTs get 403 + `insufficient_role` log event, `tenant_admin` passes the gate. Request body (`RetrieveRequest`, frozen pydantic v2) validates `query` (min_length=1, max_length=2000), optional `source` / `kind` (max_length=64), `limit` (1-50; matches `retriever.CANDIDATE_LIMIT`). Response (`RetrieveResponse`, frozen) carries `hits: list[RetrievalHit]` + `query_duration_ms` (wall-clock from entry to response build). Tenant-scoped by construction: the route passes `operator.tenant_id` (from the JWT) to `retrieve`; no API surface accepts a tenant id in the body. **Privacy contract**: the audit_log row's `payload` carries `{query_hash, source, kind, hit_count}` -- the SHA-256 hex digest of the raw query (via `_compute_query_hash`, matching the chassis's `compute_body_hash` discipline) + filter metadata + result count. The **raw query string is never persisted** in audit_log (per v0.2 sensitivity defaults / decision #3 in `docs/decisions/locked-decisions.md`). The route binds the four `audit_*` contextvars before calling `retrieve` so a handler exception still produces an audit row with partial enrichment. MCP resource `meho://retrieve/{query}` deferred to a v0.2.next G0.5 follow-up. |
| `api/v1/retrieve_usage.router` (`GET /api/v1/retrieve/usage`) + `retrieval/usage.py` | `src/meho_backplane/api/v1/retrieve_usage.py` + `src/meho_backplane/retrieval/usage.py` | Retrieval usage telemetry (G4.3-T5, Task #444). Since #3747 the route reads request usage events (`request_usage`), not `audit_log`; they are collected only when `REQUEST_USAGE_RETENTION_DAYS` is set, so the report is empty when that setting is off. The original design read `audit_log` rows attributable to the five retrieval-class MCP meta-tools (`search_knowledge` / `search_memory` / `search_operations` / `add_to_knowledge` / `add_to_memory`) and returns per-day, per-surface, per-tenant aggregates: `search_count`, `distinct_operators`, `action_conversion_pct` (the share of searches followed by any subsequent audit row from the same operator within `CONVERSION_WINDOW` = 5 min). Three surfaces: kb / memory / operations. Filtering is done via `audit_log.path` matching the MCP tool-call shape (`/mcp/tools/call/<tool>`) — cross-DB-portable without JSON-extraction, indexed by the existing btree on `path`. Successful rows only (`status_code = 200`) — 4xx/5xx attempts are not "daily use". The conversion correlation runs in Python over the two SQL passes (search rows + candidate-action rows in the extended window) — the v0.2 audit_log volume makes in-process correlation cheaper than dialect-specific window-function SQL. `parse_since` accepts `<N>d` / `<N>h` (relative) or ISO-8601 dates; naive datetimes are interpreted as UTC. `UsageReport` + `DailyUsageBucket` are frozen pydantic v2 models. **RBAC**: operator role minimum; the `tenant_filter` query param requires `tenant_admin` (operator + non-null `tenant_filter` → 403 `tenant_filter_requires_tenant_admin`). **Audit contract**: the route binds `audit_op_id="meho.retrieval.usage"` + `audit_op_class="audit_query"` contextvars; `AuditMiddleware` stores them as the op id and op class of the audit row (`_resolve_op_id_and_class_override` in `audit.py`), so the row records the `audit_query` class and the aggregate-only detail level (per decision #3 in `docs/decisions/locked-decisions.md`). The route publishes no Broadcast event. `audit_row_count` reflects `total_searches` (aggregate cardinality), not the raw audit_log scan count. The Go CLI verb `meho retrieval usage` lives in `cli/internal/cmd/retrieval/usage.go` and, since G0.12-T12 #1270, drives the generated `api.UsageEndpointApiV1RetrieveUsageGetWithResponse` typed method directly — `api.UsageReport` / `api.DailyUsageBucket` are consumed as-is from `client.gen.go`, no consumer-side struct copies. |
| `_AUDIT_PAYLOAD_PREFIX` / `_resolve_audit_payload` | `src/meho_backplane/audit.py` | Contextvar-driven `audit_log.payload` enrichment (G0.4-T5, Task #262). The audit middleware reads every structlog contextvar whose key starts with `_AUDIT_PAYLOAD_PREFIX` (`"audit_"`), strips the prefix, and merges non-None values into the JSON payload dict before constructing the `AuditLog` row. Routes opt in by `structlog.contextvars.bind_contextvars(audit_query_hash=..., audit_source=...)` inside the handler; the load-bearing namespace discipline (the `audit_` prefix) is what keeps route-specific binding from colliding with the middleware-managed `operator_sub` / `tenant_id` / `request_id` keys. Routes that bind nothing get the chassis-era empty-dict behaviour -- the enrichment is purely additive, no breaking change to existing audit rows. **Broadcast overrides** (G4.3-T5 #444): two reserved keys flowing through this mechanism (`audit_op_id` → `payload["op_id"]`, `audit_op_class` → `payload["op_class"]`) are read by `_resolve_op_id_and_class_override` (`audit.py`) as overrides for the op_id / op_class fields, so a route can be classed under a connector-shaped op_id (`meho.retrieval.usage`) + an explicit `audit_query` class instead of the HTTP-shape default + `classify_op` fallback. Required because `classify_op` would otherwise see only the HTTP-shape op_id (`http.get:/api/v1/retrieve/usage`) and classify it as `other` — which would broadcast the full request payload, defeating the audit-query aggregate-only discipline. The overrides are per-route opt-in; chassis-era surfaces that bind neither key still get the HTTP-shape + `classify_op` behaviour. |
| `retrieve` / `RetrievalHit` / `RRF_K` / `CANDIDATE_LIMIT` | `src/meho_backplane/retrieval/retriever.py` | Hybrid BM25 + cosine retrieval with Reciprocal Rank Fusion (G0.4-T4, Task #261). Shared read path G4 (`meho kb search`), G5 (`meho recall`), and future agent-grounding flows all consume. Two raw-SQL signals run against the indexed `documents` table: BM25 via `ts_rank_cd(to_tsvector('english', body), plainto_tsquery('english', :query))` filtered by `@@` (top 50 by score desc), cosine via `1 - (embedding <=> CAST(:emb AS vector))` (top 50 by distance asc). Each signal returns its top-`CANDIDATE_LIMIT` (50); the in-process `_rrf_fuse` merges by summing `1.0 / (RRF_K + rank)` (rank is 1-based) per document across signals and returns the top-`limit` by fused score. `RRF_K = 60` is the Microsoft 2009 paper default; `CANDIDATE_LIMIT = 50` matches the v0.2 corpus size assumption. The query is embedded once per call via `get_embedding_service().encode_one(query)` -- no per-query LRU in v0.2. Tenant scoping is mandatory (every SQL filters by `tenant_id`); optional `source` / `kind` filters narrow within a tenant via the `CAST(:source AS text) IS NULL OR source = :source` pattern. `RetrievalHit` is a frozen pydantic v2 model carrying `document_id`, `tenant_id`, `source`, `source_id`, `kind`, `body`, `doc_metadata`, plus `fused_score` and per-signal `bm25_score` / `cosine_score` / `bm25_rank` / `cosine_rank` (None when the document didn't appear in that signal's top-50) -- the API surface (T5 #262) returns these unchanged. Empty corpus / no-match query → `[]`, not an error. PG-real coverage (SQL bindings + tenant boundary + filters) lives in T6's `tests/integration/test_retrieval_e2e.py` because the operators have no SQLite analogue. |
| `MemoryService` / `MemoryRbacResolver` / `MemoryScope` / `PermissionDeniedError` | `src/meho_backplane/memory/{__init__.py,service.py,rbac.py,schemas.py}` | Server-side memory layer (G5.1-T1, Task #421). Tenant-scoped wrapper over the G0.4 `documents` table for the five `MemoryScope` values (`user` / `user-tenant` / `user-target` / `tenant` / `target`) from consumer-needs.md §G5 L137-141. Each scope maps to a `documents.kind` of `memory-<scope>`; `documents.source_id` encodes scope-disambiguating context (`user:<user_sub>:<slug>` / `user-tenant:<user_sub>:<slug>` / `user-target:<user_sub>:<target_name>:<slug>` / `tenant:<slug>` / `target:<target_name>:<slug>`) so different scopes never collide on the same slug under the natural-key uniqueness in migration `0003`. `MemoryService.remember/recall/list_memories/forget/search_memories` wrap `index_document` (writes) and `retrieve` (search); the in-process `list_memories` candidate pull uses `kind IN (visible_kinds)` + `order_by updated_at desc` then post-filters in Python for `user_sub` / `slug_pattern` / `tag` / `expires_at` (v0.2 corpora are small per consumer-needs.md L131; SQL-side promotion is the v0.2.next escape hatch). `MemoryRbacResolver` is a stateless matrix: writes for `user-*` scopes allow any non-`read_only` operator (target scopes additionally require `target_name`), `TENANT` requires `tenant_admin`, `TARGET` allows any operator-in-tenant (G0.3 #224's `resolve_target` will tighten the per-target ACL later — call sites are already shaped to consume it). Reads for `user-*` scopes require `operator.sub == stored.user_sub`; `TENANT` / `TARGET` reads are open to every role in the tenant (the substrate's "team becomes the unit of memory" property). `recall` returns `None` on both not-found AND RBAC-denied to avoid 404-vs-403 info-leak; expired entries (stored `expires_at` in `doc_metadata` as ISO 8601 UTC) are filtered out of `recall` / `list_memories` / `search_memories` by default — G5.2 #374's daily executor is what physically reaps them. `MemoryEntry` / `MemoryEntryCreate` / `MemoryEntrySearchHit` are frozen pydantic v2 models the API layer (T2 #422), MCP tools (T3 #423), and CLI verbs (T4 #424) consume unchanged. |
| `index_document` / `compute_body_hash` / `estimate_tokens` | `src/meho_backplane/retrieval/indexer.py` | Canonical write path for the `documents` table (G0.4-T3, Task #260) -- both G4 (#215, kb ingestion) and G5 (#216, memory writes) call this helper rather than re-deriving the hash + embed + upsert sequence. Algorithm: look up by `(tenant_id, source, source_id)`; if the existing row's `body_hash` matches the new body's SHA-256, **skip the embedding compute** and just touch `updated_at` (and `doc_metadata` if the caller passed a new dict) -- this is the cost optimisation that makes `meho kb refresh` against an unchanged corpus essentially free. On body change or first-index, calls `get_embedding_service().encode_one(body)` and either updates in place or inserts a fresh row. The caller passes `tenant_id` explicitly (no contextvar resolution) so the tenant boundary is auditable at the call site; T5's API route extracts from `Operator.tenant_id`. Optional `session` arg: when provided, helper does NOT commit (caller owns the transaction -- batch ingestion shape); when `None`, helper opens its own session via `get_sessionmaker()`, commits, and closes. `metadata=None` preserves existing metadata on the skip-re-embed path; `metadata={}` explicitly clears. `compute_body_hash` is SHA-256-hex of the UTF-8 body (regression-locked against a known hash so the encoding contract can't drift); `estimate_tokens` is `int(len(body.split()) * 1.3)` (v0.2 heuristic; tiktoken deferred). |
| `dispatch` / `import_handler` / `compute_params_hash` / `PassThroughReducer` / `parent_audit_id_var` / `DispatchChild` / `CompositeRecursionLimitExceeded` | `src/meho_backplane/operations/dispatcher.py` (+ `_lookup.py` / `_validate.py` / `_branches.py` / `_handler_resolve.py` / `_audit.py` / `_errors.py` / `reducer.py` / `composite.py`, and the `_dispatch/` package of pure helpers: `descriptor_hints.py` reads the result hints in `llm_instructions`, `terminal_error.py` handles a composite that returns a failure; the dispatcher imports them back) | The single entry point every MEHO operation routes through (G0.6-T5, Task #396) — the load-bearing centerpiece of Initiative #388. `dispatch(*, operator, connector_id, op_id, target, params) -> OperationResult` orchestrates eight phases per call: (1) parse `connector_id` into `(product, version, impl_id)` via `parse_connector_id` (forgiving — `"vault"` → v1-style `(product="vault", version="", impl_id="")`; `"vmware-rest-9.0"` → `(product="vmware", version="9.0", impl_id="vmware-rest")`), (2) look up the `endpoint_descriptor` row by natural key with tenant-scoped-then-global fallback, (3) validate `params` against `descriptor.parameter_schema` via `jsonschema.Draft202012Validator` (OpenAPI 3.1 compatible), (4) policy gate (v0.2 default-allow except `requires_approval=True` → `denied` so the G10 approval queue can drop in later without re-touching every caller), (5) resolve the connector class via `resolve_connector(target)` and instantiate it (module-level cache keyed on class identity so the per-target `httpx.AsyncClient` pool and the per-caller `asyncssh.SSHClientConnection` pool persist), (6) branch on `source_kind`: `ingested` builds a request via `HttpConnector._request_json` / `_post_json` with path-template substitution + `x-meho-param-loc` extension splitting params into path/query/header/body; `typed` resolves the dotted `handler_ref` via `import_handler` (cached importlib walk + getattr chain — handles both module-level functions and bound-class methods, rebinding the latter against the connector instance), `composite` invokes the handler with a `DispatchChild` callable built by G0.6-T7 (#398)'s `get_dispatch_child(...)` — handlers call it as `await dispatch_child(connector_id=, op_id=, params=, target=?)` and the callable owns the audit-tree linkage + bounded-recursion guard internally, (7) JSONFlux-wrap via the module-level `Reducer` Protocol (G0.6-T6, #397) — the dispatcher calls `await reducer.reduce(payload, descriptor.response_schema, context={"op_id", "operator_sub", "audit_id", "source_kind", "target_id"})` and the returned `(summary, handle)` lands on `OperationResult.result` and `OperationResult.handle`; the default `JsonFluxReducer` (G0.6.1 #750) materializes set-shaped payloads over threshold into a `ResultHandle` (in-memory DuckDB) and passes small ones through verbatim, while `PassThroughReducer` remains the import-time fallback / test shim — the `result_query` meta-tool that reads handles back has since shipped (#1507 / #3179), reading a handle either by paging (`offset`/`limit`) or via a bounded structured `query` — filter / project / group_by / aggregate / order_by compiled to one parameterized, read-only `SELECT` (no raw SQL) — added by #3366, (8) write one `audit_log` row (fail-loud audit; a dispatch publishes no Broadcast event) — the audit row's `parent_audit_id` column (G0.6-T7 #398 migration `0006`) carries the composite parent's id when the row is a recursive child, NULL for top-level dispatches; payload also keeps the same value as a string. The function **never raises** — every operator-visible failure mode returns a structured `OperationResult(status='error'\|'denied', error="<code>: <detail>", extras={"error_code": ..., ...})` so MCP / CLI / FastAPI callers all see a uniform shape; the codes are `unknown_op` / `invalid_params` / `no_connector` / `handler_unreachable` / `denied` / `connector_error`. The audit row's `params_hash` is `compute_audit_params_hash`: HMAC-SHA256 with a server key over canonical `json.dumps(params, sort_keys=True, default=str)`, with secret-named values replaced by a fixed marker — same hash for two dispatches with the same args, audited per-row so retries/composite sub-calls correlate. `compute_params_hash` is the same keyed hash over every value; approval requests store it (see `docs/codebase/approvals.md`). **G0.6-T7 composite recursion (Task #398)**: `composite.py` ships the `DispatchChild` `typing.Protocol` (the structural callable composite handlers annotate against), `get_dispatch_child(*, dispatch, parent_operator, parent_target, parent_audit_id, parent_op_id) -> DispatchChild` (factory closing over the parent context so handlers don't re-thread it through every sub-call), the `composite_depth_var` contextvar (per-task recursion depth, default 0 for top-level dispatches), and `CompositeRecursionLimitExceeded` (raised pre-recursion when `attempted_depth > Settings.composite_max_depth` (default 8, env `COMPOSITE_MAX_DEPTH`) — the over-depth call writes no audit row, so a runaway composite fails the deepest composite's audit row as `connector_error` and lets the parent decide whether to surface or absorb the failure). The dispatcher's `composite` branch builds the `DispatchChild` once per composite invocation, binds `parent_audit_id_var` + `composite_depth_var` for the duration of each child dispatch (reset via tokens in `finally` so sibling sub-calls see clean state), and passes it to the handler as the `dispatch_child` kwarg. The handler annotates its signature as `dispatch_child: DispatchChild` for static type checking. Recursive-CTE audit-tree queries (G8.1 / G8.2) read `parent_audit_id` directly to reconstruct the full operation tree (composite parent → N children → their own grandchildren). Module is split across eight files (orchestrator + seven concern-keyed helpers in `_lookup` / `_validate` / `_branches` / `_handler_resolve` / `_audit` / `_errors` / `composite` plus the `reducer` protocol) to keep the dispatcher file under the code-quality file-size threshold. |
| `register_typed_operation` / `register_composite_operation` / `derive_handler_ref` / `HandlerRefError` / `HandlerSignatureError` | `src/meho_backplane/operations/typed_register.py` | Async upsert helpers for the G0.6 operation substrate. **G0.6-T4 (#395)** shipped `register_typed_operation()`: typed connectors (Vault, K8s, future bind9 / pfSense / Holodeck) call this at init time once per operation they expose; the helper inserts (or updates) one row in `endpoint_descriptor` with `source_kind='typed'`, `tenant_id IS NULL` (built-in / global), `handler_ref` derived from `handler.__module__` + `handler.__qualname__` (the dispatcher T5 imports + `getattr`-walks this dotted path at dispatch time), and `embedding` computed via the shared `EmbeddingService.encode_one` over `summary + description + custom_description + tags`. **G3.1-T4 (#504)** added the sibling `register_composite_operation()` writing `source_kind='composite'`: same upsert path with two differences — it validates the handler accepts a `dispatch_child: DispatchChild` parameter (`validate_composite_handler_signature` introspects `inspect.signature(handler).parameters`, drops `self`, asserts `dispatch_child` is present) and defaults `safety_level='dangerous'` + `requires_approval=True` (composites typically orchestrate write ops; per-op overrides at the call site for read-only composites like `vmware.composite.vm.info`). The two public helpers share one private `_register_in_session()` so the body-hash skip, group resolution, and embedding pipeline stay in lock-step; `source_kind` is the only column whose value depends on which entry point the caller used. **Cross-rejection is symmetric**: `register_typed_operation` rejects handlers exposing a `dispatch_child` parameter ("register via register_composite_operation() instead"); `register_composite_operation` rejects handlers missing it ("must accept 'dispatch_child' parameter"). Both raise `HandlerSignatureError` (a `ValueError` subclass) at registration time so misroutes surface during lifespan startup, not at first dispatch with a confusing `TypeError`. Idempotency: re-running with **unchanged** `summary` / `description` / `custom_description` / `tags` skips the embedding compute via a SHA-256 hash comparison against the persisted row's recomposed text — operationally load-bearing on connector init, a 50-op connector avoids 50 ONNX inferences per pod restart. Non-embedding fields (`parameter_schema`, `response_schema`, `safety_level`, `requires_approval`, `llm_instructions`, `handler_ref`, `group_id`) still update in place on re-call (with `updated_at` advanced) — only the expensive ONNX call is short-circuited. `group_key` resolves to an existing `operation_group.id` or auto-creates one with `review_status='enabled'` (typed + composite registrations bypass the G0.7 operator-review queue — the connector author already vouched at code-review time). `derive_handler_ref` rejects closures (`<locals>` in qualname), lambdas (`__qualname__ == '<lambda>'`), `functools.partial` wrappers (no `__module__`/`__qualname__`), and non-coroutine functions (`inspect.iscoroutinefunction` is the gate); the rejection raises `HandlerRefError` (a `ValueError` subclass) at registration time so failures surface during lifespan startup rather than at first request. `op_id` is validated as non-empty / non-whitespace; `safety_level` is validated against the `{safe, caution, dangerous}` enum that mirrors the DB CHECK constraint. Caller-owned-session shape mirrors `index_document`: pass `session=` to defer commit (batch registration), omit to let the helper open its own session and commit. During `run_typed_op_registrars` an omitted `session=` means the start-up registration transaction (a context variable holds its session), so every registrar's rows commit together or not at all (#5019). `embedding_service=` is the test seam — production callers leave it `None` so the helper resolves the process-wide singleton via `get_embedding_service`. The registrar mechanism (`register_typed_op_registrar` / `run_typed_op_registrars`) is **kind-neutral** despite the v0.2 name — composite connector packages append their async registrar callables to the same list; the rename to a neutral identifier is a deferred v0.2.next cleanup. The companion `meho_backplane.operations.embed` module owns the embedding-text composition (`build_embedding_text`) + hash (`compute_embedding_text_hash`, delegating to `compute_body_hash` from the retrieval substrate) — kept separate so a future tweak to "what counts as embeddable surface" lands in one place. |
| `retire_dead_handler_rows` / `RETIRED_OPS` / `register_retired_operations` / `handler_ref_resolves` | `src/meho_backplane/operations/dead_handler_sweep.py` | Boot-time clean-up of code-shipped ops that no longer exist (#3866). When a release removes or renames a typed or composite handler, its registrar stops writing the row, but the row from the older release stays in `endpoint_descriptor`. Discovery would keep listing it and every call would fail with `handler_unreachable`. `run_typed_op_registrars` calls `retire_dead_handler_rows()` after every registrar has run (and before the two-world invariant sweep). It deletes each built-in (`tenant_id IS NULL`) `typed` / `composite` row whose natural key `(product, version, impl_id, op_id)` is on the code-level list `RETIRED_OPS`, and logs one `dead_handler_op_retired` warning per row. A change that removes a handler for good adds the op to that list. A connector package lists the ops it removed through the kit's `register_retired_operations` (`RetiredOp` entries); the sweep deletes such a row only when its `owner_package` is the listing package, so a package never deletes a core row or a row of another package (connector-packages.md, "When a package version removes an op"). The sweep does **not** delete on "the handler does not import" alone: during a rolling upgrade an older server shares the database with a newer release, and the newer release's handlers do not import on it. Such rows are kept (with their `is_enabled` and operator wording) and logged once as `dead_handler_op_kept`, which is also how a retirement missing from the list shows up. A retired `op_id` is not reused by a later release, so an older server running the old list cannot delete the new row. Rows whose handler resolves are not touched. Ingested and tenant-scoped rows are out of scope. At start-up the delete runs inside the registration transaction, so a later failed check undoes it (#5019). `tests/test_operations_dead_handler_sweep.py` holds the older-server test (a disabled newer-only row survives boot) and the conformance check that every row the registrars write has an importable handler and none is on the retired list. |
| `load_corpus` / `KbCorpusQuery` / `MemoryCorpusQuery` / `OperationCorpusQuery` / `CorpusValidationError` | `backend/scripts/retrieval_eval/{__init__.py,corpus.py,kb_queries.yaml,operation_queries.yaml}` (test tooling, not in the wheel) | Eval corpus loader + per-surface Pydantic schemas (G4.3-T1, Task #440; operations corpus added by G4.3-T3, Task #442). Foundation that T2 (#441 eval runner) and T4 (#443 memory corpus) build on. `load_corpus(surface)` reads the per-surface YAML co-located with the module via `importlib.resources`, parses with `yaml.safe_load`, and validates against a frozen Pydantic v2 schema (`frozen=True, extra="forbid", strict=True`) — frozen prevents in-flight mutation during a multi-pass eval, `extra="forbid"` catches the copy-paste-from-issue-body footgun (e.g. `expected_slug` instead of `expected_hits`), `strict` blocks YAML's bare-yes-becomes-bool footgun. Validation failures raise `CorpusValidationError` naming the surface + filename + Pydantic field-path so a reader of the CI gate log can find the bad entry without grepping. Shipped corpora: `kb_queries.yaml` (T1; 10 hand-curated queries against a consumer kb, sourced from operator Slack history + Claude session logs) and `operation_queries.yaml` (T3; 10 govc-parity queries against the ingested vSphere REST surface, mirroring the G0.7-T8 canary's `GOVC_PARITY_BENCHMARK` tuple — `expected_connector_id="vmware-rest-9.0"` corpus-wide because vi-json + composites don't ingest yet, with the per-row `govc_equivalent` field carrying the pre-MEHO operator baseline). `load_corpus("memory")` still returns `[]` until T4 ships so T2's runner can iterate every surface without crashing. The kb corpus is mandatory: a missing `kb_queries.yaml` raises (packaging error); memory + operations missing files return `[]`. The slug-existence test (`test_kb_corpus_slugs_align_with_consumer_kb_snapshot`) holds a frozenset of consumer kb slugs at corpus-authoring time and fails if the YAML drifts; the operations corpus has its own narrow op_id snapshot (`test_retrieval_eval_operation_corpus.py::VCENTER_OP_ID_SNAPSHOT_2026_05`) covering only the ops the YAML references — slug + op_id renames update both the snapshot and the corpus in the same PR. |
| `eval_all` / `eval_surface` / `EvalResult` / `SurfaceResult` / `QueryResult` / `Thresholds` / `verdict` / `precision_at_k` / `reciprocal_rank` / `coverage_at_k` / `save_baseline` / `load_baseline` / `compare_baseline` | `backend/scripts/retrieval_eval/{runner.py,metrics.py,baseline_io.py,result_models.py,operation_search.py}` + `scripts/ci/run_eval_gate.py` + `.github/workflows/eval-gate.yml` + `ci/eval-baseline.json` | Retrieval-eval runner + CI gate (G4.3-T2, Task #441). Test tooling, not a product feature: it lives under `backend/scripts/`, outside the wheel, and MEHO has no eval route, CLI verb or console tab. The runner is corpus-agnostic: `eval_all(tenant_id, ...)` walks all three surfaces (kb / memory / operations), calls a `retrieve` function per kb and memory query (defaults to `meho_backplane.retrieval.retriever.retrieve`; the CI gate injects a stub) and an operation search per operations query (defaults to `operation_search.search_corpus_operations`, the ranked search of `search_operations` over `endpoint_descriptor`; the CI gate injects a stub), folds per-query hits into precision@5 / MRR / coverage via the pure `metrics.py` functions, and returns a frozen Pydantic v2 `EvalResult` whose `overall_verdict` field gates CI. A surface with no shipped corpus returns `query_count=0` + `verdict="green"` so the CI gate doesn't flip red on an absent corpus. An operations question whose connector cannot be searched on the install is "not run": it carries `not_run_reason`, counts in `not_run_count` and is left out of the numbers and the verdict. The threshold contract (`precision@5 >= 0.80 AND MRR >= 0.50 AND coverage >= 0.90` = green; below 70% of any green = red) is encoded in `metrics.verdict()` + `Thresholds`. `save_baseline` / `load_baseline` / `compare_baseline` round-trip an EvalResult through JSON for regression detection — `--compare-baseline` flags any per-metric drop > epsilon (default 0.02). The CI workflow `.github/workflows/eval-gate.yml` runs `scripts/ci/run_eval_gate.py` on every PR touching `backend/src/meho_backplane/retrieval/**` or `backend/scripts/retrieval_eval/**`; the script puts `backend/` on the import path, exercises the runner end-to-end against a deterministic stub retrieve_fn (the "perfect retrieval" reference) and fails the build on red verdict OR baseline regression vs `ci/eval-baseline.json` OR baseline file missing (fail-loud: "GATE FAILED: baseline missing"). The live BM25+cosine+RRF substrate is NOT exercised by this gate (PG + fastembed model would 5-10x the CI wall clock); the kb and memory acceptance canaries run the runner against the real search, and `tests/integration/test_retrieval_e2e.py` + the `chart.yml` `helm-test` job cover the substrate. Tests: `backend/tests/retrieval_eval/`. |
| `run_passage_bench` / `CandidateSpec` / `BASELINE_CANDIDATE` / `embedding_search` / `retrieve_search` / `load_kb_passage_fixtures` | `backend/scripts/retrieval_eval/{passage_bench.py,corpus.py,metrics.py,kb_passage_fixtures.yaml}` | Offline KB passage benchmark (#3765). Runs the default baseline and optional candidates (other model, prefixes, reranker) over versioned synthetic fixtures. Scores source and passage citation, answer terms, stale/conflict harm, p95 latency, bytes and calls per scenario and language. No production route, setting or model change. Details in `docs/codebase/retrieval.md`. |
| `record_catalog_release` / `catalog_release_status` / `OperationCatalogState` | `src/meho_backplane/operations/catalog_release.py` | Which release wrote the built-in operation rows (#5019). `operation_catalog_write` (an async context manager; `run_typed_op_registrars` wraps it) runs all registrars, the retirement sweep and the two-world invariant sweep in **one** transaction, keeps it open while the lifespan starts the background loops inside the `with` block, and commits only when all of that passed; a failure (also a loop that fails to start, or the commit itself) logs `operation_catalog_unchanged`, no row changes, and the loops already started are stopped (`_start_background_tasks_or_none` cancels them when a start fails; the lifespan's `finally` stops them when the commit fails). In the same transaction `record_catalog_release` upserts the one-row table `operation_catalog_state` (migration `0122`) with this build's `GIT_SHA`. `catalog_release_status` compares the stored release with the running one (`same_release` / `other_release` / `not_recorded`); `GET /api/v1/health` and `meho_status` report it as `operation_catalog`; when the health status is read, `other_release` logs `operation_catalog_written_by_other_release` (nothing checks it on its own). Operator steps: `docs/acceptance/rollback.md`. |
| `EmbeddingService` / `get_embedding_service` / `EMBEDDING_DIMENSION` | `src/meho_backplane/retrieval/embedding.py` | fastembed-backed in-process embedding pipeline (G0.4-T2, Task #259). `EmbeddingService` wraps `fastembed.TextEmbedding` with lazy model load + `asyncio.to_thread` offload so the event loop stays responsive (ONNX runtime is sync). The fastembed import is local to `_ensure_loaded` so module-import of the retrieval package doesn't pull onnxruntime; `structlog.get_logger()` is also resolved per-call inside the method so a worker-thread call from inside pytest's stdout-captured context doesn't crash with `I/O operation on closed file`. `get_embedding_service()` is the `@lru_cache(maxsize=1)` singleton bound to `Settings.retrieval_embedding_model` + `Settings.retrieval_model_cache_dir`; T3's `index_document` and T4's `retrieve` both route through it. The lifespan in `main.py` calls `encode_one("model preload")` once at startup so the ~1-2 s ONNX load amortises across the pod lifetime; failure is logged warn-level and falls back to lazy-on-first-call. `EMBEDDING_DIMENSION = 384` is the load-bearing contract — must match the `vector(384)` column type in migration `0003`; a model with another vector size is not supported (the column stays `vector(384)`). A change of model with the same size needs `python -m meho_backplane.retrieval.reembed`, which embeds every stored vector again and records the model in `embedding_state`; MEHO logs `embedding_model_mismatch` at start while the record and `RETRIEVAL_EMBEDDING_MODEL` differ (see `retrieval.md`, "How to change the embedding model"). |
| `tests/test-pgvector.yaml` (Helm test) + chart.yml `helm-test` job | `deploy/charts/meho/templates/tests/test-pgvector.yaml` + `.github/workflows/chart.yml` | G0.4-T6 (#263) chart-side preflight. Helm test Pod (`helm.sh/hook: test`) runs `bitnami/postgresql:16` with `psql` to assert the deployed Postgres has the `vector` extension enabled (`SELECT extversion FROM pg_extension WHERE extname='vector'`) and the `documents` table is reachable (`SELECT count(*) FROM documents`). Both assertions emit clear FAIL messages on miss so the operator's `helm test --logs` output points at the exact drift. The `chart.yml` workflow's `helm-test` job spins up a kind cluster, installs `pgvector/pgvector:pg16` as an in-cluster Service, helm-installs the chart with `--wait-for-jobs` (waits for the migration Job, not Pods -- the backplane's readiness probe needs real Keycloak / Vault which we don't mock here), then runs `helm test`. A required check on `main` (hardened by #349 after 20+ consecutive green runs); failures block merge. The integration test `tests/integration/test_retrieval_e2e.py` covers the same surface from the Python side end-to-end. |
| `retrieval.modelCache` chart values | `deploy/charts/meho/values.yaml` + `deploy/charts/meho/values.schema.json` + `deploy/charts/meho/templates/pvc-fastembed-cache.yaml` + `deploy/charts/meho/templates/deployment.yaml` | G0.4-T2 (#259) chart-side surface, reworked by evoila/meho#574. The shipped default model `BAAI/bge-small-en-v1.5` is **baked into the image** at `/opt/meho/model-cache` (`backend/Dockerfile` runs `python -m meho_backplane.retrieval.warm`), so the default deploy needs no PVC and no HuggingFace egress — first boot is offline + version-locked. `retrieval.modelCache.enabled` now **defaults to `false`** and is an opt-in `ReadWriteOnce` PVC (`<release>-fastembed-cache`, size `retrieval.modelCache.size` default `200Mi`, mounted at `retrieval.modelCache.mountPath` default `/var/cache/fastembed`) for operators who override `config.retrievalEmbeddingModel` to a non-default model that is fetched at runtime. The ConfigMap binds `RETRIEVAL_EMBEDDING_MODEL` + `RETRIEVAL_MODEL_CACHE_DIR` from `config.retrievalEmbeddingModel` / `config.retrievalModelCacheDir` (defaults `BAAI/bge-small-en-v1.5` + `/opt/meho/model-cache`). #574 caveat: a populated-but-partial PVC (dangling HF symlink / truncated `*.onnx`) is never self-healed by fastembed and CrashLoops every fresh pod — recovery is delete-PVC-and-redeploy. The migration Job deliberately does **not** mount the cache — migrations don't embed. |
| `HealthResponse` / `OperatorIdentity` / `VaultStatus` / `DbStatus` | `src/meho_backplane/api/v1/health.py` | Frozen pydantic v2 response models. `OperatorIdentity` deliberately excludes `raw_jwt` so the bearer token never appears in the response body. `DbStatus.migrated` reflects the T27 DB-migration-state probe verdict (true when current matches Alembic head, false otherwise; `bool \| None` is preserved for forward compatibility with chassis-stage decoders). `VaultStatus.detail` carries only structured tokens (`version=N`, `read_failed: <ExcClass>`, `login_failed: <ExcClass>`) — no operator-controllable URL substrings. |
| `_no_secret_leak_sweep` | `tests/conftest.py` (autouse) | Pytest fixture that runs after every test in `tests/`, scanning for credential-shaped substrings. **What it reads depends on the run:** in a one-process run it reads the `capfd`-captured stdout/stderr and the `caplog` records; in a parallel run (`pytest-xdist`) the fd capture is not per test, so it is off, and the sweep reads the `caplog` records plus a per-test list of every line a structlog `PrintLogger` writes (the structured production log path, recorded by `_record_structlog_prints`, #6608). Under xdist it does not see a bare `print`, a write to `sys.stderr` or subprocess output (`Bearer <long>`, `password=`, `secret=`, `token=`, `api_key=`, `Authorization: Bearer …`). First match → `pytest.fail` with a redacted preview. The patterns live in `SECRET_LEAK_PATTERNS` for contributor extension; `tests/test_secret_leak_checks.py::test_sweep_fails_a_secret_line_from_the_structured_logger` proves the structlog path fails in a one-process and a two-worker run; the targeted leak tests in the same file complement the always-on sweep with explicit assertions on the structlog `StringIO` buffers used by route-level tests. |
| **Test convention: one shared console app** | `tests/_console_app.py` · `tests/test_console_app_helper.py` | Building the console app (`build_router()` plus FastAPI `include_router`) takes about 2 s. A console test file calls `console_app()` instead of its own `_build_app()`: it builds the app once per test process and hands out the same app. The file imports the autouse fixture `console_app_guard` (with `# noqa: F401`). It fails a test that changed the shared app: its routes, its middleware list, `dependency_overrides` or `app.state`. A test that changes process-wide state before the build (an env value or setting read at build time, a module attribute a route reads at build time, overrides, added routes or middleware) asks for its own build: the marker `@pytest.mark.fresh_console`, or the fixture `fresh_console_app`. `MEHO_TEST_FRESH_CONSOLE=1` makes `console_app()` build a new app for every test; a file that passes with and without it has no test that needs its own build. A setting or patch read while a request runs is fine with the shared app. `tests/test_ui_approvals.py` is the first file that uses it. |
| `ReviewService` / `ConnectorReviewPayload` / `parse_connector_id` / `ConnectorNotFoundError` / `InvalidStateTransitionError` | `src/meho_backplane/operations/ingest/` (`service.py` + `_internals.py` + `parser.py` + `payload.py` + `exceptions.py`) | G0.7-T4 (Task #402) review-queue state machine. Gates ingested connectors through `staged → enabled → disabled` transitions before any operation reaches the agent surface. Five public mutating methods on `ReviewService` — `enable_connector` / `disable_connector` / `enable_group` / `edit_group` / `edit_op` — plus one read method (`get_review_payload`). Every state-mutating call writes exactly one `audit_log` row with `method='SERVICE'`, `path` ∈ {`meho_connector_enable`, `meho_connector_disable`, `meho_connector_enable_group`, `meho_connector_edit_group`, `meho_connector_edit_op`}, in the same transaction as the state mutation (commit-together-or-not-at-all). The `meho_connector_edit_op` row has `event_class=config_change` (#5791); the other rows are `operation_execution`. Idempotent re-invocations are pure no-ops (no rows change → no audit row). The `is_enabled` cascade on `enable_connector` consults the audit log to find ops the operator explicitly set to `is_enabled=False` via `edit_op` and skips them — operator overrides survive subsequent connector-level enables. `disable_connector`'s cascade is blanket (no override consultation) because connector-level disable is a regression rollback and overrides per-op intent for the disabled duration. Authorisation: the service is constructed with an `Operator`; every method takes an explicit `tenant_id: UUID \| None`. `tenant_id == operator.tenant_id` is always allowed; `tenant_id is None` (built-in scope) requires `TenantRole.TENANT_ADMIN`; cross-tenant access uniformly raises `ConnectorNotFoundError` so probe-by-status-code attacks surface no information. `parse_connector_id("vmware-rest-9.0")` → `("vmware", "9.0", "vmware-rest")` via the "first dash before a digit" convention from `docs/architecture/connectors.md`; ambiguous multi-dash versions (`hetzner-robot-2026-04`) round-trip correctly. The public class signatures take `tenant_id` as a keyword-only arg on every method (a slight refinement of the Task body's API, which omitted it from some methods) so built-in vs tenant-curated scopes have uniform call shape. Audit attribution echoes the operator's tenant on the row, not the target scope — a `tenant_admin` editing built-in (NULL) rows still gets `audit_log.tenant_id` populated. Out of scope for T4: CLI verbs (T5 #405), REST routes (T6 #406), admin MCP tools (T7 #407); all three layer over this service. |
| `KbService` / `KbEntry` / `KbEntrySearchHit` / `KbIngestionResult` / `validate_slug` / `KB_SOURCE` / `KB_KIND_ENTRY` / `SLUG_PATTERN` / `InvalidKbSlugError` | `src/meho_backplane/kb/schemas.py` + `src/meho_backplane/kb/service.py` + `src/meho_backplane/kb/file_walker.py` | G4.1-T1 (#415) tenant-scoped knowledge-base service over the G0.4 `documents` substrate. `KbService` exposes six async methods callers route through: `ingest_directory(directory, tenant_id, dry_run)` walks a kb directory and ingests every `.md` file via `index_document(source="kb", kind="kb-entry", source_id=<slug>)`, returning a five-bucket `KbIngestionResult` (`inserted_count` / `updated_count` / `skipped_count` / `error_count` / `conflict_count` + per-file `errors` list + per-slug `conflicts` list). #3745: files are pre-walked in sorted relative-path order and every slug claimed by two or more files is reported as a conflict and not written (existing entry unchanged); each write stores a `provenance` block (`source_kind`, root-relative path, `ingested_at`, never an absolute path) and `KbEntry.provenance` reads it back, `state="legacy"` for older rows. Per-file failures (binary masquerading as `.md`, invalid slug, malformed front-matter) are caught + counted + appended to `errors`; the run continues with remaining files. `list_entries(tenant_id, filter_pattern, limit, offset, order)` returns slug-sorted entries (`order="newest"`: by `updated_at`, newest first, #5679) with optional SQL `LIKE` pattern narrowing — pure list, no retrieval. `get_entry(tenant_id, slug)` returns the full body or `None`. `create_entry(tenant_id, slug, body, metadata)` validates the slug then delegates to `index_document` (body-hash short-circuit applies). `delete_entry(tenant_id, slug)` returns a bool indicating whether a row existed. `search_entries(tenant_id, query, filters, limit)` wraps `retrieve(source="kb")` and adapts `RetrievalHit` → `KbEntrySearchHit` (renames `source_id` → `slug`, truncates body to a 200-char snippet ending in `…`). RBAC is **not** enforced by the service — the route layer (T2 #416) owns the `require_role(TenantRole.TENANT_ADMIN)` gate for write ops. **Slug regex** (`SLUG_PATTERN` in `schemas.py`): `^[a-z](?:[a-z0-9.\-]*[a-z0-9])?$` — starts with a lowercase ASCII letter, ends with a lowercase letter or digit, middle is lowercase letters / digits / hyphens / **dots**. The dotted middle is load-bearing for the consumer kb's version-numbered filenames (e.g. `vcenter-9.0-snapshot-revert.md` → slug `vcenter-9.0-snapshot-revert`); the task body's example regex `^[a-z][a-z0-9-]*$` excluded dots, this implementation relaxes to honour the example. `validate_slug` raises `InvalidKbSlugError` (subclass of `ValueError`) so callers can `except ValueError` without importing the kb module. **File walker** (`file_walker.py`): `walk_kb_directory(root, errors=None)` yields `KbFileRecord(path, slug, body, metadata)`; strict mode (`errors=None`) propagates per-file exceptions, best-effort mode (`errors=[]`) catches read / parse / slug failures and appends to the supplied list (the generator-recovery pattern: a per-file catch must live *inside* the generator's loop because Python generators close on internal exception propagation — `KbService.ingest_directory` relies on this). Hidden paths (any component starting with `.`) are always skipped. Optional root-level `.kb-ignore` file: one glob pattern per line, `#` comments + blank lines ignored, patterns matched against both the full POSIX-relative path and each path component (so `drafts` skips every file under `drafts/`). Front-matter parsing uses `python-frontmatter` 1.1.0 (`frontmatter.loads()` → `Post.metadata` dict + `Post.content` body string); malformed YAML raises `KbFileParseError` chained from `yaml.YAMLError`. Slug extraction prefers a non-empty string `slug:` front-matter override over the filename stem (`Path.stem`); the consumer kb has no front-matter today, the override is future-compat. PG-real coverage in `tests/integration/test_kb_service_pg.py` exercises idempotent ingestion (10 inserts → 10 skips), search top-3 ranking of freshly-created entries, and the tenant boundary across `list_entries` + `search_entries`. Sibling waves under Initiative #331 build on this service: T2 #416 REST routes, T3 #417 MCP meta-tools (`search_knowledge` + `add_to_knowledge`), T4 #418 CLI verbs, T5 #419 canary acceptance, T6 #420 cross-repo runbook. |
| `api/v1/memory.router` + `RememberBody` / `MemoryListResponse` | `src/meho_backplane/api/v1/memory.py` | G5.1-T2 (#422) HTTP surface for the memory layer. Six routes under `/api/v1/memory*` (this row names four; `POST /api/v1/memory/search` and `POST /api/v1/memory/{scope}/{slug}/promote` are the other two) mapping to `MemoryService` (T1 #421): `POST /api/v1/memory` (remember, body `RememberBody`, returns 201 + `MemoryEntry`; service raises `PermissionDeniedError` → 403, `ValueError` for missing `target_name` on `user-target` / `target` writes → 422), `GET /api/v1/memory` (list, returns `MemoryListResponse` envelope; query params `scope` / `slug_pattern` / `tag` / `include_expired` / `limit`), `GET /api/v1/memory/{scope}/{slug}` (recall, optional `target_name` query param for target-scoped reads, returns full `MemoryEntry`; service returning `None` collapses to **404 not 403** — the load-bearing existence-hiding rule from the issue AC: a caller cannot distinguish "not-found" from "RBAC-denied" / "cross-user" / "cross-tenant" by status-code differential), `DELETE /api/v1/memory/{scope}/{slug}` (forget, **idempotent 204** mirroring `/api/v1/kb` so missing-on-delete probes can't enumerate visible slugs; `PermissionDeniedError` → 403; `ValueError` → 422). A fifth route, `POST /api/v1/memory/search` (#3741, `read_only` and up, body `{query, scope?, limit?}`), runs `MemoryService.search_memories` (the same call as the MCP `search_memory` tool) and returns `{"hits": [MemoryEntrySearchHit]}`; the server drops memories the caller may not see and expired memories before it ranks results. **Role gates split by intent**: reads use `require_role(READ_ONLY)` because the `MemoryRbacResolver` matrix explicitly allows `read_only` to read `tenant` / `target` scopes (consumer-needs.md §G5 L131: "the team becomes the unit of memory"; user-scoped row visibility still filtered to `operator.sub == stored.user_sub` at the service layer); writes use `require_role(OPERATOR)`. Per-scope role restriction (e.g. only `tenant_admin` writes `tenant`) is delegated entirely to the service-layer resolver and surfaced as `PermissionDeniedError` → 403. **Audit + broadcast op_ids**: every route binds `audit_op_id` ∈ {`memory.remember`, `memory.list`, `memory.recall`, `memory.search`, `memory.forget`} + `audit_op_class` ∈ {`read`, `write`} (`memory.search` is `read`) *before* the service call so a handler exception still produces an audit row classified under the canonical op id — `classify_op`'s suffix tables would otherwise miss every memory op except `memory.list` and bucket them as `op_class="other"`. The `memory.remember` route additionally binds `audit_scope` before and `audit_slug` *after* the service call (the slug is auto-generated when the body omits it; pre-call binding would leave `audit_slug=None` on that path); `memory.recall` and `memory.forget` bind both `audit_scope` + `audit_slug` from the path before the service call; `memory.forget` rebinds `audit_existed` after the service returns. The memory body itself is **never** bound to the audit payload — recoverable via `memory.recall` and the audit row is for the operation, not the document content. Unit coverage in `tests/test_api_v1_memory.py` (33 tests across mount / 401 no-login / RBAC / per-route happy + sad paths / existence-hiding regression / audit-row assertions including a bind-ordering regression that proves `audit_op_id="memory.remember"` lands even when the service raises mid-call). Sibling waves: T3 #423 MCP meta-tools `search_memory` / `add_to_memory` reach the same substrate; T4 #424 CLI verbs `meho remember/recall/forget/list` call the routes; T5 #426 5-scope canary acceptance; T6 #427 architecture + migration docs. |
| `api/v1/kb.router` + `KbEntryCreate` / `KbListResponse` / `KbEntryPreview` / `IngestKbRequest` | `src/meho_backplane/api/v1/kb.py` | G4.1-T2 (#416) HTTP surface for the knowledge-base layer. Five routes under `/api/v1/kb*` mapping to `KbService` (T1 #415): `GET /api/v1/kb` (list, operator role, returns `KbListResponse` envelope with 200-char preview per entry; query params `filter` + `limit` + `offset`), `GET /api/v1/kb/{slug}` (show, operator role, returns full `KbEntry` or 404 `slug_not_found`), `POST /api/v1/kb` (create, tenant_admin role, body `KbEntryCreate`, returns 201 + entry, invalid slug → 422 `invalid_slug`), `DELETE /api/v1/kb/{slug}` (delete, tenant_admin role, idempotent — returns 204 whether the row existed or not so cross-tenant probes can't enumerate via status-code differential), `POST /api/v1/kb/ingest` (bulk ingest, tenant_admin role, body `IngestKbRequest`). **Tenant scoping**: every route passes `operator.tenant_id` straight to the substrate; cross-tenant slug probes surface as 404 (not 403, not the other tenant's entry) — same conflation `connectors_ingest.py` uses. **Audit + broadcast op_ids**: every route binds `audit_op_id` ∈ {`kb.list`, `kb.show`, `kb.create`, `kb.delete`, `kb.ingest`} + `audit_op_class` ∈ {`read`, `write`} via `bind_contextvars` *before* the substrate call so a handler exception still produces an audit row classified under the canonical op id. `audit_op_class` is bound explicitly because `classify_op` would only match `kb.list` / `kb.create` / `kb.delete` against its suffix tables — `kb.show` (no `.get` / `.info` / `.list` suffix) and `kb.ingest` (no `.create` / `.update` suffix) would otherwise fall through to the `other` bucket and broadcast under the wrong sensitivity class. The `kb.create` route additionally binds `audit_slug` (slug only, NEVER the body — the body content is recoverable via `kb.show` and the audit row is for the operation, not the document content); `kb.delete` binds `audit_slug` + `audit_existed` (boolean — true for real deletion, false for no-op); `kb.ingest` binds `audit_inserted_count` / `audit_updated_count` / `audit_skipped_count` / `audit_error_count` (NOT the file contents per the task body's contract). **`IngestKbRequest` validator**: exactly-one-of `directory` / `tarball_url` is enforced via a model-level `@model_validator(mode="after")` returning 422 when both or neither set. `tarball_url` is accepted by the request schema for forward-compat with the task body's contract but the substrate's `KbService` only exposes `ingest_directory`; a request with `tarball_url` set returns **501 Not Implemented** (honest about the unimplemented branch rather than silently dropping). v0.2.next can wire up `KbService.ingest_tarball` and flip the 501 branch. Unit coverage in `tests/test_api_v1_kb.py` (33 tests across mount / auth / RBAC / per-route happy + error paths / audit-row assertions); PG-real coverage in `tests/integration/test_kb_routes_pg.py` exercises the full lifecycle through all 5 routes + tenant boundary + dry-run no-write. Sibling waves: T3 #417 MCP meta-tools (`search_knowledge` / `add_to_knowledge`) reach the same substrate; T4 #418 CLI verbs call the routes via the Go HTTP client; T5 #419 canary acceptance against the 44-entry consumer kb. G0.12-T9 (#1267, Initiative #1118) migrated the `meho kb {list, show, add, ingest, delete, search}` CLI verbs off the per-package hand-rolled `doAuthedRequest` + consumer-side `Entry` / `ListResponse` / `IngestionResult` / `RetrievalHit` / `RetrieveResponse` duplicates onto the generated typed client (`api.ClientWithResponses` via `api.AuthedClient`); `api.KbEntry`, `api.KbEntryPreview`, `api.KbListResponse`, `api.KbIngestionResult`, `api.RetrievalHit`, and `api.RetrieveResponse` are the single source of truth on the CLI side, kept in lock-step with the FastAPI Pydantic models by the `cli-api-snapshot-freshness` CI gate. |
| `api/v1/runbook_templates.router` + `RunbookTemplateListResponse` | `src/meho_backplane/api/v1/runbook_templates.py` | G12.2-T3 (#1297) HTTP surface for the runbook template lifecycle. Seven routes under `/api/v1/runbooks/templates*` mapping to `RunbookTemplateService` (T2 #1296): `POST /api/v1/runbooks/templates` (draft, tenant_admin role, body `DraftTemplateRequest`, returns 201 + `DraftTemplateResponse`; `DuplicateDraftError` → 409, service-side `InvalidKbSlugError` → 422), `GET /api/v1/runbooks/templates` (list, **operator** role — the only non-admin route, returns `RunbookTemplateListResponse` envelope `{"templates": [...]}` of `TemplateSummary`; query params `status` / `target_kind` / `limit`, `status` typed as the closed `draft`/`published`/`deprecated` literal so a bogus value is a clean query-boundary 422 rather than a 500 from building `ListTemplatesFilter` in-handler), `GET /api/v1/runbooks/templates/{slug}` (show, **operator** role floor with a run-state-conditional carve-out (G12.3-T4 #1309) — `tenant_admin` is a pass-through; `operator` is granted the read only when `RunbookRunService.can_show_template_post_completion()` returns `True` for the resolved `(slug, version)` (i.e. the operator has a `completed` or `abandoned` run against that pinned version — post-mortem / learning carve-out), otherwise 403 `detail="opacity_floor"`; returns `ShowTemplateResponse`, optional `?version=`. Differential-timing posture on the operator path: when `?version` is omitted, the latest version is resolved **first** so the authorization check uses the same version the response would return; a slug the operator has no run against still surfaces as 403 `opacity_floor` rather than a 404 channel that would reveal template presence to enumerators. Cross-tenant probes for `tenant_admin` callers still surface as 404 (the service's tenant-filtered query raises `TemplateNotFoundError` exactly as for an absent slug — anti-enumeration, same conflation `kb.py` uses)), `PATCH /api/v1/runbooks/templates/{slug}` (edit, tenant_admin role, body `RunbookTemplateBody`, returns `EditTemplateResponse` whose `forked_from` is populated only when the service forks a new draft off a published version; `TemplateNotFoundError` → 404), `POST /api/v1/runbooks/templates/{slug}/publish` and `POST /api/v1/runbooks/templates/{slug}/deprecate` (tenant_admin role, body `_VersionBody` `{"version": int}` with `extra="forbid"` so a body-smuggled slug 422s — the URL `{slug}` is the authoritative target; `TemplateNotDraftError` / `TemplateNotPublishedError` → 400, `TemplateNotFoundError` → 404). The publish/deprecate/edit routes rebuild the service's `PublishTemplateRequest` / `DeprecateTemplateRequest` / `EditTemplateRequest` from the path slug + body so the URL is the single source of truth. **Tenant scoping**: every route passes `operator.tenant_id` to the service; cross-tenant probes surface as 404 (the service's tenant-filtered query raises `TemplateNotFoundError` exactly as for an absent slug — anti-enumeration, same conflation `kb.py` uses). **Audit + broadcast op_ids**: every route binds `audit_op_id` ∈ {`runbook.draft_template`, `runbook.list_templates`, `runbook.show_template`, `runbook.edit_template`, `runbook.publish_template`, `runbook.deprecate_template`} + `audit_op_class` ∈ {`read`, `write`} via `bind_contextvars` *before* the service call so a handler exception still classifies the audit row under the canonical op id; `audit_op_class` is bound explicitly because `classify_op`'s suffix tables wouldn't match these op ids (no `.list`/`.get` tail on the reads, no `.create`/`.update`/`.delete` tail on the writes) and would otherwise bucket them as `other`. Per-slug routes bind `audit_slug`; publish/deprecate additionally bind `audit_version`; the template body / step contents are NEVER in the payload. Unit coverage in `tests/test_runbook_templates_api.py` (29 tests across mount / 401 / RBAC / per-route happy + error paths / cross-tenant 404 / audit-row op_id binding). The MCP tools (T4 #1298) reach the same service over the MCP transport; CLI verbs land in G12.5. |
| `api/v1/runbook_runs.router` + `RunbookListRunsResponse` | `src/meho_backplane/api/v1/runbook_runs.py` | G12.3-T5 (#1311) HTTP surface for the runbook *run* lifecycle, sibling to `runbook_templates.router` (T3 #1297, template lifecycle). Five routes under `/api/v1/runbooks/runs*` mapping to `RunbookRunService` (T3 #1308): `POST /api/v1/runbooks/runs` (start, **operator** role, body `StartRunRequest`, returns 201 + `NextStepResponse` — declared as the broader union rather than `CurrentStepResponse` so the OpenAPI schema documents the same response surface as `next` and callers can parse both endpoints through one discriminated-union decoder; the service's start path always returns the `current_step` variant since a fresh run is never terminal; the caller is auto-assigned as the run's assignee; `DeprecatedTemplateError` → 400, `TemplateNotFoundError` → 404, `MissingParamsError` → 422), `POST /api/v1/runbooks/runs/{run_id}/next` (advance, **operator** role, body `NextStepRequest`, returns `NextStepResponse` discriminated on `kind` — a `CurrentStepResponse` carrying the next step's body or a `RunCompletedResponse` marker; the substrate's verify oracle is authoritative — the caller's `last_verified` claim is informational only and never trusted as a gate; the single-assignee invariant is enforced at the *service* layer not the role gate — a `tenant_admin` who is not the run's assignee still gets 403 `NotRunAssigneeError`, because the right way for a senior to take over is `reassign_run` not a role-based bypass; `RunNotFoundError` → 404, `NotRunAssigneeError` → 403, `RunAlreadyTerminalError` / `PreviousStepFailedError` / `PreviousStepNotVerifiedError` / `DeprecatedTemplateError` → 400, `MissingParamsError` / `VerifyResponseRequiredError` / `VerifyResponseMismatchError` → 422), `POST /api/v1/runbooks/runs/{run_id}/abort` (abort, **operator** role at the gate, body `AbortRunRequest`, returns `AbortRunResponse`; the handler passes `caller_is_admin=(operator.effective_tenant_role == TENANT_ADMIN)` (the role helper: a platform admin counts as `TENANT_ADMIN`) so the service widens its allowance from "only the assignee" to "the assignee or any tenant_admin" — the load-bearing `caller_is_admin` widen-allowance pattern, so admins can mop up abandoned runs without reassigning to themselves first per #1198; `RunNotFoundError` → 404, `NotRunAssigneeError` → 403, `RunAlreadyTerminalError` → 400; the service also writes a *direct* audit row (not through the dispatcher) with `method="DISPATCH"` + `path="runbook.abort"` carrying the abort `reason` in `raw_payload` in addition to the route's envelope row), `POST /api/v1/runbooks/runs/{run_id}/reassign` (reassign, **tenant_admin** role and a person — a machine login with `tenant_admin` gets 403 `human_principal_required`, see `api/v1/_person_writes.py`; the load-bearing escalation knob per Initiative #1198, the *only* RBAC enforcement on this surface; the service does no role check by design — the senior taking over is the documented escalation path, an operator hitting this route gets 403 at the gate before the service is touched; body `ReassignRunRequest`, returns `ReassignRunResponse`; `RunNotFoundError` → 404, `RunAlreadyTerminalError` → 400), `GET /api/v1/runbooks/runs` (list, **operator** role at the gate, returns `RunbookListRunsResponse` envelope `{"runs": [...]}` of `RunSummary` — same forward-compat paging envelope pattern `runbook_templates.router` adopted; query params `assignee` / `status` / `template_slug` / `limit`, `status` typed as the closed `in_progress`/`completed`/`abandoned` literal so a bogus value trips a clean 422 at FastAPI's query-parameter validation boundary before the handler runs; the handler computes `caller_is_admin` from `operator.effective_tenant_role` (the role helper) and passes it to the service so an `OPERATOR` only ever sees their own runs — the service forces `assignee=operator.sub` regardless of what the query string says, the `assignee` filter is a *narrow* surface for their own view never an *escape* into another operator's — while a `TENANT_ADMIN` can pass `?assignee=<other-sub>` to inspect a junior's runs). **Centralised typed-exception → HTTP-status mapping**: a module-level `_EXC_STATUS: Final[dict[type[Exception], int]]` table maps every exception type the engine + service vocabularies promise — `RunNotFoundError` / `TemplateNotFoundError` → 404, `NotRunAssigneeError` → 403, `DeprecatedTemplateError` / `RunAlreadyTerminalError` / `PreviousStepFailedError` / `PreviousStepNotVerifiedError` → 400, `MissingParamsError` / `VerifyResponseRequiredError` / `VerifyResponseMismatchError` → 422 — accessed via the `_http_for(exc)` helper which does a strict `_EXC_STATUS[type(exc)]` lookup (a `KeyError` is a contract bug, not a fall-through to 500: the strict lookup forces the contributor to either add the type to `_EXC_STATUS` or stop catching it at all). So each handler declares its mapping as a one-line `except (...) as exc: raise _http_for(exc) from exc` tuple rather than open-coding the same `raise HTTPException(...) from exc` body N times; ordering within a per-handler tuple matters only when one exception type is a subclass of another (none of these are — the engine and service vocabularies inherit only from stdlib `ValueError` / `LookupError` / `PermissionError`, never each other), so the tuples can be ordered for readability (404 / 403 / 400 / 422 by severity). **Tenant scoping**: every route derives `tenant_id` from the JWT-validated `Operator`; no surface accepts a tenant id from the body, query string, or path. Cross-tenant `next` / `abort` / `reassign` / `show` probes on someone else's `run_id` surface as 404 (the service's tenant filter makes the row invisible, so `RunNotFoundError` fires exactly as for a genuinely absent id) — the conflation prevents enumerating another tenant's runs via status-code differential, same posture as `runbook_templates.router`. **Audit + broadcast op_ids**: every route binds `audit_op_id` ∈ {`runbook.start_run`, `runbook.next_step`, `runbook.abort_run`, `runbook.reassign_run`, `runbook.list_runs`} (pinned as the module-level `_RUNBOOK_RUN_OP_IDS: Final[dict[str, str]]` so the contract is greppable from tests + G8 dashboards and a typo in a handler surfaces at first call rather than as a silent broadcast under the wrong op_id) + `audit_op_class` ∈ {`read`, `write`} via `bind_contextvars` *before* the service call so a handler exception still classifies the audit row under the canonical op id; `audit_op_class` is bound explicitly because `classify_op`'s suffix tables wouldn't reliably match these op ids (no `.list` / `.get` tail on the read, no `.create` / `.update` / `.delete` tail on the writes) and they would otherwise fall through to the `other` bucket and broadcast under the wrong sensitivity class — same gotcha `kb.py` and `runbook_templates.router` document. For the `next` route there is a *second* audit row when the verify predicate is an `operation_call`: the route binds `audit_op_id="runbook.next_step"` on the outer envelope row, and the service binds `run_id_var` + `step_id_var` (per G12.1-T2 #1294) around the dispatched verify call — that inner audit row carries its own `audit_op_id` (the verify call's op id) but is correlated to this run via `run_id` + `step_id` (two audit rows per `runbook_next` invocation on an `operation_call` verify; one row on a `confirm` verify). **`/next` opacity contract**: the response is the discriminated union `NextStepResponse` (`CurrentStepResponse` or `RunCompletedResponse`) carrying *only* the next step's body with `${run.target}` / `${run.params.X}` substitutions resolved — the opacity-by-construction shape from T1 #1300, so a caller can never enumerate future steps. Unit coverage in `tests/test_runbook_runs_api.py` (30 tests across mount / 401 unauthenticated / RBAC / per-route happy + error paths / `caller_is_admin` widen-allowance assertions on abort + list / cross-tenant 404 conflation / audit-row op_id binding). The MCP tools (T6 #1313) wrap the same service over the MCP transport; CLI verbs land in G12.5; the architecture doc lands in T7 #1314. |
| `tests/acceptance/test_g51_memory_canary.py` | `backend/tests/acceptance/test_g51_memory_canary.py` | G5.1-T5 (Task #426) end-to-end acceptance gate for the full G5.1 stack — `MemoryService` (T1 #421) + REST routes (T2 #422) + MCP meta-tools / resource (T3 #423) + CLI verbs (T4 #424 exercised via the equivalent REST surface). 14 async tests against a pgvector testcontainer: (1) 5-scope `remember`/`recall` round-trip through `MemoryService` covering `user` / `user-tenant` / `user-target` / `tenant` / `target`; (2) cross-operator user-scope reads collapse to `None` (REST → 404) via the `source_id` natural-key encoding that embeds the writer's `sub` — info-leak avoidance the issue AC names; (3) user-target scope blocks cross-target + cross-operator probes because the encoded `source_id` carries `target_name` + `user_sub`; (4) tenant-scope writes denied for `operator` role via `PermissionDeniedError` (REST → 403) while reads succeed for every role-in-tenant; (5) tenant boundary holds end-to-end — tenant-B operator sees nothing of tenant-A's per-scope memories; (6) `target_name` requirement on `user-target`/`target` writes raises `ValueError` (REST → 422); (7) expiry filter excludes past `expires_at` from `recall` / `list_memories` by default, surfaces it with `include_expired=True` — uses a deterministic past timestamp instead of a 1-second TTL + sleep so the test is xdist-safe; (8) agent flow `tools/call add_to_memory` + `search_memory` round-trips a freshly-added entry through the MCP surface (same handlers the JSON-RPC dispatcher binds); (9) `resources/read meho://memory/<scope>/<slug>` returns the body for accessible memories, collapses to INVALID_PARAMS (-32602) on cross-tenant probes; (10) retrieval quality — `eval_surface("memory", ...)` over the 10-query G4.3-T4 corpus (now at `backend/scripts/retrieval_eval/memory_queries.yaml`) asserts MRR ≥ 0.50 + coverage@5 ≥ 0.90 (substrate's green-default thresholds); a `seeded_memory_corpus` fixture pre-writes every `(scope, slug)` ground-truth pair the corpus references so the substrate ranks against live PG rows with body content that picks up the query tokens for the BM25 lane. The Initiative #332 issue body names a new file `backend/src/meho_backplane/memory/eval/queries.yaml`; the canary instead consumes the corpus G4.3-T4 #443 shipped, now at `backend/scripts/retrieval_eval/memory_queries.yaml` (single source of truth for the loader contract); (11) corpus shape — YAML carries exactly 10 entries with valid scope/slug per `MemoryScope` + `SLUG_PATTERN`; (12) audit rows — every REST call lands one `AuditLog` row with `payload["op_id"]` ∈ {`memory.remember`, `memory.list`, `memory.recall`, `memory.forget`} + correct `op_class` (write/read taxonomy). Embedding is patched to the deterministic bag-of-words stub (same shape as `test_kb_service_pg.py`) at both indexer + retriever call sites so the cosine arm of hybrid retrieval is deterministic. **Precision@5 is recorded but not gated**: the memory corpus's ~1.4 expected_hits-per-query cardinality caps theoretical max precision@5 at ~0.28 (denominator stays at `k=5`), below the 0.80 target even with perfect top-1 ranking — same arithmetic-ceiling pattern G4.1's kb canary documents, gating on MRR + coverage@5 instead. `_skip_no_docker` mirrors the kb canary's pattern: agent sandboxes without Docker skip; CI provisions the container and runs the suite. Operator runbook + architecture docs land separately in T6 #427. |
| `tests/acceptance/test_g41_kb_canary.py` + `tests/acceptance/_consumer_kb.py` | `backend/tests/acceptance/test_g41_kb_canary.py` + `backend/tests/acceptance/_consumer_kb.py` | G4.1-T5 (Task #419) end-to-end acceptance gate for the full G4.1 stack against the real consumer kb. Seven async tests against a pgvector testcontainer + the consumer's ingested `kb/` directory: (1) idempotent ingestion (N inserts → N skips via the body-hash short-circuit); (2) full REST lifecycle (ingest / list / show / create / list / delete / idempotent-delete) through `POST/GET/DELETE /api/v1/kb*` driven by an in-process `httpx.AsyncClient` + `ASGITransport` so the asyncpg pool stays single-loop; (3) agent-flow recipe `search_knowledge → resources/read meho://kb/{slug}` round-trips a corpus query through the MCP meta-tools; (4) `add_to_knowledge` then `search_knowledge` round-trip via the MCP surface; (5) tenant boundary — a tenant-B operator's `search_knowledge` against tenant-A's ingested corpus returns `[]` and a cross-tenant resource probe collapses to INVALID_PARAMS (-32602); (6) retrieval quality — `eval_surface("kb", ...)` over the 10-query G4.3-T1 corpus asserts MRR ≥ 0.50 + coverage@5 ≥ 0.90 (the substrate's green-default thresholds, gating top-1 ranking + recall); (7) audit rows — every kb write through `/api/v1/kb*` lands one `AuditLog` row with `payload["op_id"]` ∈ {`kb.ingest`, `kb.create`, `kb.delete`} + `payload["op_class"]="write"`. Consumer kb is resolved via the `_consumer_kb` helper which reads `MEHO_CONSUMER_KB_DIR` (or `${MEHO_CONSUMER_DOCS_ROOT}/kb`); when neither env var is set the suite skips with a clear reason — same `_vcenter_spec`-driven skip pattern the G0.7 canary uses, and CI provides the env var via the consumer-repo checkout. Embedding is patched to the deterministic bag-of-words stub (same shape as `test_kb_service_pg.py`) at both indexer + retriever call sites so cosine ranking is deterministic; the substrate's real-fastembed coverage lives in `test_retrieval_embedding.py`. Precision@5 is recorded on the result object but not gated — its arithmetic ceiling (`mean(min(\|expected\|, k) / k) ≈ 0.44` against the kb corpus's average 2.2 expected_hits per query) makes the issue body's "≥ 0.80" target a *measured baseline* rather than a hard floor, with the G4.3 baseline file at `ci/eval-baseline.json` tracking precision regression over time. The cross-repo operator runbook (`docs/cross-repo/kb-migration.md`) lands separately in T6 #420. |
| `search_knowledge` / `add_to_knowledge` meta-tools + `meho://kb/{slug}` resource | `src/meho_backplane/mcp/tools/knowledge.py` + `src/meho_backplane/mcp/resources/kb.py` | G4.1-T3 (Task #417) kb agent surface — two of the ~17 meta-tools defined by `CLAUDE.md` postulate 5, registered against the G0.5 MCP registry (`register_mcp_tool` / `register_mcp_resource`). `search_knowledge(query, filters?, limit?)` (or `search_knowledge(slug)` for one full entry, #4138) wraps `KbService.search_entries` pinned to the operator's `Operator.tenant_id` — substrate enforces the tenant filter at SQL level, so the agent never sees the binding parameter on the schema. Forwards the `filters` dict verbatim (substrate consumes `"kind"`, ignores other keys as v0.2.next extension points), defaults `limit=10`, hard cap `50` (matches substrate). `op_class="read"`. `add_to_knowledge(slug, body, metadata?)` wraps `KbService.create_entry`, same tenant binding; `InvalidKbSlugError` from `validate_slug` is caught and re-raised as `McpInvalidParamsError` (-32602) so the dispatcher emits the spec-correct error rather than the generic -32603 an uncaught exception would land. Returns the full `KbEntry` `model_dump(mode="json")` so the agent can verify the write without a follow-up resources/read. `op_class="write"`. Both tools required-role `OPERATOR` (deliberately not `tenant_admin` like the parallel REST `POST /api/v1/kb` route — agent-surface writes are operator-equivalent; the audit row on every call provides the traceability). Tool descriptions follow the AI-engineering anchor: name what + when-to-use + when-NOT-to-use (e.g. "don't use add_to_knowledge for ephemeral session notes — use add_to_memory G5") + how the result links to the companion resource. `meho://kb/{slug}` resource (`mcp.resources.kb`): URI template with one named variable (`{slug}`), `mimeType="text/markdown"`, `required_role=OPERATOR`. Handler runs `validate_slug` on the bound value (malformed → INVALID_PARAMS without DB query, prevents probe-by-URI for arbitrary slugs), then `KbService.get_entry(operator.tenant_id, slug)`; `None` → INVALID_PARAMS with "not found" message (deliberately collapses "doesn't exist" and "exists under another tenant" so the resource isn't a cross-tenant existence oracle). The shared dispatcher (`mcp.handlers.handle_tools_call` + `handle_resources_read`) writes the audit row per call and publishes no Broadcast event; the row's `op_id` is the tool name (`search_knowledge` / `add_to_knowledge`), or the name a handler binds in `audit_op_id`, and its class is the tool's declared `op_class` (via `resolve_op_class`), while resource reads use the generic `mcp.resource.read` constant to avoid per-URI cardinality blowup. Resource subscriptions (MCP 2025-06-18 `resources/subscribe`) advertised as `false` in `ServerCapabilities` — long-poll/SSE deferred to v0.2.next; per-row `updated_at` on `documents` already in place for when it lands. Test fixtures: `backend/tests/mcp_test_fixtures.py::isolated_registry` `importlib.reload`s both new modules so each test starts with a fresh registry (same shape as `meho_status` / `connector_admin` / `tenant_info` / `tenant_feed`). |
| `AgentPrincipal` / `AgentPrincipalService` / `AgentPrincipalCreate` / `AgentPrincipalRead` / `AgentPrincipalListResponse` | `src/meho_backplane/auth/agent_principals.py` (service) + `src/meho_backplane/api/v1/agent_principals.py` (routes) + `src/meho_backplane/db/models/principals.py` (ORM row) | G11.2-T1 (#815) agent-principal substrate. An agent principal is a Keycloak client tagged `kind=agent` that allows an autonomous agent to authenticate to MEHO via client-credentials flow. The `AgentPrincipal` SQLAlchemy model (migration `0019`) carries `tenant_id uuid NOT NULL REFERENCES tenant(id)`, a `name` unique-per-tenant natural key enforced by `agent_principal_tenant_name_idx`, the Keycloak-side identifiers (`keycloak_client_id`, `keycloak_internal_id`), `owner_sub` (the JWT `sub` of the owning operator), `revoked bool NOT NULL DEFAULT FALSE` (the kill-switch flag), and `created_by_sub`. The `AgentPrincipalService` exposes three async methods: `list(tenant_id, include_revoked=False)` returns all non-revoked (or all) principals sorted by name, `register(tenant_id, name, owner_sub, created_by_sub)` creates the Keycloak client (via a thin httpx-based `KeycloakAdminClient` wrapper, not `python-keycloak` — configured by `KEYCLOAK_ADMIN_URL` / `KEYCLOAK_ADMIN_CLIENT_ID` / `KEYCLOAK_ADMIN_CLIENT_SECRET`) with the `kind=agent` client attribute + inserts the DB row, and `revoke(tenant_id, name)` disables the Keycloak client (GET-then-PUT to preserve all client attributes including `kind=agent`) and sets `revoked=True`. A missing or empty `KEYCLOAK_ADMIN_URL` raises HTTP 503 `keycloak_admin_not_configured`; a name collision raises 409 `agent_principal_already_exists`; an unknown name raises 404 `agent_principal_not_found`. Four REST routes under `/api/v1/agent-principals`: `GET` (list, operator role), `POST` (register, tenant_admin role **+ `require_human_principal`** — a machine `principal_kind` gets 403 `human_principal_required` so an agent cannot mint another agent principal over REST), `GET /{name}` (show, operator role), `DELETE /{name}/revoke` (revoke, tenant_admin role). CLI surface: `meho agent-principal list/register/revoke` verbs in `cli/internal/cmd/agent-principal/`. G0.12-T4 (#1262, Initiative #1118) migrated those verbs off the per-package hand-rolled `doAuthedRequest` + consumer-side `Entry` / `ListResponse` duplicates onto the generated typed client (`api.ClientWithResponses` via `api.AuthedClient`); `api.AgentPrincipalRead` and `api.AgentPrincipalListResponse` are the single source of truth on the CLI side, kept in lock-step with the FastAPI Pydantic models by the `cli-api-snapshot-freshness` CI gate. Register is fail-closed on partial creation: the Phase-1 Keycloak create + secret capture lives in `_provision_keycloak_client`, whose `except BaseException` arm deletes the just-created client on **any** post-create failure (secret capture, Vault persist, or DB write) before re-raising — so a `get_client_secret` / Vault / DB error never leaves a live, un-revocable orphan client (#2523, mirroring the runner path #2502). The principal `name` is bounded by the shared `NAME_MAX_LENGTH` (128) reused from `auth.runner_principals` on both the `AgentPrincipalCreate` intake `Field` and the show/revoke `Path` params, so an over-long name is rejected 422 at the schema boundary rather than registering into a by-name kill switch that show/revoke can no longer reach. |
| `0019_create_agent_principal` | `backend/alembic/versions/0019_create_agent_principal.py` | G11.2-T1 (#815) migration. Creates the `agent_principal` table — `id` UUID PK, `tenant_id` UUID NOT NULL with a real `REFERENCES tenant(id)` FK (NO ACTION — tenant deletion must clear agent principals first), `name` TEXT NOT NULL, `keycloak_client_id` TEXT NOT NULL, `keycloak_internal_id` TEXT NOT NULL, `owner_sub` TEXT NOT NULL, `revoked` BOOLEAN NOT NULL DEFAULT FALSE, `created_by_sub` TEXT NOT NULL, `created_at` / `updated_at` timestamptz. Two indexes: `agent_principal_tenant_name_idx` UNIQUE on `(tenant_id, name)` (the per-tenant natural-key uniqueness that `register` defers to for the 409 path) and `agent_principal_keycloak_client_id_idx` UNIQUE on `keycloak_client_id` (prevents duplicate Keycloak-side identifiers across tenants). Because `agent_principal.tenant_id` carries a real FK to `tenant(id)`, the `TRUNCATE tenant` in both `tests/integration/conftest.py` and `tests/acceptance/conftest.py` must list `agent_principal` in the same non-cascading TRUNCATE statement or Postgres raises `cannot truncate a table referenced in a foreign key constraint`. |
| `tests/integration/test_auth_keycloak_client_credentials.py` + `KeycloakBootstrap` / `keycloak_bootstrap` fixture | `backend/tests/integration/test_auth_keycloak_client_credentials.py` + `backend/tests/integration/conftest.py` + `backend/tests/integration/_fixtures/meho-integration-realm.json` | G11.2-T7 (#1098) live-Keycloak integration test that closes the deferred AC of G11.2-T2 (#816). The `keycloak_bootstrap` module-scoped fixture boots a Keycloak 26.x container (image pinned via `MEHO_TEST_KEYCLOAK_IMAGE` — **no docker.io default**, the fixture skips when unset because Keycloak images are ~600 MB and would exhaust the shared NAT egress pull bucket; CI sets the env var to a Harbor-proxied tag), bind-mounts the `meho-integration-realm.json` realm import at `/opt/keycloak/data/import/` (filename follows Keycloak's `<realm-name>-realm.json` convention), launches `start-dev --import-realm`, waits for the Quarkus "Listening on:" log line, and yields a frozen `KeycloakBootstrap` dataclass with the live `base_url` / `issuer_url` / `client_id` / `client_secret` / `audience` plus the expected `tenant_id` / `tenant_role` / `principal_kind` claim values the realm's hardcoded-claim mappers stamp onto every issued access token. The realm holds one confidential `serviceAccountsEnabled` client (`agent:test-bot`) with four protocol mappers: `oidc-audience-mapper` (stamps `meho-backplane-test` audience) plus three `oidc-hardcoded-claim-mapper` rows (`tenant_id` / `tenant_role=tenant_admin` / `principal_kind=agent`). The integration test exercises the **real** `client_credentials` grant end to end: `get_client_credentials_token(...)` against the container's token endpoint, then `verify_jwt_for_audience(f"Bearer {token}", expected_audience=...)` through the production JWT chain (not respx), asserting the resulting `Operator` carries `sub` (non-empty service-account UUID), `principal_kind=AGENT`, `tenant_role=OPERATOR`, `tenant_id` matching the realm's hardcoded value. The test temporarily overrides `KEYCLOAK_ISSUER_URL` to the container's realm issuer (the autouse `_integration_default_env` fixture pins a synthetic value at module load; `monkeypatch.setenv` + `get_settings.cache_clear()` + `clear_jwks_cache()` switch the chain to the live container). Bootstrap admin credentials use the Keycloak 26.x `KC_BOOTSTRAP_ADMIN_USERNAME` / `KC_BOOTSTRAP_ADMIN_PASSWORD` env vars (replacing the legacy `KEYCLOAK_ADMIN` / `KEYCLOAK_ADMIN_PASSWORD`). Skip path mirrors the other testcontainer suites: `MEHO_TEST_KEYCLOAK_IMAGE` unset → explicit-remediation skip; Docker socket missing → conftest's uniform skip; container boot failure (the container may not get extra rights, image pull rate-limit) → skip with the exception class name. Closes the integration AC of #816 deferred when no Keycloak testcontainer existed in the suite. |
| `tests/integration/test_tenant_isolation.py` | `backend/tests/integration/test_tenant_isolation.py` | G0.1-T6 (Task #236) broad-spectrum end-to-end test for the tenancy chain. Boots `pgvector/pgvector:pg16` via `testcontainers` (module-scoped fixture in `tests/integration/conftest.py`; image name env-overridable via `MEHO_TEST_PGVECTOR_IMAGE`), applies `alembic upgrade head` against the asyncpg URL, builds a fresh `FastAPI` with the production middleware stack plus the `/api/v1/rbac-test` stub routes mounted unconditionally, and exercises five integration cases: (1) two operators in two tenants generate correctly tenant-scoped audit rows (5+3 split, no cross-pollination); (2) a JWT signed with an unknown tenant_id still authenticates and lands its row under the bogus UUID — documents v0.2's "trust the issuer's claim" model; (3) the per-tenant query helper returns only the requesting tenant's rows (forward-compat for G8); (4) a `read_only` JWT on `/api/v1/rbac-test/operator` returns 403 — sanity for T4's RBAC primitive; (5) the highest-value test — eight interleaved requests under `asyncio.gather` from four operators across two tenants must produce audit rows attributed to the right tenant_id, catching structlog contextvar leaks across concurrent asyncio tasks. The `_skip_no_docker` class-level mark mirrors `tests/migrations/test_migration_rollback.py`'s pattern: agent sandboxes without Docker skip the PG-driven tests; CI runners with Docker provisioned run them. The cheap import-smoke test `test_module_imports_cleanly` runs unconditionally so a renamed fixture surfaces at collection time. |

### Log levels and HTTP calls

For each call through httpx, MEHO's per-call line holds only the method, the scheme and host, and the status code with its standard phrase from Python's `http.HTTPStatus` table, at every log level. The reason phrase that the vendor system sent in its status line is not in the line. One filter does both: `_HttpxUrlFilter` in `src/meho_backplane/logging.py`.

`configure_logging()` holds the logger of each HTTP client library, and every child logger, at the level in the table, whatever the root level is.

| Logger | Held at |
|---|---|
| `httpcore`, `h2`, `hpack` (below httpx) | WARNING |
| `httpx2`, `httpcore2` (sign-in and the AI SDKs) | WARNING |
| `anthropic`, `openai` (AI SDKs) | WARNING |
| `urllib3` (below `requests` and the Vault client `hvac`) | ERROR |
| `botocore` | ERROR |
| `aiohttp.client` | ERROR |
| `kubernetes_asyncio.client.rest` | WARNING |
| `google.auth.transport` | WARNING |

The list is `_HTTP_STACK_LOGGERS` in `src/meho_backplane/logging.py`. A new HTTP client library goes on this list. MEHO sets these levels, and a filter on MEHO's own log handler drops every record below the held level. So a library's own log setting does not bring these records back: for example `ANTHROPIC_LOG=debug`, which sets the `anthropic` and `httpx2` loggers to DEBUG when the SDK is first imported, or a library that calls `setLevel` on its logger later.

At the default level (INFO), an operator does not see these lines of the libraries:

- the per-call line of the HTTP client (`httpx2` "HTTP Request: ...");
- the retry lines of the AI SDKs ("Retrying request ...");
- the credential-source line of the cloud libraries (`botocore` "Found credentials in ...");
- the token refresh line of the cloud libraries (`google.auth.transport` "Refreshing credentials ...", `botocore` SSO token refresh);
- the WARNING lines of the held HTTP libraries in the table below (library versions read: urllib3 2.8.0, botocore 1.43.15, aiohttp 3.14.4).

| Library | Logger | Message pattern (the library's own format text) | MEHO's line |
|---|---|---|---|
| urllib3 | `urllib3.connectionpool` | `Connection pool is full, discarding connection: %s. Connection pool size: %s` | none |
| urllib3 | `urllib3.connection` | `Certificate did not match expected hostname: %s. Certificate: %s` | `http_tls_name_mismatch` |
| urllib3 | `urllib3.connectionpool` | `Retrying (%r) after connection broken by '%r': %s` | `http_retry_after_broken_connection` |
| urllib3 | `urllib3.connection` | `Failed to parse headers (url=%s): %s` | none |
| botocore | `botocore.credentials` | `Refreshing temporary credentials failed during %s refresh period.` | `aws_credential_refresh_failed` |
| botocore | `botocore.tokens` | `Refreshing token failed during the %s refresh period.` | `aws_token_refresh_failed` |
| botocore | `botocore.tokens` | `SSO token refresh attempt failed` | `aws_token_refresh_failed` |
| botocore | `botocore.regions` | `Client is configured with the deprecated endpoint: %s` | none |
| aiohttp | `aiohttp.client` | `Could not parse .netrc file: %s` and `Could not read .netrc file: %s` | none |
| aiohttp | `aiohttp.client` | `%s proxies %s are not supported, ignoring` | none |

At the default level these lines do not show. The ERROR lines of these libraries still show.

For each row with a line of MEHO's own, MEHO writes a short WARNING line instead. It has the logger name of the library, the event name of the table and a fixed text, and nothing from the library's record: no arguments, no exception, no stack. The match is exact on the logger name and the library's format text. A library version that changes its format text gets no line, and the record is dropped. The rules are `_SAFE_LINES` in `src/meho_backplane/logging.py`. For these loggers MEHO sets the level to WARNING, so the records exist, and the filter on MEHO's handler lets only these lines through.

`configure_logging()` also sets a log record factory. For a record of a listed logger below its held level, the factory keeps only a fixed text, with no arguments, no exception and no stack. MEHO also wraps `Logger.makeRecord` once, so such a record gets no field that the caller added with `extra=`. So every handler in the process gets that text, also a handler that a library or a test adds to the root logger or to a library logger.

`tests/test_logging_http_safe_lines.py` sends a record of each of the five message patterns with made-up values and a made-up exception, and makes a real retry with `requests`, at the root levels NOTSET, DEBUG, INFO and WARNING. It checks that MEHO's output holds the line once and no made-up value. It checks that another WARNING text of a held logger is dropped, and that a handler on the root logger and one on `urllib3` get no made-up value with `urllib3` at DEBUG.

`tests/test_logging_http_stack_quiet.py` reads MEHO's own log output. It makes real calls with httpx, `httpx2`, `requests` and the Anthropic and OpenAI SDKs to a local server, at the root levels NOTSET, DEBUG, INFO and WARNING. It also calls a server that sends a malformed header block, and one that closes the connection so `urllib3` retries. It imports the Anthropic SDK after the setup with `ANTHROPIC_LOG` set. It checks that no header value, path, query or prompt text of these calls reaches a log line. It also checks that a line below the held level of each listed logger and some child loggers is dropped, also when the logger's level was lowered after the setup, and that a line at the held level is kept. At the end of the module it checks that each logger the tests change has its level from before.

One test there applies uvicorn's own logging settings first, as a server does, and then `configure_logging(INFO)`. It follows a redirect to an answer whose status lines hold a made-up reason phrase, and checks that each per-call line holds the method, the host, the code and the standard phrase, and no part of the made-up phrase. The redirect tests (`tests/_http_redirect_harness.py`) turn the `httpx` logger on with this filter, as in a server, and put its state back after each test. The test database set-up runs alembic, which turns off every logger that exists; in a server the migrations run in a separate job.

## Control flow

1. The container's `CMD` invokes
   `uvicorn meho_backplane.main:app --host 0.0.0.0 --port 8000 --proxy-headers --timeout-keep-alive 75`.
   `--proxy-headers` installs uvicorn's `ProxyHeadersMiddleware` at the
   ASGI server layer so `X-Forwarded-Proto` / `X-Forwarded-For` from
   the cluster's TLS-terminating Ingress survive into the ASGI
   `scope.scheme` (Issue [#730](https://github.com/evoila/meho/issues/730)). The trusted-upstream list comes from the
   `FORWARDED_ALLOW_IPS` env var the chart's ConfigMap renders from
   `config.forwardedAllowIps`; uvicorn's secure default is
   `127.0.0.1` only. See
   [`docs/cross-repo/reverse-proxy-contract.md`](../cross-repo/reverse-proxy-contract.md)
   for the operator-side contract.
2. uvicorn imports `meho_backplane.main`, which constructs the
   `FastAPI` instance with the `lifespan` async context manager,
   wraps it in `RequestContextMiddleware`, and mounts the `health` and
   `version` routers via `include_router` alongside the inline `root`
   and `metrics` route handlers.
3. uvicorn opens the lifespan context: `configure_logging()` runs,
   pinning structlog's processor chain so every subsequent log line
   is JSON to stdout, and five readiness probes are registered against
   the probe registry: Keycloak, Vault, DB migrations, broadcast
   (Valkey) and docs backends.
4. uvicorn binds to `:8000` and starts the ASGI event loop.
5. Each HTTP request enters `RequestContextMiddleware.__call__`,
   which:
   - extracts the incoming `X-Request-Id` header value (or mints a
     fresh `uuid4().hex`),
   - clears any leftover contextvars and binds `request_id`,
   - calls the wrapped FastAPI app,
   - on the first `http.response.start` ASGI message, appends
     `X-Request-Id` to the response headers and captures the status
     code,
   - records `http_requests_total{method,path,status}` and observes
     `http_request_duration_seconds{method,path,status}` (both bounding
     `path` to the matched route template or the `__unmatched__`
     constant), then emits a single `request_completed` log line with
     `duration_ms` (whose `path` keeps the literal URL for 404s).
6. The wrapped app dispatches each request to its route handler:
   - `GET /` → `root()` returns the identity dict.
   - `GET /healthz` → `healthz()` returns `{"status": "ok"}` with 200.
   - `GET /version` → reads `GIT_SHA` / `BUILD_DATE` / `CHART_VERSION`
     env vars per request (cheap; no caching needed), and the agent
     switches from the cached `get_settings()`.
   - `GET /ready` → calls `run_probes_async()` (which awaits async
     probes and calls sync probes inline) and translates the
     aggregate into a 200 / 503 `JSONResponse`.
   - `GET /metrics` → returns the default registry's exposition text
     directly. The middleware still wraps it, so `/metrics` requests
     show up in the counter (under `path="/metrics"`).
   - `GET /api/v1/health` → resolves `Depends(verify_jwt_and_bind)`
     (which runs `verify_jwt` and binds `operator_sub` into
     contextvars on success), dispatches `vault.kv.read` via the
     connector registry (`VaultConnector.execute`), reads
     `secret/meho/test/federation`, and returns the `HealthResponse`
     document. The middleware's eventual `request_completed` log line
     inherits `operator_sub` because the binding lives in the same
     request-scoped contextvar context.

The FastAPI
[lifespan](https://fastapi.tiangolo.com/advanced/events/) hook is the
modern replacement for the deprecated `@app.on_event("startup")`
decorator. It configures structlog, registers the readiness probes,
builds the SQLAlchemy engine and starts the background loops; at
shutdown it disposes the engine.

## Dependencies

Pinned-floor declarations; exact versions resolved into `uv.lock`.

| Library | Floor | Why it's here |
| --- | --- | --- |
| `fastapi` | ≥ 0.141.1, < 0.147 | Web framework + OpenAPI 3.1 emission (per ADR 0004). |
| `uvicorn[standard]` | ≥ 0.52.3 | ASGI server with `httptools` / `websockets` extras. |
| `pydantic` | ≥ 2.13.4 | Pulled transitively by FastAPI; pinned explicitly (as `pydantic[email]`) so v1 can't be substituted. |
| `structlog` | ≥ 26.1.0 | JSON-to-stdout logging + `contextvars`-based `request_id` propagation. |
| `prometheus-client` | ≥ 0.26.0 | Default process / GC collectors + the `http_requests_total` counter and `http_request_duration_seconds` histogram exposed on `/metrics`. |
| `pydantic[email]` | ≥ 2.13.4 | Frozen `Operator` model uses `EmailStr`, which pulls `email-validator` via the `email` extra. |
| `authlib` | ≥ 1.3 | JWS / JWK / JWT primitives for Keycloak token verification. The `authlib.jose` namespace is deprecated in favour of `joserfc` (same maintainer, clean rewrite); migration to `joserfc` is tracked as a v0.2 candidate. |
| `httpx` | ≥ 0.27 | Async + sync HTTP client for the OIDC discovery doc and JWKS endpoint. (Also used as the `fastapi.testclient.TestClient` backend.) |
| `hvac` | ≥ 2.4 | Official HashiCorp Vault Python client (per ADR 0004). Sync-only, transitively pulls `requests` + `urllib3`; the backplane localises the sync surface inside `auth/vault.py` and wraps every call in `asyncio.to_thread` from the async context manager. No type stubs ship with the package, so `[tool.mypy.overrides]` whitelists `hvac.*` and `requests.*`. |
| `sqlalchemy[asyncio]` | ≥ 2.0.52 | Async ORM + Core (per ADR 0004). The `asyncio` extra pulls `greenlet`, which SQLAlchemy 2.x async needs to bridge sync ORM callsites onto the event loop. |
| `asyncpg` | ≥ 0.29 | Async PostgreSQL driver (per ADR 0004). Faster than `psycopg`'s sync wrapper for the read/write patterns of an audit log + per-operator metadata, and the only async driver SQLAlchemy 2.x officially supports. |
| `alembic` | ≥ 1.19.1 | Schema migrations. The async-aware `env.py` follows the upstream cookbook pattern (`async_engine_from_config` + `connection.run_sync(do_run_migrations)`); Alembic itself stays sync, but reaches into asyncpg via the engine. |
| `pgvector` | ≥ 0.5.0, < 1.0 | Postgres vector extension Python adapter (G0.4-T1 #258). Provides `pgvector.sqlalchemy.Vector` used by `Document.embedding` on PG; the SQLite test path falls back to a JSON-encoded `Text` via the in-tree `_PortableVector384` TypeDecorator. No `py.typed` marker as of 0.4 — `[tool.mypy.overrides]` whitelists `pgvector.*`. |
| `fastembed` | ≥ 0.7, < 1.0 | In-process ONNX embedding pipeline (G0.4-T2 #259). Ships its own bundled ONNX runtime + tokenizers; no PyTorch dependency. The backplane uses `fastembed.TextEmbedding` exclusively (one class surface), wrapped by `meho_backplane.retrieval.embedding.EmbeddingService`. Default model `BAAI/bge-small-en-v1.5` (384-dim, Apache-2.0, ~120 MB ONNX weights). No `py.typed` marker as of 0.8 — `[tool.mypy.overrides]` whitelists `fastembed.*`. |
| `python-frontmatter` | ≥ 1.3.0 | YAML front-matter parser for kb file walker (G4.1-T1 #415). Used by `meho_backplane.kb.file_walker._build_record` via `frontmatter.loads(text)` → `Post.metadata` dict + `Post.content` body. Pure-Python (pulls `PyYAML` transitively); MIT-licensed. No `py.typed` marker as of 1.1.0 — `[tool.mypy.overrides]` whitelists `frontmatter.*`. Files without front-matter return `metadata == {}` and `content == <original text>`; malformed YAML raises `yaml.YAMLError` which the walker wraps as `KbFileParseError`. |
| (dev) `aiosqlite` | ≥ 0.19 | Async SQLite driver used for local-dev / test DBs that do not need Docker. The probe + engine module both work against `sqlite+aiosqlite://` URLs because the driver-specific surface is encapsulated by SQLAlchemy. |
| (dev) `testcontainers` | ≥ 4.15.0 | Spins up `pgvector/pgvector:pg16` for the testcontainer suites (`tests/test_db_engine.py::TestPostgresIntegration`, `tests/migrations/test_migration_rollback.py`, `tests/integration/test_tenant_isolation.py`); image name overridable via `MEHO_TEST_PGVECTOR_IMAGE`. Also drives the Vault dev-mode container (`MEHO_TEST_VAULT_IMAGE`), the k3s container (`MEHO_TEST_K3S_IMAGE`), and the Keycloak 26.x container (`MEHO_TEST_KEYCLOAK_IMAGE`, **no docker.io default** — G11.2-T7 #1098). Skipped gracefully when the Docker socket is absent — the SQLite-async coverage stays always-on. |
| (dev) `pytest` ≥ 9.1.1 | | Test runner. |
| (dev) `pytest-asyncio` ≥ 1.4.0 | | Async test support; `asyncio_mode = "auto"` in pyproject. |
| `cryptography` ≥ 50.0.0 | | Runtime dependency (for example the `Fernet` key check in `features.py`); also RSA keypair generation in test fixtures. |
| (dev) `respx` ≥ 0.21 | | httpx-native mock router used to stub Keycloak's discovery + JWKS endpoints in `tests/test_auth_jwt.py`. |
| (dev) `hypothesis` ≥ 6.100 | | Property fuzz tests (`tests/test_fuzz_*.py`): generated Unicode, control characters, traversal parts and secret shapes against PowerShell quoting, path parameters, the target address guard and redaction. They share one setting (`tests/_fuzz_settings.py`) with a fixed seed, so every run tries the same inputs. |
| (dev) `pytest-cov` ≥ 5.0 | | Line-coverage reporting; Task #25 acceptance criterion pins `auth/jwt.py` and `auth/vault.py` at >90% line coverage. |
| (dev) `ruff` ≥ 0.16.1 | | Lint + format. |
| (dev) `mypy` ≥ 2.3.0 | | Strict type checking. |

## Container image (multi-arch build)

The backplane ships as a multi-stage Docker image at `backend/Dockerfile`,
built for `linux/amd64` (Hetzner deploy target) and `linux/arm64`
(Apple Silicon developer machines, GitHub Actions arm64 runners).

### Base image digest pin (Task #32)

All three `FROM` lines inline a `python:<tag>@sha256:` pin, binding the base
to a specific OCI manifest-list digest rather than the floating
`python:3.14-slim` tag. The pin is inlined rather than held in an `ARG`
because Dependabot only tracks literal tag-qualified `FROM` references
(dependabot-core#2057 / #4597) — an `ARG`-held digest is never refreshed.
The digest references the manifest list, not a per-arch image — buildx
resolves it to the correct `linux/amd64` or `linux/arm64` child at build
time, so one pin covers both architectures.

| Field | Value |
| --- | --- |
| Base | `docker.io/library/python:3.14-slim` |
| Pinned digest | `sha256:d3400aa122fa42cf0af0dbe8ec3091b047eac5c8f7e3539f7135e86d855dc015` |
| Pinned on | 2026-07-16 |
| Verify | `docker manifest inspect python:3.14-slim` or the [Docker Hub `tags` API](https://hub.docker.com/v2/repositories/library/python/tags/3.14-slim) |

The uv installer image (`ghcr.io/astral-sh/uv`) is also digest-pinned
at `0.11.12@sha256:3a59a3cdd5f7c217faa36e32dbc7fddbb0412889c2a0a5229f6d790e5a019dd7`
in the same file. The two pins move together when the toolchain
upgrades.

**Refresh policy.** Every digest bump lands in a dedicated PR titled
`chore(backend): bump python:3.14-slim base digest to <new>`. Open a
new PR rather than batching the digest bump into an unrelated change
— the supply-chain audit trail (G2.4-T3 cosign + G2.4-T4 SBOM) reads
this PR as the provenance event for the upgrade. The same rule
applies to the uv digest.

### arm64 cross-compile cost (Task #32)

Only the `wheelbuilder` stage runs on `--platform=$BUILDPLATFORM` (the
cross-compile pattern from the Docker multi-platform guide): it builds
the pure-Python wheels of MEHO and the connector kit once, on the native
platform. The `builder` stage, which installs the compiled dependencies,
and the `runtime` stage run once per target platform; for the non-native
architecture this means QEMU user-mode emulation translates every guest
instruction.

**Expect arm64 builds on an amd64 host to take 3–5× longer than the
native amd64 build.** The dominant cost is `uv sync --no-editable`
invoking the wheel installer for compiled extensions:

- `asyncpg` — C extension, native build under QEMU
- `cryptography` — Rust + C extensions, slowest single dep
- `pydantic-core` — Rust extension
- `greenlet` — C extension

Cross-compile of the `builder` stage via `--platform=$BUILDPLATFORM` was
considered and rejected: it works cleanly for pure-Python projects but breaks here
because the builder would be installing wheels for the wrong arch
(or recompiling Rust crates without a cross toolchain configured).
The CI pipeline (G2.4-T2) runs amd64 and arm64 in parallel jobs so
wall-clock time is bounded by the slower job, not the sum; the
self-hosted `meho-runners-ci` pool can provision
arm64 nodes natively when the team is ready to skip QEMU entirely
for the arm64 leg.

### .dockerignore discipline

`backend/.dockerignore` excludes:

- `tests/`, `__pycache__/`, `.pytest_cache/`, `.mypy_cache/`,
  `.ruff_cache/` — never shipped in the runtime image
- `.git/`, `.github/` — defence in depth against build contexts
  rooted above `backend/`
- `*.md` (whitelist-exempt: `README.md` for hatchling
  `[project].readme`)
- `Dockerfile*`, `.dockerignore`, `docker-compose*.yml` — never
  needed inside the image
- `.env*`, `*.pem`, `*.key`, `*.crt` — secret-shaped paths,
  whitelist-exempt: `.env.example`

`README.md` is intentionally **not** excluded — hatchling errors at
wheel-build time with `OSError: Readme file does not exist:
README.md` when `[project].readme` is set and the file is absent.

### OCI image labels

The runtime stage stamps the published image with OCI annotations
(see [image-spec annotations](https://github.com/opencontainers/image-spec/blob/main/annotations.md)):

- `org.opencontainers.image.source=https://github.com/evoila/meho`
- `org.opencontainers.image.licenses=Apache-2.0`
- `org.opencontainers.image.title=meho-backplane`
- `org.opencontainers.image.description=…`
- `org.opencontainers.image.revision=${GIT_SHA}` (filled by CI via
  `--build-arg GIT_SHA=$(git rev-parse HEAD)`)
- `org.opencontainers.image.created=${BUILD_DATE}` (RFC 3339 UTC)
- `org.opencontainers.image.vendor=evoila`

`revision` and `created` flow into `GET /version` via the same build
args, so the registry view and the running app agree on identity. In
`image.yml` the `BUILD_DATE` build-arg is sourced from
`docker/metadata-action`'s `org.opencontainers.image.created` label
output (`fromJSON(steps.meta.outputs.json).labels[...]`), so the OCI
`created` annotation and the `/version` `build_date` are guaranteed to
be the same single value rather than two independently-computed
timestamps that can drift (#631). The third `/version` field,
`chart_version`, is **not** an image build-arg — it is injected at
deploy time by the chart's Deployment template from `.Chart.Version`,
because the image build cannot know which chart release wraps it.

### Agent switches on `/version` (#6178)

A change to what the AI model sees ships behind a switch that is off
by default. A before-and-after benchmark compares two runs that differ
in one switch, so each run must record which switches were on. An
operator also wants to see that MEHO read a new value after a roll.

`GET /version` answers both. Its `agent_switches` field lists each
agent-facing switch by env name, sorted, with its current value:

```json
"agent_switches": {"AGENT_OPERATION_TOOLS_FROM_MCP": false, "...": false, "TEAM_KNOWLEDGE_RECALL": false}
```

- A setting is on the list when its field in `Settings`
  (`backend/src/meho_backplane/settings.py`) carries the mark
  `json_schema_extra=AGENT_FACING`. `version.agent_switches()` builds
  the list from the marked fields. The key is the field name in upper
  case, the env name `get_settings()` reads.
- Only `bool` and `int` settings may carry the mark. So the answer holds
  only names, `true` / `false` and whole numbers (0 is off): no text, no
  address and no secret.
  `/version` needs no login, like before.
- The rule for a new setting: `tests/test_version_agent_switches.py`
  pins every `Settings` field in one of two groups, agent-facing or
  not agent-facing. A new field in neither group fails the test.
  Decide if the setting changes what the AI sees. If yes, mark it and
  put it in the agent-facing group. If no, put it in the other group.
- The list is not on `meho_status`, `tools/list` or any tool text.
- Ten agent-facing switches are on by default since release 0.50:
  `APPROVAL_RETRY_OWN_AUDIT_ROW`, `APPROVAL_SAME_CALL_REUSE`,
  `AUDIT_SECRET_READ_AS`, `EMBEDDING_MODEL_HEALTH_CHECK`,
  `K8S_APPLY_ONE_APPROVAL_HINT`, `K8S_APPLY_PREVIEW_DRY_RUN`,
  `KB_SEARCH_PLAIN_SENTENCES`, `KB_SEARCH_WORD_HINT`,
  `KB_WIKI_FILTERED_SEARCH` and `KB_WIKI_INTERLEAVE`. `/version` lists
  all ten as on. Every other agent-facing switch is off by default. The
  same test pins the ten in one set by name (`ON_BY_DEFAULT`).
  `AUDIT_SECRET_READ_AS` is agent-facing because an audit read over REST,
  the CLI and the MCP audit tools shows the field `secret_read_as` while
  it is on.
  Agents read those, so a new field there would itself change what
  the AI sees. `/ready` keeps its own `features.mcp.short_tool_texts`.
- Limit: `/version` knows no tenant and no agent definition. Settings
  per tenant (such as a tenant's wiki collection) and settings
  per agent definition (such as `meta_tools`) are not on the list.

### Cosign keyless signing (Task #34, ADR 0006)

Every image push from `.github/workflows/image.yml` is signed with
[cosign](https://github.com/sigstore/cosign) keyless OIDC against the
public Sigstore trust root (Fulcio CA + Rekor transparency log). There
are no private signing keys to custody, rotate, or distribute — the
trust anchor is the **certificate identity** baked into the Fulcio
certificate at signing time:

| Field | Value |
| --- | --- |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Identity (main pushes) | `https://github.com/evoila/meho/.github/workflows/image.yml@refs/heads/main` |
| Identity (v* tag pushes) | `https://github.com/evoila/meho/.github/workflows/image.yml@refs/tags/v<x.y.z>` |
| Transparency log | public Rekor (`rekor.sigstore.dev`) |
| Cosign version | v3.0.6 (pinned via `sigstore/cosign-installer@v4.1.2`) |

The flow on every non-PR build:

1. The job's `id-token: write` permission (granted at the workflow level
   in PR #164's forward-compat scaffold) lets the runner mint a short-
   lived GitHub Actions OIDC token whose subject encodes the repo +
   workflow file path + ref.
2. `cosign sign --yes ghcr.io/evoila/meho@<digest>` hands the OIDC
   token to Fulcio; Fulcio mints a ~10-minute x509 certificate binding
   an ephemeral ECDSA-P256 keypair to the OIDC identity.
3. cosign signs the manifest-list digest with the ephemeral key and
   uploads `{signature, certificate}` to public Rekor. The Rekor
   inclusion proof is what verifies the (now-expired) Fulcio
   certificate was valid at signing time — disabling tlog upload would
   make the signature unverifiable post-expiry and is forbidden by
   ADR 0006.

**Signing by digest, not by tag.** `docker/build-push-action@v7`'s
`outputs.digest` is the manifest-list digest, not a per-arch child.
Signing the manifest list covers every tag alias pointing at it
(`:sha-<long>`, `:main`, `:v<x.y.z>`) and every per-arch child
(linux/amd64 + linux/arm64) without separate invocations. Tags are
mutable; digests are content-addressed — the signature binds to *what*
was signed, not the human-readable name.

**The `--yes` flag** is the non-interactive confirmation prompt cosign
otherwise emits before contacting Fulcio. CI has no TTY. It is *not*
related to the deprecated `COSIGN_EXPERIMENTAL=1` of the cosign-1.x
era; cosign 2.x+ makes keyless the default for `cosign sign` and the
experimental gate is gone.

**Why a single workflow signs many tag aliases.** ADR 0006 anticipates
a future `release.yml` that bundles image + Helm chart + CLI tarball
signing under one identity. For now, the image workflow signs only
the image; the chart and CLI workflows (G2.5, G2.6) will each carry
their own cosign step under their own `<workflow>.yml@<ref>` identity.
Operator verification policies pattern-match across them
(`--certificate-identity-regexp '.../\.github/workflows/.*\.yml@.*'`)
where appropriate.

**Verification commands** live in `backend/README.md` under "Verifying
image signatures" — same regex, same issuer, copy-pasteable into an
operator runbook. A downstream consumer's
`install.sh` can run that exact `cosign verify` as a **gating** check
before `docker pull`; a failed verification aborts the install with
the expected-identity error message.

**Action pin discipline.** `sigstore/cosign-installer` is pinned to a
commit SHA (`6f9f17788090df1f26f669e9d70d6ae9567deba6`, tag `v4.1.2`)
matching the rest of the workflow's third-party-action pinning policy.
The action installs cosign `v3.0.6` (its default) — bumping the action
major version (v3 → v4) is a deliberate Renovate / Dependabot review
because v4 dropped cosign-1.x support.

### SBOM-as-attestation + vulnerability scan (Task #35)

Every pushed image carries a syft-generated SPDX 2.x SBOM that cosign
attaches to the manifest-list digest as an [in-toto attestation](https://docs.sigstore.dev/cosign/verifying/attestation/)
signed under the same keyless identity as the image. Operators verify
the attestation with `cosign verify-attestation --type spdxjson …` and
get back the full bill of materials plus a Rekor-anchored signature
chain — same identity claim, single trust root. Verification commands
live in `backend/README.md` under "Verifying the SBOM attestation".

The flow on every non-PR build:

1. `anchore/sbom-action` (which wraps syft) pulls the image by digest
   and emits `sbom.spdx.json` next to the workflow workspace. The
   action also auto-attaches the SBOM as a workflow artefact so it
   stays downloadable independently of the attestation.
2. `cosign attest --predicate sbom.spdx.json --type spdxjson
   ghcr.io/evoila/meho@<digest>` wraps the predicate as an in-toto
   statement, signs it under the same keyless OIDC flow as the image
   signature, and uploads the attestation envelope + Fulcio
   certificate to Rekor. Attestation is bound to the manifest-list
   digest so every tag alias and per-arch child is covered by one
   call.
3. The predicate-type identifier (`spdxjson`) tells cosign to wrap
   the SBOM under the SPDX-JSON in-toto predicate type
   (`https://spdx.dev/Document`). The downstream consumer's
   `cosign verify-attestation --type spdxjson` reads the same
   identifier, decodes the base64 payload, and exposes the SPDX
   document as the attestation's `.predicate`.

The supply-chain rationale: signing the image proves *who* built it;
the SBOM attestation proves *what's in it*. Both anchor to the same
Fulcio identity (`image.yml@<ref>`), so downstream `install.sh` (the
dogfooding consumer) verifies the entire chain — image, build
provenance, bill of materials — with one trust anchor.

**Trivy vulnerability scan (fails on fixable CRITICAL/HIGH).**
`aquasecurity/trivy-action` runs against the quarantine digest before
the promote, sign and attest steps. The scan emits SARIF covering OS packages + the locked
Python deps inside `/app/.venv`, filtered to `CRITICAL,HIGH` with
`ignore-unfixed: true` so the results list only actionable findings.
SARIF is uploaded **twice** (both uploads publish on a failing scan too —
see the gate note below):

- `github/codeql-action/upload-sarif` posts the report to the GitHub
  Security tab (Code scanning alerts, category `trivy-image-scan`).
  Requires `security-events: write` at the workflow level (granted
  in the permissions block alongside `id-token: write`).
- `actions/upload-artifact` attaches the same SARIF as a 30-day
  workflow artefact (`trivy-results`) so operators without
  Security-tab access can still download the file via
  `gh run download`.

**The scan gates main/tag runs (`exit-code: '1'`).** A fixable
CRITICAL/HIGH finding fails the run — a red-main alarm against silent
CVE accumulation on a stale base image, not a PR merge gate (the step
is skipped on `pull_request`; see the lock-file scan below for what a
pull request gets instead). Both SARIF uploads are gated on the scan
step's `outcome` (`if: ${{ !cancelled() && steps.trivy.outcome != 'skipped' }}`)
rather than the implicit `success()`, so a failing scan still lands its
findings on the Security tab and the 30-day artefact instead of skipping
the uploads. A red run means "bump the base-image digest (Dependabot
docker PR) and re-push", not "this merge is blocked".

**Scan of `backend/uv.lock` (`python-deps` job in `security-scan.yml`).**
The job "Python dependency scan" runs trivy in file-system mode on
`backend/uv.lock` alone (`scan-type: fs`, `scanners: vuln`) on every pull
request, in the merge queue and on every push to main, with no path
filter. It uses the same rules as the image scan: the same action commit,
the same `.trivyignore`, `severity: CRITICAL,HIGH`, `ignore-unfixed: true`
and `exit-code: '1'`. It prints the findings, with the package and the
fixed version, as a table in the job log; nothing is uploaded to the
Security tab. The job runs on `ubuntu-latest` with
`permissions: contents: read` and needs no fork guard (trivy only reads
the lock file; `backend/tests/test_ci_fork_runner_isolation.py` accepts
hosted jobs). It is not a required check. `image.yml` no longer has a
lock scan and no longer runs for a change that only touches
`.trivyignore`. What the lock scan does not cover: the Debian packages of
the base image and anything else in the image that is not in the lock
file (only the image scan on main and tags checks those). The other way
round, the lock scan checks more than the image: it also checks the few
Windows-only packages in the lock file that the image never installs. A
finding in one of those fails this job while the image scan passes.

**Action pin discipline (same rule as cosign).** Every third-party
action in the new steps is SHA-pinned with the human-readable tag in
a trailing comment: `anchore/sbom-action@…` (v0.24.3),
`aquasecurity/trivy-action@…` (v0.36.0),
`github/codeql-action/upload-sarif@…` (v4.39.1),
`actions/upload-artifact@…` (v7.0.2). Renovate / Dependabot bumps
these on the same review cadence as `sigstore/cosign-installer`.

### Cross-repo deploy trigger (Task #51) — RETIRED 2026-07-17

> **Retired.** `image.yml` sends no `repository_dispatch` event. The image
> is still built, signed, attested, and scanned on every main/tag push;
> consumers roll forward by tracking new GHCR tags / GitHub Releases.

### Flaky tests

A flaky test is a test that sometimes fails with no code change. It gets
no skip, no sleep, no longer timeout, no higher database wait time and
no retry until it is green. Those hide the fault, and the fault may be
real in the product. Find the cause and fix it. If the cause cannot be
found, delete the test and write down why: what was tried, how often it
failed, and which other test covers the same behaviour.

Three examples. "database is locked" in the console tests came from a
background readiness check that outlived its test (#1776); the fix was
to reset it after every test. "database is locked" in
`test_feed_stream_ends_with_login.py` came from the announcement stream
cancelling a read in the middle of a statement; the fix was to run
each archive read in its own task, so a cancel stops the wait but never
the statement. "database is locked" in `test_auth_config.py` came from
a background loop cancelled in a query when the app stopped: its cursor
stayed open, so the closed connection kept its read lock until the
garbage collector ran. Now every SQLite connection closes its open
cursors when it closes (`db/engine.py`). Start by running the failing test file with
the files of its CI shard, several times, with the CPU busy.

## Known issues

`/ready` returns 503 until every registered probe passes. After Task
#27 the lifespan hook registers five probes: Keycloak, Vault, the
DB-migration-state probe, broadcast (Valkey) and docs backends (an
unconfigured optional docs backend is skipped, never failed). A running app needs Keycloak's JWKS endpoint
reachable, Vault's `/sys/health` reachable + unsealed, **and** the
PostgreSQL database reachable with an `alembic_version` row matching
the on-disk Alembic head. T28 lands the first migration (`0001`); a
deployment that has not yet run `alembic upgrade head` will see the
probe report `ok=False` with `current=None head=0001` until the
migration runner (T29) catches up. Helm charts pointing their
kubernetes readiness probe at `/ready` before all three dependencies
are provisioned will see pods stay `NotReady` — by design.

Vault hvac calls are synchronous (the library is built on `requests`)
but the backplane is async-first. Every hvac call from
`auth/vault.py` runs through `asyncio.to_thread` to avoid blocking
the event loop. v0.2 may move to a native async Vault client when one
of acceptable maturity emerges, or to per-operator token caching to
reduce login pressure under higher load.

`authlib.jose` emits an `AuthlibDeprecationWarning` at first import,
recommending `joserfc` (the same maintainer's clean rewrite). The
warning shows up once in every pytest run because authlib's own
`authlib/deprecate.py` calls `warnings.simplefilter("always",
AuthlibDeprecationWarning)` at import time, overriding any nested
`warnings.catch_warnings()` context. We intentionally leave the
warning visible — it's the migration breadcrumb for the v0.2
`joserfc` switch — and the published API stays stable until
authlib 2.0.

The `Authorization` / `Cookie` / `X-API-Key` redaction guarantee in
`RequestContextMiddleware` is enforced *by omission*: the middleware
never logs request headers at all in v0.1. If a future Initiative
adds header logging, it must filter through `SENSITIVE_HEADERS`
explicitly — there is a regression test
(`tests/test_observability.py::test_sensitive_headers_never_leak_into_logs`)
that asserts no header value ever leaks, but the test only catches
the three named headers, so the contract relies on the omission
discipline rather than a denylist.

`prometheus_client>=0.21` exposes `CONTENT_TYPE_LATEST` as
`text/plain; version=1.0.0; charset=utf-8`. The `/metrics` route
intentionally pins `CONTENT_TYPE_PLAIN_0_0_4` instead, because
version 0.0.4 is supported by every Prometheus deployment in the
wild and Goal #11's acceptance criterion specifies it. When the
ecosystem catches up to the 1.0.0 format, the constant in
`metrics.py` is the one knob to turn.

## References

- ADR 0004 — Stack choice (Python backplane + Go CLI)
- Task #18 — this chassis bootstrap
- Task #19 — public health + version + readiness endpoints
- Task #20 — observability primitives (`/metrics`, structlog, middleware)
- Task #22 — Keycloak JWT validation + readiness probe
- Task #23 — Vault OIDC forward-auth client + readiness probe
- Task #24 — Federation-proof `/api/v1/health` + operator-identity propagation
- Task #25 — Federation-chain failure-mode test suite + always-on secret-leak sweep
- Task #27 — PG connection pool + Alembic wiring + DB-migration-state readiness probe
- Task #28 — Audit table schema + synchronous audit-write middleware
- Task #29 — Migration runner entrypoint + CI guard rejecting destructive migration patterns
- Task #32 — Multi-stage Dockerfile finalized + multi-arch buildx (linux/amd64 + linux/arm64); base image digest-pinned
- Task #33 — GHCR image push workflow (`.github/workflows/image.yml`)
- Task #34 — Cosign keyless signing of pushed images via GitHub Actions OIDC (per ADR 0006)
- Task #51 — `repository_dispatch` to a consumer repo on main image push (retired)
- [OCI image-spec annotations](https://github.com/opencontainers/image-spec/blob/main/annotations.md)
- [Sigstore cosign keyless signing overview](https://docs.sigstore.dev/cosign/signing/overview/)
- [Sigstore CI quickstart (GitHub Actions OIDC)](https://docs.sigstore.dev/quickstart/quickstart-ci/)
- [`sigstore/cosign-installer`](https://github.com/sigstore/cosign-installer) action
- [Docker buildx multi-platform builds](https://docs.docker.com/build/building/multi-platform/)
- [SQLAlchemy 2.x async overview](https://docs.sqlalchemy.org/en/20/orm/extensions/asyncio.html)
- [SQLAlchemy 2.x pool / pre-ping disconnect handling](https://docs.sqlalchemy.org/en/20/core/pooling.html#disconnect-handling-pessimistic)
- [Alembic async migrations cookbook](https://alembic.sqlalchemy.org/en/latest/cookbook.html#using-asyncio-with-alembic)
- [asyncpg driver](https://magicstack.github.io/asyncpg/)
- [testcontainers-python](https://testcontainers-python.readthedocs.io/)
- [FastAPI tutorial](https://fastapi.tiangolo.com/tutorial/)
- [FastAPI lifespan API](https://fastapi.tiangolo.com/advanced/events/)
- [FastAPI dependencies (`Depends`)](https://fastapi.tiangolo.com/tutorial/dependencies/)
- [Starlette middleware (pure ASGI vs BaseHTTPMiddleware)](https://www.starlette.io/middleware/)
- [structlog contextvars](https://www.structlog.org/en/stable/contextvars.html)
- [prometheus_client](https://github.com/prometheus/client_python)
- [authlib JOSE / JWT docs](https://docs.authlib.org/en/latest/jose/jwt.html)
- [hvac JWT/OIDC auth](https://python-hvac.org/en/stable/usage/auth_methods/jwt-oidc.html)
- [Vault `/sys/health` HTTP API](https://developer.hashicorp.com/vault/api-docs/system/health)
- [respx mock router](https://lundberg.github.io/respx/)
- [Hypothesis settings (`derandomize`)](https://hypothesis.readthedocs.io/en/latest/reference/api.html#hypothesis.settings)
- [OIDC core — token validation](https://openid.net/specs/openid-connect-core-1_0.html#TokenResponseValidation)
- [uv project structure](https://docs.astral.sh/uv/concepts/projects/)
- [uv production Docker pattern](https://docs.astral.sh/uv/guides/integration/docker/)
