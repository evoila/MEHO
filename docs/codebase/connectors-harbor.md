# Connector: harbor (Harbor 2.x)

## Overview

The `harbor` connector is the hand-rolled `HttpConnector` subclass that
dispatches Harbor REST operations under the
`(product="harbor", version="2.x", impl_id="harbor-rest")` registry triple.
G3.5-T7 (#619) shipped the skeleton — HTTP Basic auth, fingerprint, probe, and
the G0.6 dispatch shim. G3.5-T9 (#621) added the robot lifecycle typed ops
(`harbor.robot.create` / `harbor.robot.delete`) and the `credential_mint` G6
broadcast classifier. G3.5-T10 (#622) added the `meho harbor …` CLI verb tree
(`cli/internal/cmd/harbor/`), the real-container E2E test against
`goharbor/harbor-core:v2.11.0`, and `docs/cross-repo/harbor-onboarding.md`.
Wave-2 (#2857) adds `harbor.artifact.vulnerabilities` — a standalone typed
read for the per-artifact CVE list behind `harbor.artifact.info`'s
`scan_overview` severity counts. Wave-2 (#2858) adds two more standalone
typed storage-quota reads — `harbor.project.summary` (per-project quota/usage
occupancy) and `harbor.quota.list` (fleet-wide project quotas) — and fixes the
`harbor.project.info` overpromise: the vendor Harbor 2.11 `Project` object
carries no `quota` or `chart_count` field, so those claims were dropped
from its `llm_instructions` and repointed at `harbor.project.summary`.

**#2856** converted the 9-op read core from the original ingested-curation
apparatus (a retired `core_ops.py` whose ops only dispatched once a per-deploy
`meho connector ingest` populated the catalog) to **typed** ops
(`source_kind="typed"`) that dispatch on a fresh boot with zero catalog ingest.
This mirrors the NSX (#2302) and SDDC Manager (#2306) conversions under Task
#2358 and closes Goal #2247's per-deploy catalog-state failure class for
Harbor: on a live deploy the whole read surface — and the CLI verbs over it —
now works without any ingest step.

Source: `backend/src/meho_backplane/connectors/harbor/`.

## Key types

- **`HarborConnector`** (`connector.py`) — `HttpConnector` subclass.
  Class attributes: `product="harbor"`, `version="2.x"`,
  `impl_id="harbor-rest"`, `supported_version_range=">=2.0,<3.0"`,
  `priority=1`. The priority outranks a future `GenericRestConnector`
  auto-shim (priority=0) defensively if both somehow register for the same
  triple. The connector hosts the bound-method handlers the dispatcher
  resolves and binds to the per-process instance at dispatch time: the 9
  read shims (`about` / `health` / `project_list` / `project_info` /
  `repository_list` / `repository_info` / `artifact_list` / `artifact_info`
  / `robot_list`, each delegating to a `typed_reads` body), the two robot
  writes (`robot_create` / `robot_delete`), the standalone
  per-artifact CVE detail read, and the two standalone
  storage-quota reads (`project_summary` / `quota_list`).
- **`HarborTargetLike`** (`session.py`) — runtime-checkable Protocol capturing
  the minimum target shape the connector reads: `id`, `tenant_id`, `name`,
  `host`, `port`, `secret_ref`, and `auth_model`. `id` and `tenant_id` form
  the cache key for credentials and HTTP clients. No `sso_realm` field — Harbor sends
  `username:password` as-is; no realm suffix is appended.
- **`HarborCredentialsLoader`** (`session.py`) — async callable type resolving
  a `(target, operator)` pair to `{"username": ..., "password": ...}`. The
  `operator: Operator` carries the dispatched identity so the live loader
  reads the per-target secret under the operator's JWT. Injectable on
  connector construction (`HarborConnector(credentials_loader=...)`) so unit
  and integration tests override the default Vault loader.
- **`load_credentials_from_vault`** (`session.py`) — default loader. Performs a
  live operator-context Vault KV-v2 read of `target.secret_ref` under the
  operator's identity, delegating to the shared `load_basic_credentials` helper
  (G3.9-T2 #941, wired in G3.10-T1 #945). Returns the service-account
  `{"username": ..., "password": ...}` pair.
- **`HARBOR_PRODUCT` / `HARBOR_VERSION` / `HARBOR_IMPL_ID` / `HARBOR_CONNECTOR_ID`**
  (`__init__.py`) — the `Final` connector-triple constants
  (`"harbor"` / `"2.x"` / `"harbor-rest"` / `"harbor-rest-2.x"`), relocated
  from the retired `core_ops` module (#2856) — the same placement the NSX and
  SDDC Manager packages use.
- **`HARBOR_TYPED_OPS`** (`typed_ops.py`) — tuple of 9 `HarborTypedOp` entries,
  the whole audited read core: system info, health, project list/info,
  repository list/info, artifact list/info, robot list. Each carries the
  dot-form `op_id`, the `handler_attr` (the `HarborConnector` method name),
  `summary` / `description`, `parameter_schema`, `response_schema`,
  `group_key`, `tags`, `safety_level="safe"`, `requires_approval=False`, and
  the `llm_instructions` blob (moved verbatim from the retired
  `HARBOR_CORE_OPS`).
- **`HARBOR_TYPED_WHEN_TO_USE_BY_GROUP`** (`typed_ops.py`) — the curated
  `when_to_use` blurb per group (`harbor-system`, `harbor-projects`,
  `harbor-repositories`, `harbor-artifacts`, `harbor-robots`), moved verbatim
  from the retired `HARBOR_CORE_GROUPS`. `register_typed_operation` requires a
  non-empty string whenever a `group_key` is set.
- **`register_harbor_typed_operations`** (`typed_ops.py`) — async lifespan
  registrar that upserts every op in `HARBOR_TYPED_OPS` into
  `endpoint_descriptor` (`source_kind="typed"`). Resolves each op's bound
  method via `getattr(HarborConnector, op.handler_attr)`. Idempotent across
  pod restarts.
- **`typed_reads.py`** — the read op bodies
  (`harbor_about_impl` … `harbor_robot_list_impl`), each an
  `async def f(connector, operator, target, params)` that builds the path
  from a `_paths.py` template with `fill_path` (each `{var}` segment is
  percent-encoded with `encode_segment`), forwards optional query params (`_query`, presence-based
  so a `public=false` is not dropped), and calls `connector._get_json`. Also
  holds `HARBOR_READ_LLM_INSTRUCTIONS` — the per-op `llm_instructions` blobs
  co-located here (for the connector's file-length budget) and consumed by
  `typed_ops.py`.
- **`register_harbor_robot_operations`** (`ops.py`) — async lifespan registrar
  that upserts `harbor.robot.create` and `harbor.robot.delete` (also
  `source_kind="typed"`). Idempotent.
- **`register_harbor_artifact_operations`** (`ops.py`) — async lifespan
  registrar that upserts the standalone typed read `harbor.artifact.vulnerabilities`
  (#2857) into `endpoint_descriptor` (group `harbor-artifacts`, `safety_level=safe`,
  no approval). Same lifespan/idempotency contract as the robot registrar; queued
  separately in `__init__.py`.
- **`register_harbor_project_quota_operations`** (`ops.py`) — async lifespan
  registrar that upserts the wave-2 standalone typed reads
  `harbor.project.summary` and `harbor.quota.list` (#2858) into
  `endpoint_descriptor` (group `harbor-projects`, `safety_level=safe`, no
  approval). Same lifespan/idempotency contract as the robot registrar;
  queued separately in `__init__.py`.

## Target form declarations

`HarborConnector` declares one credential way, `basic`, with the fields
`username` and `password` (both required, `password` hidden). The test read
is `harbor.project.list`. See
[connector-target-form.md](connector-target-form.md).

## Control flow

### Registration

1. Lifespan calls `_eager_import_connectors()` in
   `meho_backplane/connectors/registry.py`, which walks every
   `connectors/<product>/` subpackage in name-sorted order.
2. Importing `meho_backplane.connectors.harbor` triggers the module-level
   `register_connector_v2(product="harbor", version="2.x", impl_id="harbor-rest", cls=HarborConnector)`
   call (plus a `("harbor", "", "")` wildcard fallback), and queues four
   typed-op registrars via `register_typed_op_registrar`:
   `register_harbor_typed_operations`, `register_harbor_robot_operations`,
   `register_harbor_artifact_operations`, and
   `register_harbor_project_quota_operations`.
   The import also loads `op_classes.py`, which declares
   `harbor.robot.create` as `credential_mint` for the broadcast classifier,
   `ops_robot_create_preview.py`, which registers the approval card preview
   of `harbor.robot.create`, `ops_robot_delete_preview.py`, which
   registers the preview builder for `harbor.robot.delete`, and
   `ops_robot_vault.py`, which registers the `vault_target` params check and
   permission preflight of `harbor.robot.create`.
3. At lifespan startup `run_typed_op_registrars` invokes the queued registrars,
   landing the 12 read + 2 write descriptor rows before the first dispatch. No
   `meho connector ingest` is required — the read core dispatches on a fresh
   boot with zero catalog state.

### Typed read dispatch

`call_operation` / `dispatch` resolves the target → `HarborConnector`, looks up
the `source_kind="typed"` descriptor for the dot-form `op_id`, resolves the
persisted `handler_ref` (`…connector.HarborConnector.<method>`) to the bound
method, and calls it. The read shim delegates to its `typed_reads` body, which
issues `connector._get_json(target, path, operator=operator, params=query)` on
the connector's own HTTP-Basic-authenticated client. Harbor list endpoints
return a bare JSON array (no `results` / `elements` envelope); a large array is
reduced to a JSONFlux handle by the dispatcher's default reducer.

Harbor answers one page (10 rows when no `page_size` is sent), and a bare
array cannot say that more rows exist. So the four list reads (`project`,
`repository`, `artifact`, `robot`) go through `_list_rows`: with no `page` in
the call they read page after page (100 rows each) until a page holds fewer
rows than asked for, and stop with `HarborListError` after 50 pages, or when a page repeats the one before.
With a `page` they read that one page. An answer that is not a JSON array of
objects raises `HarborListError` instead of passing as an empty or partial
list. `page_size` is 1 to 100 (Harbor's largest page). `harbor.quota.list`
reads one page and returns `complete`: `false` when that page is full; a
quota answer that is not a JSON array of objects raises `HarborListError`
too.

`encode_segment` refuses a value that is not one safe path part with
`HarborPathValueError`: empty, `.` or `..`, a control character, `\`, or
an encoded `.`, `/` or `\` (`%2e`, `%2f`, `%5c`). Only a `repository_name`
(`encode_segment(..., nested=True)`) may hold `/`, and then each part
between the slashes is checked the same way. `fill_path` refuses an empty,
`.` or `..` value too. Percent-encoding keeps `/`, `?`, `#` and `%` inside
one path part but leaves dots alone, and the HTTP client resolves a `..`
part before it sends: a `project_name` of `..` would turn a repository list
of one project into `GET /api/v2.0/repositories`, the list across all
projects.

### Per-target credentials + HTTP Basic auth

Harbor uses HTTP Basic auth — no session cookie or XSRF token is established.
Two account forms are supported:

- **Admin account**: plain username (e.g. `"admin"`).
- **Robot account**: Harbor-formatted username (e.g. `"robot$project+name"`
  for a project-scoped robot or `"robot$name"` for a system-level robot).

Both forms are stored verbatim in Vault under `target.secret_ref`. The
connector passes the stored username through unchanged in the Basic auth header.

1. `HarborConnector.auth_headers(target, operator)` is called. The
   `operator: Operator` is the dispatched identity threaded down from the op
   handler (the operator-context Vault read).
2. `_load_credentials(target, operator)` acquires the per-instance
   `asyncio.Lock` and checks the `_creds_cache` dict. The key is
   `(tenant_id, id, secret_ref)` from `target_secret_cache_key`. A cached entry is used only
   when this caller's own Vault read of the target's secret already passed
   once in this process (`SecretReaders`). Otherwise it calls the loader
   with `(target, operator)`. The synthesised system operator always runs
   the loader.
3. The loader (default: `load_credentials_from_vault`; injectable in tests)
   returns `{"username": ..., "password": ...}`.
4. The result is cached and a `harbor_credentials_loaded` log event is emitted.
5. `_basic_auth_header(username, password)` returns `"Basic <base64>"`, and
   `auth_headers` returns `{"Authorization": "Basic <base64>"}`.

A raw `401` on a downstream read propagates as `httpx.HTTPStatusError` to the
dispatcher's credential-recovery arm, which evicts the cached credentials via
the connector's public `invalidate_credentials` hook (#2396) and re-dispatches
once.

### fingerprint() / probe()

`fingerprint()` reads `GET /api/v2.0/systeminfo` and splits `harbor_version`
(e.g. `"v2.11.0-abc1234"`) on the first `-` into separate `version` + `build`;
`extras["auth_mode"]` carries the Harbor auth mode. `probe()` reads
`GET /api/v2.0/health` and maps each `component.status` to a single `ok`
boolean (all `"healthy"` → `ok=True`; otherwise `reason` lists the unhealthy
components). Unlike the SDDC Manager / NSX precedents that delegate `probe()`
to `fingerprint()`, Harbor's health endpoint is the purpose-built reachability
surface covering subsystem state `systeminfo` does not expose. `harbor.about`
and `harbor.health` expose these same two reads as operator-callable typed ops.

### robot_create / robot_delete

Both robot writes register in the `robot` group (not `harbor-robots`).

`robot_create` takes an optional `access` list (`pull`, `push`; default both,
so old callers are unchanged). `["pull"]` makes a pull-only robot. Delete is not
offered. A `credential_mint` op gets no plain parameter echo on the approval
card, so `ops_robot_create_preview.py` builds its own card: robot name,
project, level, duration and the effective `access` (the default shows as
push and pull). It reads only the call params and holds no secret. The handler
and the card use the same `robot_access_actions` helper, so the card shows
what Harbor gets.

`robot_create` (op `harbor.robot.create`) is classified `credential_mint`.
The connector declares this class in `op_classes.py` with
`declare_op_classes`, and `classify_op` in `broadcast/events.py` reads it
first. The broadcast collapses to aggregate-only so the minted secret never
appears in the SSE stream, and the audit row's raw copy has the `secret`
value replaced. It registers `safety_level="dangerous"`, tagged
`write`/`credential-mint`, with `requires_approval=True`: minting a robot
credential gives out new access, so a human `tenant_admin` dispatch waits at
`awaiting_approval` until a person approves it. `op_classes.py` also
marks it with `declare_per_call_approval`; since release 0.50 that mark no
longer decides. Since release 0.50, a standing grant or a run approval covers it by its risk level in force, up to `dangerous` ([policy.md](policy.md), "The decision of a call").

**`vault_target` (required).** Harbor shows the robot secret only once,
and the answer of an operation that makes a credential never holds the
secret. So `robot_create` needs `vault_target` (`vault:<path>#<field>`, the
form `secret.move` uses; the path is below the default KV v2 mount). The code
is in `ops_robot_vault.py`:

- A call without `vault_target` is refused by the params check before Harbor
  is asked and before it can wait for approval. The refusal says in one
  sentence how to set it.
- Before the Harbor call, the handler checks the form and the tenant scope of
  the path. A bad target stops the call before a robot exists.
- The handler merges the secret into that Vault item (`vault.kv.patch`; when
  the item is missing, `vault.kv.put` with `cas=0`). Other fields stay.
- The answer holds `id`, `name`, `status="stored"`, `stored_to`,
  `value_fingerprint` and `length`. It has no `secret`.
- When the Vault write fails, or Harbor's answer has no secret, the handler
  deletes the new robot, because its secret would be lost. It returns an
  error result with `error_code="robot_secret_not_stored"`, `robot_id` and
  `robot_deleted` (true or false). The caller's answer and the audit row both
  hold these fields. When the caller is blocked while the call runs, the
  answer is the block refusal. It names the robot id when the robot was not
  deleted. The error names the exception class only, never the
  secret.
- The approval request shows `secret_goes_to`: the Vault mount, path and
  field, and a note that an existing value in that field is replaced.
- Park time: a params check refuses a wrong form as `invalid_params`, and a
  permission preflight asks Vault (`sys/capabilities-self`) whether the write
  will be denied. A check that fails (for example, Vault refuses the login)
  counts as denied too. Then the call is refused with
  `write_capability_denied` and no approval card is made.

`robot_delete` (op `harbor.robot.delete`) registers
`safety_level="destructive"` + `requires_approval=True`, tagged
`write`/`destructive`. Re-creating a deleted robot mints a new secret, so
every consumer that still uses the old credential breaks. So the delete runs
only through preview → wait for approval (bound to the preview hash, with a
blast-radius statement) → approval by a different person → audited resume. A
bare dispatch is refused with `preview_binding_required`. The park-time blast radius
(`ops_robot_delete_preview._harbor_robot_delete_preview`, params-derived — no
live call) names the robot `{id, project, level}` + its project association,
with `irreversibility="recreatable_new_secret"`. Right before the delete, the
handler reads the robot (`GET /api/v2.0/robots/{robot_id}`) and checks it with
`robot_scope.check_robot_in_project`: the robot must be `level=project` and
every permission must be on the project named in the call. A system robot or a
robot of another project raises `RobotOutsideProjectError`, and no `DELETE` is
sent. So the delete removes only the robot of the project on the approval card.
`classify_op` puts
`robot.delete` in `write` (full-detail broadcast), unlike the `credential_mint`
`robot.create`; the risk level does not change the broadcast redaction. Both forward the dispatched `operator`
through `auth_headers` → `_load_credentials` for the operator-context Vault
read and use non-retried HTTP calls (Harbor write endpoints are non-idempotent).

### artifact_vulnerabilities(operator, target, params)

Typed op handler for `harbor.artifact.vulnerabilities` (#2857) — the per-CVE
list behind `harbor.artifact.info`'s `scan_overview` (which
carries severity **counts** only). Classified `read` (`classify_op`;
`.vulnerabilities` is a `_READ_SUFFIXES` entry, so the broadcast sensitivity
matches its `harbor.artifact.info` sibling rather than falling through to the
full-detail `other` class). `safety_level=safe`, no approval.

Like the robot handlers, the signature carries `operator: Operator` so the
dispatched operator threads in and is forwarded to `auth_headers` →
`_load_credentials` for the operator-context Vault read.

1. Percent-encodes `project_name`, `repository_name`, `reference` with
   `quote(value, safe="")` — the OpenAPI simple-style encoding the generic
   dispatcher uses for `harbor.artifact.info`, so a nested `repository_name`
   slash (`team/nginx` → `team%2Fnginx`) and a `sha256:` reference colon
   (`→ %3A`) never change the path structure.
2. Calls `_request_json(target, "GET", path, operator=operator,
   extra_headers={"X-Accept-Vulnerabilities": "application/vnd.security.vulnerability.report; version=1.1"})`.
   `_request_json` (not `_get_json`) is used because `_get_json` does not
   forward per-call headers; GET stays idempotent, so the tenacity retry still
   applies.
3. Unwraps the MIME-keyed `HarborVulnerabilityReport` (Harbor keys the report
   by the resolved media type, mirroring `scan_overview`; a bare already-unwrapped
   report is tolerated) and projects each native `VulnerabilityItem` to
   `{id, package, version, fix_version, severity, description, links}`. Field
   names follow the pluggable-scanner-spec v1.1 (`id` / `fix_version` /
   `description`), **not** the Harbor Security-Hub `VulnerabilityItem` spellings
   (`cve_id` / `fixed_version` / `desc`).
4. Returns `{severity, scanner, generated_at, vulnerabilities: [...]}`.
   `vulnerabilities` is the single set-shaped field, so the dispatcher's
   JSONFlux reducer materialises it into a result handle when a real image's
   CVE list crosses the ~50-row / 4 KB threshold (postulate 6). A named-CVE
   lookup means paging that handle with `result_query(handle_id, offset,
   limit)` and scanning the rows client-side (no server-side filtering). A
   never-scanned artifact returns
   Harbor 404 → `httpx.HTTPStatusError` → `connector_error`.

### project_summary(operator, target, params)

Typed op handler for `harbor.project.summary` (#2858) — a project's
storage-quota occupancy. Classified `read` (`classify_op`; `.summary` is a
`_READ_SUFFIXES` entry, so its broadcast sensitivity matches the
`harbor.project.info` sibling rather than falling through to the full-detail
`other` class).
`safety_level=safe`, no approval. Like the robot handlers, the `operator`
signature threads the dispatched operator to `auth_headers` →
`_load_credentials` for the operator-context Vault read.

1. Percent-encodes `project_name` with `quote(value, safe="")`.
2. Calls `_request_json(target, "GET",
   "/api/v2.0/projects/{name}/summary", operator=operator,
   extra_headers={"X-Is-Resource-Name": "true"})`. `_request_json` (not
   `_get_json`) forwards the per-call header; the header makes Harbor resolve
   the path segment as a project *name* even when it looks numeric (the vendor
   default treats a numeric segment as an id). GET stays idempotent, so the
   tenacity retry still applies.
3. Projects the native `ProjectSummary` to
   `{repo_count, quota: {hard, used}, member_counts}`. `quota.hard`/`quota.used`
   are `ResourceList` maps (`storage` in bytes; hard `-1` = unlimited); the
   proxy-only `registry` field is dropped. **This is the quota
   `harbor.project.info` does not carry** — the vendor `Project` object has no
   `quota` field.

### quota_list(operator, target, params)

Typed op handler for `harbor.quota.list` (#2858) — fleet-wide project storage
quotas, the "which projects are near quota" read. Classified `read` (`.list`
suffix), `safety_level=safe`, no approval. `operator` threads the same way.

1. Builds the query `{reference: "project", sort, page, page_size}`.
   `reference=project` is fixed (project quotas are the only reference type in
   the stable Harbor 2.x line); `sort` defaults to `-used.storage` (fullest
   projects first).
2. Calls `_get_json(target, "/api/v2.0/quotas", operator=operator,
   params=query)` — idempotent GET with query params, no per-call header.
3. Projects each native `Quota` to `{id, ref, hard, used}` and returns a
   **bare list**. `ref` is the project reference (`{id, name, owner_name}`);
   `hard`/`used` are `ResourceList` maps (`storage` in bytes). The dispatcher's
   JSONFlux reducer materialises the list into a result handle when the fleet
   crosses the ~50-row / 4 KB threshold (postulate 6); a "projects over N bytes
   used" question means paging that handle with `result_query(handle_id,
   offset, limit)` and comparing rows client-side (no server-side filtering).

### execute() shim

`execute()` synthesises a system `Operator` and delegates to
`meho_backplane.operations.dispatch(connector_id="harbor-rest-2.x", ...)`.
Post-G0.6 callers (CLI verbs, MCP `call_operation`, `/api/v1/operations/call`)
construct a real `Operator` and call `dispatch` directly — they do not use this shim.

## Dependencies

- **httpx 0.28.1** — async HTTP client with per-target pooling and retry decorator.
  `_get_json` (retried GET) backs the 9 reads; `_post_json` (non-retried POST)
  backs `robot_create`; `_http_client` + `client.request("DELETE", …)` backs
  `robot_delete`.
- **tenacity 9.1.4** — retry logic for idempotent GET requests (3 retries,
  exponential backoff, 5xx + connection errors only). Robot lifecycle writes
  do not use tenacity on purpose — those endpoints are not safe to run twice.
- **structlog** — structured logging for credential load + registrar events.
- **`meho_backplane.connectors.adapters.http.HttpConnector`** — base class
  providing `_get_json`, `_post_json`, `_http_client`, and `aclose`.
- **`meho_backplane.connectors.schemas`** — `FingerprintResult`, `ProbeResult`,
  `OperationResult`, `AuthModel`.
- **`meho_backplane.operations.typed_register`** — `register_typed_operation`,
  `register_typed_op_registrar`, `run_typed_op_registrars`, `derive_handler_ref`.
- **`meho_backplane.broadcast.events`** — `classify_op` returns `read` for
  all 12 reads (via the `.about` / `.health` / `.list` / `.info` /
  `.summary` read suffixes, plus the suffix of the artifact CVE read) and
  `credential_mint` for `harbor.robot.create` (declared in `op_classes.py`).

## The read-only core ops

All register under `connector_id="harbor-rest-2.x"` as `source_kind="typed"`
and dispatch on a fresh boot with zero catalog ingest. The first 9 rows below
are the audited read core (`HARBOR_TYPED_OPS`, via
`register_harbor_typed_operations`); the `harbor.artifact.vulnerabilities` row
(#2857) is a **standalone typed read** registered separately in `ops.py` via
`register_harbor_artifact_operations`, and the `harbor.project.summary` /
`harbor.quota.list` rows (#2858) are **standalone typed reads** registered via
`register_harbor_project_quota_operations` — all read-only like the core, but
not one of the 9.

| Op id | Group | Vendor path (Harbor 2.x) |
|---|---|---|
| `harbor.about` | `harbor-system` | `GET /api/v2.0/systeminfo` |
| `harbor.health` | `harbor-system` | `GET /api/v2.0/health` |
| `harbor.project.list` | `harbor-projects` | `GET /api/v2.0/projects` |
| `harbor.project.info` | `harbor-projects` | `GET /api/v2.0/projects/{project_name_or_id}` |
| `harbor.repository.list` | `harbor-repositories` | `GET /api/v2.0/projects/{project_name}/repositories` |
| `harbor.repository.info` | `harbor-repositories` | `GET /api/v2.0/projects/{project_name}/repositories/{repository_name}` |
| `harbor.artifact.list` | `harbor-artifacts` | `GET …/repositories/{repository_name}/artifacts` |
| `harbor.artifact.info` | `harbor-artifacts` | `GET …/artifacts/{reference}` |
| `harbor.robot.list` | `harbor-robots` | `GET /api/v2.0/robots` |
| `harbor.artifact.vulnerabilities` *(standalone typed read, #2857)* | `harbor-artifacts` | `GET …/artifacts/{reference}/additions/vulnerabilities` |
| `harbor.project.summary` *(standalone typed read, #2858)* | `harbor-projects` | `GET /api/v2.0/projects/{project_name_or_id}/summary` |
| `harbor.quota.list` *(standalone typed read, #2858)* | `harbor-projects` | `GET /api/v2.0/quotas?reference=project` |
| `harbor.project.create` *(typed write, `dangerous` + approval)* | `harbor-projects` | `POST /api/v2.0/projects` |
| `harbor.artifact.copy` *(typed write, `dangerous` + approval)* | `harbor-artifacts` | `POST …/artifacts?from=` |

`harbor.project.create` (`ops_project_create.py`) creates a project from
`project_name`, `public` (default `false`, so private) and an optional
`storage_limit` in bytes. It is safe to run twice: Harbor answers `409` for a
taken name, and the handler returns `created: false` without a change. Any
other HTTP error is raised. The result names `harbor.project.info` as the
read back. Its tests are in `tests/test_connectors_harbor_project_create.py`.

`harbor.artifact.copy` (`ops_artifact_copy.py`) copies an image inside Harbor
from `from` (`<project>/<repository>@<digest>` or `:<tag>`) into `project` and
`repository`. Nothing is uploaded. It is safe to run twice: it reads the source
digest (for a tag), then reads the target by that digest. When the target holds
that digest, under any tag or none, it returns `copied: false` and sends no
copy. The copy itself names the source by digest (`from=<project>/<repository>@<digest>`),
so a tag that moves after the read cannot change what is copied. Harbor copies
the tags of the source image along with it. Only a
`404` counts as "not there"; any other failed read, a missing source, and any
copy error are raised. The result carries the `digest` and names
`harbor.artifact.list` as the read back. Its tests are in
`tests/test_connectors_harbor_artifact_copy.py`.

**Quota lives on the summary endpoint, not on `Project`**: `harbor.project.info`
(`GET /projects/{name}`) returns the vendor `Project` object, which has no
`quota` and no `chart_count` field. Per-project storage occupancy
(`quota.hard`/`quota.used` in bytes) comes from `harbor.project.summary`
(`GET /projects/{name}/summary`); the fleet-wide "which projects are near
quota" answer comes from `harbor.quota.list` (`GET /quotas`).

**Robot id + secret invariant**: `harbor.robot.list` returns each robot's
numeric `id` (needed for `harbor.robot.delete`) and never a `secret` — Harbor
only exposes secrets in the `POST` create response, and the read handler
returns Harbor's list payload verbatim. The unit and acceptance tests assert
this invariant explicitly.

**Spec-reconcile lane (#2990).** Every request path the connector dispatches
is declared once as a `_*_PATH` template constant in
[`_paths.py`](../../backend/src/meho_backplane/connectors/harbor/_paths.py)
(hoisted out of inline f-strings by #2990); each handler builds its concrete
path via `fill_path` (or uses a placeholder-free constant directly), and the
single `encode_segment` helper percent-encodes caller-controlled segments — so
these constants ARE the dispatched surface. The lane
[`test_connectors_harbor_spec_reconcile.py`](../../backend/tests/test_connectors_harbor_spec_reconcile.py)
(parse-only, in the required unit sweep; uniform skip when the shelf is
unconfigured) introspects those live constants and asserts all 16 hand-coded
`METHOD:/path` op_ids are served by the pinned `harbor-2.12` shelf spec
(`harbor-swagger.yaml` — `goharbor/harbor@v2.12.2` `api/v2.0/swagger.yaml`,
Apache-2.0). The spec is Swagger 2.0 (ingest rejects it, #2090), so the lane
extracts its own served set and folds the document's `basePath: /api/v2.0`
onto every path key; template placeholders carry the vendor's own parameter
names (`{project_name_or_id}` on the project detail / `/summary` routes,
`{project_name}` / `{repository_name}` / `{reference}` on the repository
sub-tree, `{robot_id}` on the robot read and delete). All 14 were served on the
first armed run — no repoints, no exclusions. The robot read before the delete
(`GET /api/v2.0/robots/{robot_id}`) is the 15th, the project create (`POST /api/v2.0/projects`) is the 16th, and the artifact copy (`POST …/artifacts`) is the 17th. Standard:
[`docs/decisions/spec-reconcile-guards-standard.md`](../decisions/spec-reconcile-guards-standard.md).

## CLI verbs

`cli/internal/cmd/harbor/` holds the `meho harbor …` verb tree. Every verb
calls `POST /api/v1/operations/call` with `connector_id="harbor-rest-2.x"`
already set. These verbs are for operators only; they are not MCP tools.

| Verb | Op id |
|---|---|
| `meho harbor about` | `harbor.about` |
| `meho harbor health` | `harbor.health` |
| `meho harbor project list` / `info <project_name>` | `harbor.project.list` / `harbor.project.info` |
| `meho harbor repository list <project_name>` / `info <project_name> <repository_name>` | `harbor.repository.list` / `harbor.repository.info` |
| `meho harbor artifact list <project_name> <repository_name>` / `info <project_name> <repository_name> <reference>` | `harbor.artifact.list` / `harbor.artifact.info` |
| `meho harbor robot list` | `harbor.robot.list` |
| `meho harbor robot create --name --project --vault-target [--duration]` | `harbor.robot.create` |
| `meho harbor robot delete --project --id` | `harbor.robot.delete` |
| `meho harbor operation search <query>` / `call <op_id>` | any op of the connector |

All verbs take `--target`, `--json`, and `--backplane`.
`robot create` defaults `--duration` to `-1` (never expires).
`robot delete` asks for a preview first and sends its hash, so the request
waits for approval. `operation call` takes `--params`
(inline JSON or `@<file>`) and `--preview-hash`. The three standalone reads
(the artifact CVE read, `harbor.project.summary` and
`harbor.quota.list`) have no own verb; use `meho harbor operation call`.

## Tests

- `tests/test_connectors_harbor_typed_reads.py` — unit tests (SQLite): each read
  dispatches typed with zero catalog state, path interpolation + query
  forwarding, `source_kind="typed"`, the robot id/secret invariant,
  `classify_op == "read"`, and the registration-shape invariants (safe,
  no-approval, read-only tag, `llm_instructions` canonical keys, no write op).
- `tests/test_connectors_harbor_spec_reconcile.py` — the #2990 real-spec
  reconcile lane: introspects the `_paths` template constants and asserts every
  hand-coded `METHOD:/path` is served by the pinned `harbor-2.12` Swagger 2.0
  spec (basePath-folded); the two offline guards (constant-set + op_id manifest)
  run unconditionally, the armed assertion skips clean without the shelf.
- `tests/acceptance/_harbor_canary_fixtures.py` — shared fixtures: runs the
  typed registrar, seeds a `Target`, respx-mocks the Harbor REST surface, and
  stubs the credentials loader.
- `tests/acceptance/test_g35_harbor_dispatch_smoke.py` — parametrised smoke over
  all 9 typed op ids with **no ingest fixture**; asserts `status='ok'`.
- `tests/acceptance/test_g35_harbor_jsonflux_force_handle.py` — JSONFlux
  force-handle seam test using `harbor.artifact.list` (bare JSON array shape,
  distinct from NSX/SDDC's pagination envelopes).
- `tests/test_connectors_harbor_cve.py` — unit tests for
  `harbor.artifact.vulnerabilities` (#2857): native-report projection (CVE id
  field present), the `X-Accept-Vulnerabilities` header, path-segment encoding
  parity with `harbor.artifact.info`, MIME-keyed / bare envelope unwrap, empty
  and 404 paths, `dispatch_typed` operator threading, and the `read`
  classification.
- `tests/test_connectors_harbor_quota.py` — unit tests for
  `harbor.project.summary` and `harbor.quota.list` (#2858): quota-byte
  projection, the `X-Is-Resource-Name` header, the `reference=project` +
  `-used.storage` default query, `dispatch_typed` operator threading, `read`
  classification, and the `harbor.project.info` overpromise fix (no `quota` /
  `chart_count` in the op's `llm_instructions` or the `Project` fixtures).
- `tests/test_connectors_harbor_auth.py` — HTTP Basic auth with admin and
  robot username forms, per-target credential isolation, the `auth_model`
  check, and the fingerprint / probe shapes.
- `tests/test_connectors_harbor_credread.py` — the full dispatch chain with
  the default (not injected) Vault loader, against an in-process fake Vault.
- `tests/test_connectors_harbor_robot.py` — `harbor.robot.create` /
  `harbor.robot.delete` handlers, operator threading into the Vault read,
  their broadcast classes, and the aggregate-only `credential_mint` payload.
- `tests/test_connectors_harbor_robot_create_preview.py` — the approval card
  of `harbor.robot.create` shows the effective access.
- `tests/test_connectors_harbor_robot_delete.py` — the `destructive` +
  approval rules of `harbor.robot.delete` and its park-time blast radius.
- `tests/integration/test_connectors_harbor_container.py` — env-gated real
  Harbor `v2.11.0` stack E2E: `harbor.about` + `harbor.robot.list` reads, and
  a robot create and a robot delete that each wait for approval and run
  after it, all `source_kind="typed"`.

## Known issues

- `load_credentials_from_vault` performs the live operator-context Vault read
  (G3.10-T1 #945) via the shared `load_basic_credentials` helper; all ops read
  the per-target service-account credential under the dispatched operator's
  identity. Tests can inject a custom loader.
- `harbor.robot.create` grants push + pull access on the named project only.
  System-level robot creation (`POST /api/v2.0/robots`) is out of scope.
- Robot secret rotation / refresh is out of scope — tracked as a follow-up.

## References

- Issues: #619 (G3.5-T7 skeleton), #621 (G3.5-T9 robot lifecycle +
  credential_mint classifier), #622 (G3.5-T10 CLI verbs + real-container E2E +
  harbor-onboarding.md), **#2856 (typed read-core conversion)**,
  the wave-2 per-artifact CVE detail read,
  #2858 (wave-2 storage-quota reads `harbor.project.summary` /
  `harbor.quota.list` + `harbor.project.info` overpromise fix)
- Precedent: Task #2358 / Goal #2247 — the NSX (#2302) and SDDC Manager (#2306)
  typed-read conversions this task mirrors
- Initiative: #368 (G3.5 tier-2 batch), #2833 (connector read-op coverage wave 2)
- Harbor `getVulnerabilitiesAddition` + `acceptVulnerabilities` header:
  https://github.com/goharbor/harbor/blob/v2.11.0/api/v2.0/swagger.yaml
- Native report `VulnerabilityItem` shape (`id` / `fix_version` /
  `description`): goharbor/pluggable-scanner-spec v1.1
  (`application/vnd.security.vulnerability.report; version=1.1`)
- HttpConnector base: `backend/src/meho_backplane/connectors/adapters/http.py`
- Broadcast classifier: `backend/src/meho_backplane/broadcast/events.py` (`classify_op`)
- Handler resolution: `backend/src/meho_backplane/operations/_handler_resolve.py`
  (`import_handler`, `is_unbound_method`)
- Harbor 2.x API: https://goharbor.io/docs/2.11.0/build-customize-contribute/configure-swagger/
  (paths confirmed against `goharbor/harbor` tag `v2.11.0`, `api/v2.0/swagger.yaml`)
- Precedents: `connectors/nsx/` (typed_ops + typed_reads),
  `connectors/sddc_manager/` (typed reads + Basic-auth pattern),
  `connectors/vault/ops.py` (typed op registration)
