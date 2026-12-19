# `backend/src/meho_backplane/operations/ingest/` — spec ingestion

> Durable map of the spec-ingestion pipeline. Update in lock-step with
> code changes; stale entries are bugs.

## Overview

The spec-ingestion pipeline reads vendor API specifications (OpenAPI
3.0 / 3.1 in v0.2; GraphQL SDL / WSDL / proto deferred) and turns
each operation into a row in `endpoint_descriptor` (G0.6-T1) that the
dispatcher (G0.6-T5) and the agent's `search_operations` meta-tool
can resolve.

The pipeline is broken into work items per Initiative #389:

* **T1 — OpenAPI parser** (`ingest/openapi.py`). Pure-function. Input:
  a path or URL. Output: a list of `EndpointDescriptorProto`. No DB
  session, no LLM call.
* **T2 — `register_ingested_operations()`** (`ingest/register_ingested.py`).
  Bulk-upserts proto rows into `endpoint_descriptor` with
  `source_kind='ingested'`, `is_enabled=False`. Multi-spec merge
  (vCenter's `vcenter.yaml` + `vi-json.yaml` under one connector) via
  per-row `spec:<source>` tag marker. Body-hash skip-re-embed on
  unchanged rows (parallel to the `typed_register` precedent).
  Auto-registers a `GenericRestConnector` shim
  (`ingest/connector_registration.py`) against the v2 connector
  registry on first ingest of a `(product, version, impl_id)` triple;
  the shim raises `NotImplementedError` on `auth_headers` / `execute`
  until a per-G3.x Initiative replaces it with a hand-coded subclass.
  Commits **once per register call** — the whole spec is one unit of
  work, so a crash mid-batch rolls the helper-owned session back to
  zero rows instead of stranding retry-blocking debris (#2273); the
  embed pass runs inside that transaction. With a helper-owned
  session the process-local auto-shim (not part of the DB transaction)
  is registered only after the commit, so a refused import leaves no
  new class.
  An import never writes over a row that no import made. When an
  imported operation has the same key as a typed or composite row (for
  example a typed operation with an id of the form `GET:/path`), the
  import writes nothing for that operation. Its answer lists it in
  `refused_ops`, with a sentence that names the id. The other
  operations of the spec are imported as usual
  (`ingest/_upsert.py`, `upsert_one_operation`).
* **T3 — LLM-summarised grouping** (`ingest/llm_groups.py` +
  `ingest/_llm_grouping_internals.py` + `ingest/prompts/`). Two-pass
  LLM run: (1) propose 8–15 groups from the full op list, (2) assign
  each op to a group in batches of 50. Proposed groups land
  `review_status='staged'`; each per-op `group_id` is set in the same
  transaction as the audit row. The LLM is injected as the
  :class:`LlmClient` Protocol; tests inject a deterministic stub, and
  FastAPI lifespan startup wires the production Anthropic-backed client
  (#1386) — see [LLM-client wiring](#llm-client-wiring) below for the
  `ANTHROPIC_API_KEY` requirement that gates non-dry-run `--catalog`
  ingest on deployed backplanes.
* **T4 — Review-queue state machine** (`ingest/service.py`). Operators
  move connectors through `staged → enabled` (and `disabled` for
  regression rollback) before any op becomes dispatchable.
  The enable and disable cascades cover the connector's **ungrouped**
  descriptors (`group_id IS NULL`) too (#3681), so a full `enable` never
  strands ungrouped write/typed ops at default-deny, and `connector review`
  reports the ungrouped count (`ungrouped_op_count`) and lists each
  ungrouped op with its enabled state and safety level
  (`ungrouped_ops`, the `[ungrouped]` section of the CLI render, #3870).
  So `groups` plus `ungrouped_ops` is every op dispatch can serve.
* **T5–T7 — CLI / REST / MCP surfaces** that drive the pipeline. T6
  (REST routes) lands the seven `/api/v1/connectors*` endpoints —
  `POST /ingest`, `GET /` (list), `GET /{id}/review`, `PATCH
  /{id}/groups/{key}`, `PATCH /{id}/operations/{op_id:path}`, `POST
  /{id}/enable`, `POST /{id}/disable`. T6 also factors the
  cross-T5/T7-shared service layer
  (`IngestionPipelineService`, `list_ingested_connectors`,
  `api_schemas.*` Pydantic models) into the package so the CLI and
  admin MCP tools consume the same Python surface without hitting
  the network round-trip.
  * **T5 (#405)** — `meho connector ingest/list/review/edit-group/
    edit-op/enable/disable` cobra verb tree at
    `cli/internal/cmd/connector/`. Thin client over T6's REST routes;
    no service-layer access. Operator-facing role: tenant_admin for
    write verbs, operator for `list` / `review`. Enable/disable
    routes return HTTP 204 No Content — the CLI skips JSON decode
    on 204 and prints a success line.
  * **T7** — admin MCP tools (`meho_connector_*`) that wrap
    the same canonical service layer — no parallel service class, no
    parallel Pydantic models. `meho_connector_list` is on the default
    agent surface. The other connector tools are operator tools. A
    session lists them only when it asked for the `mcp:admin` scope
    and its role meets the tool's `required_role`.
* **T8 — vSphere canary.** This acceptance test ran the full pipeline
  against the vCenter REST spec. It left this repository with the VMware
  connectors in v0.44.0, and it ships with the VMware connector package.
* **T9 — Docs** (#409). Two new docs:
  [docs/architecture/spec-ingestion.md](../architecture/spec-ingestion.md)
  (canonical architecture reference) and
  [docs/cross-repo/connector-ingestion.md](../cross-repo/connector-ingestion.md)
  (operator runbook for adding a new vendor surface). Cross-link
  updates to `connectors.md` correction header and this codebase
  doc.

All T1–T8 substrate work merged to `main` before T9 (#409); the
pipeline is shipped and ready for per-G3.x consumer Initiatives
to drive ingestion against their target vendor surfaces.

### Catalog-driven REST ingest (G0.14-T9 / #1150)

`POST /api/v1/connectors/ingest` accepts a second request shape
beyond the explicit-quadruple `(product, version, impl_id, specs[])`:
a body of `{"catalog_entry": "<product>/<version>"}` resolves the
catalog entry server-side (`load_catalog().get(product, version)`)
and routes through the same `_run_ingest_with_http_mapping` path as
if the caller had supplied the resolved quadruple. The two shapes
are mutually exclusive — a `@model_validator(mode="after")` on
`IngestRequest` rejects mixed bodies with `catalog_entry_conflict`
(422) and empty bodies with `ingest_request_underspecified` (422)
per the T11 [error-message-shape](error-message-shape.md) convention.

Why server-side: a REST-native agent runtime (no shell-out to the
CLI) needs an actionable REST surface that mirrors the discoverable
`GET /api/v1/connectors/catalog` shape. Before #1150, only the CLI
could resolve a catalog entry; the REST endpoint required the
already-resolved quadruple. Moving the resolver server-side means
the CLI's `--catalog` flag is now a thin shell that POSTs the
catalog-driven body shape directly — one canonical resolution
path, no client-side catalog cache to drift against the server's
package data.

There are four pre-fetch catalog-side validation outcomes
(`catalog_entry_malformed`, `catalog_entry_not_found`,
`catalog_entry_typed_connector`, `catalog_entry_templated_upstream`).
Three of them use `build_catalog_entry_*_detail` helpers in
`error_envelopes.py`, so the REST 422 envelope can't drift from a
future MCP equivalent. The fourth, `catalog_entry_templated_upstream`,
builds its detail inline in `_reject_unusable_entry`
(`api/v1/connectors_ingest.py`).

The fifth catalog-side outcome surfaces at fetch time:
`catalog_entry_upstream_not_spec`. A catalog upstream URL can serve an
HTML page instead of a spec: the fetch succeeds with a 2xx response whose
`Content-Type` is `text/html`. `_load_spec_bytes` in `openapi.py`
checks `Content-Type` against an allow-list
(`application/json`, `application/yaml`,
`application/x-yaml`, `text/yaml`, `text/x-yaml`, `text/plain` for
`raw.githubusercontent.com` mirrors) and raises
`UpstreamNotSpecError`. The route maps it to HTTP 422 with the
`build_catalog_entry_upstream_not_spec_detail` envelope
(catalog reference, upstream URL, Content-Type, remediation: fetch
the spec manually, pass via the explicit-quadruple shape).
Explicit-quadruple requests that hit the same trap get the bare
`build_upstream_not_spec_detail` envelope without the
`catalog_entry` field.

In the public catalog, the typed rows (`vault/1.x`, `k8s/1.x`,
`bind9/9.x`) have no upstream. They are refused earlier with
`catalog_entry_typed_connector`, so they never reach the fetch path
that `UpstreamNotSpecError` guards. A connector package can bring its
own catalog rows (see below).

T1 produces the proto shape every other stage consumes; T2 is the
single write path into `endpoint_descriptor` for ingested rows; T3
groups them; T4 gates dispatchability behind operator review; T6
exposes the whole thing over HTTP with tenant_admin / operator RBAC.

### Shipped-spec / profile on-ramp (#1964 T1 #1975)

A catalog row may carry two optional fields naming MEHO-authored
package data instead of relying on a fetchable `upstream`:

* `spec_resource` — a `.yaml` / `.json` file under
  `meho_backplane.operations.ingest.specs` (constant
  `SPEC_RESOURCE_PACKAGE` in `catalog.py`).
* `profile_resource` — an `ExecutionProfile` document under
  `meho_backplane.connectors.profiles` (`PROFILE_RESOURCE_PACKAGE`).

Both resolve via `importlib.resources.files(...).joinpath(name)` — the
same wheel-and-source-portable shape `load_catalog()` uses for the
catalog YAML. The field validator pins each value to a single path
segment (no `/`, `\`, or `..`) so a resource name can't escape its
package root.

A connector package (a wheel that adds a folder under
`meho_backplane/connectors/`) can bring catalog rows of its own: its
folder's `__init__` calls the kit's `register_connector_catalog`, and
`load_catalog()` reads the package's YAML file with the built-in one.
The `spec_resource` and `profile_resource` of such a row name files in
the package's folder, not in the two resource packages above. So code
that reads a row's files uses `load_entry_spec(entry)` and
`load_entry_profile(entry)`, which look in the right place for either
kind of row (`entry.source_package` says which package brought it;
`None` is a built-in row). See
[connector-packages.md](connector-packages.md), "Bring catalog rows".

**Why:** some products have an `upstream` the backend can't
dereference (an HTML developer portal, or an appliance URL with the
host name in a template) — the `catalog_entry_upstream_not_spec` /
`catalog_entry_templated_upstream` 422s above. The on-ramp ships a
MEHO-authored spec as package data so catalog-driven ingest works
end to end without an operator hand-fetch.

**Route behaviour** (`_catalog_entry_specs` in `connectors_ingest.py`):
when a row carries `spec_resource`, the route reads the bytes via
`load_spec_resource()` and builds a single
`SpecSource(uri="spec:<resource>", content=<bytes>)`. Because
`content` is set, the ingest pipeline uses the bytes verbatim
(size-capped) and skips the fetch and its https and address checks — the
bytes are trusted MEHO package data, not a remote URL. A
`spec_resource` row is exempt from `_reject_unusable_entry`'s
typed-/templated-upstream 422s for the same reason (the whole point is
to serve products whose `upstream` is un-fetchable).

**Validator exemption:** a row carrying `profile_resource` is a
profile-backed row whose `requires_connector_class` names a synthesised
`ProfiledRestConnector` subclass materialised from the reviewed profile
(T5 #1971) — it need not pre-exist in the v2 registry when the
boot-time `validate_catalog_registry_coverage()` runs. Both the
class-presence (axis 1) and triple-registration (axis 2) checks skip
profile-backed rows.

**Boot-time dry-run parse:** `validate_shipped_artifacts()` (the fourth
boot guard in `main.py`, after the catalog parse, registry-coverage
check, and per-profile scheme load) walks every row and parses each
shipped artifact with the **same** parser the live path uses —
`parse_openapi(...)` for a spec, `ExecutionProfile.model_validate(...)`
+ `validate_execution_profile(...)` for a profile. A malformed shipped
artifact raises `CatalogError` and crashes the lifespan (CI's app-boot
smoke fails) rather than 500-ing the first `--catalog` ingest that
touches the row. Parsing a spec with the real parser — not a cheap
YAML well-formedness check — is deliberate: a spec that decodes but has
no `paths`, a wrong OpenAPI version, or an unsupported `$ref` is
exactly the "ships fine, fails at ingest" bug this guard catches.

**Packaging:** the two resource dirs live inside the package tree
under `src/meho_backplane/`, so hatch's `packages` glob already
collects their data files into the wheel (same as the packaged
`catalog.yaml` and the `.j2` grouping prompts). `backend/pyproject.toml`
lists them in `[tool.hatch.build.targets.wheel].artifacts` to make the
non-`.py` inclusion explicit; they are NOT in `force-include` (that
table is for trees *outside* the package, like `backend/alembic` —
re-including an in-package path there is a duplicate-archive build
error).

The public catalog ships no spec-and-profile row. The `mehoauto/0.1.0`
row ships a profile only (`meho_automation_minimal.yaml`) and is
`catalog_ingest: spec-only`. The VMware rows, specs and profiles ship
in the VMware connector package. They use the same on-ramp through
`register_connector_catalog`.

The tests check the path end to end with their own catalog in
`backend/tests/fixtures/catalog/`: one `_fixture/1.0` row with a tiny
spec (`fixture_spec.yaml`) and profile (`fixture_profile.yaml`).
`load_fixture_catalog()` parses it with that folder as its package, so
`load_entry_spec` / `load_entry_profile` read the files from there, the
same way they read the files of a connector package row. Test data does
not ship in the wheel, and a fresh start registers no connector for it.

### T3 (LLM grouping) at a glance

`run_llm_grouping()` opens its own transaction and runs:

1. **Pass 1 (group derivation)** — when the connector triple has no
   `operation_group` row that can take ingested ops (none at all, or
   only typed groups). Sends every unassigned
   imported op's `(op_id, summary, tags)` to the LLM and asks for an array of
   `{group_key, name, when_to_use}` proposals. Output is validated
   against `GroupProposal` (snake_case key, non-empty fields, bounded
   lengths, no duplicate keys) and persisted as
   `OperationGroup` rows in `review_status='staged'`.
2. **Pass 2 (per-op assignment)** — splits the unassigned-op set
   into batches of `batch_size` (default 50). Each batch asks the LLM
   for a JSON object mapping `op_id` to `group_key`, where
   `group_key` is either one of the Pass-1 keys or the sentinel
   `"none"`. Each row's `EndpointDescriptor.group_id` is set to the
   matching group's UUID; sentinel and unknown-key entries leave
   `group_id=NULL`.
3. **Extend rounds for leftovers (#4972)** — when ops are still
   without a group after a filing pass (on a full run or a re-run),
   the run makes another "extend" round: Pass 1 lists every group so
   far and asks for new groups for the leftovers (`[]` is a valid
   answer), then Pass 2 files the leftovers into the new groups only.
   Before this, a full run stopped after one Pass 2, and a re-run
   stopped after one extend round, so ops past the `max_groups` limit
   (15) stayed without a group. The rounds stop when every op has a
   group, when the model proposes no new group, when a round files
   no op, or after `DEFAULT_MAX_EXTEND_ROUNDS` (3) rounds. The round
   limit bounds the model calls and logs
   `llm_grouping_extend_round_limit_reached`. An op that already has a
   group is never moved, and no group is renamed. We chose more rounds
   over one catch-all "other" group because the ops left over tend to
   form real families (licences, sessions, agent manager), and a
   catch-all group does not help an agent pick a group.

The function commits exactly once at the end of both passes, in the
same transaction as a single `meho_connector_llm_grouping` audit row
that records `{connector_id, groups_created, operations_assigned,
operations_unassigned, unassigned_op_ids, llm_call_count, batch_size,
operations_added_by_group}`. `unassigned_op_ids` lists the op ids
still without a group after the run, sorted, at most
`UNASSIGNED_OP_IDS_LIMIT` (200); `operations_unassigned` keeps the
full count. Partial failure
(LLM output that fails schema validation) raises
`LlmOutputInvalid`, rolls back the transaction, and leaves the
connector in whatever state preceded the call — operator retries via
the CLI verb T5 will ship.

The "unassigned ops" are the rows of the connector with no group that
an import made (`source_kind='ingested'`, `load_unassigned_ops`). The
grouping step never sets the group of a typed or composite row.

Idempotency:

* No unassigned ops → true no-op, zero LLM calls, no audit row.
* Fully fresh connector → both passes run, all groups + assignments
  persist in one transaction.
* Existing groups present but some ops still unassigned → the
  "partial-regrouping" branch (#3713):
  * **Typed groups are never targets.** A group that holds any
    `source_kind='typed'` op belongs to a typed registrar. It is a
    curated, single-purpose surface, so Pass 2 never files an ingested
    op into it. The signal is the group's members, not its key shape;
    `operation_group` has no source column.
  * **Composite ops do not make a group typed.** Hand-written
    composites are filed into the shared semantic groups (`vm`,
    `cluster`, `storage`, ...). Those groups stay Pass-2 targets, so
    ingested ops can still fill them.
  * **Only typed groups exist** → the run is a full grouping run
    (Pass 1 + Pass 2) over the unassigned ops.
  * **Non-typed groups exist** → Pass 2 runs over the unassigned ops
    against those groups (persisted keys are projected without
    re-validation, #3685). Ops still left over get an "extend" Pass 1:
    the prompt lists the existing groups and asks for at most
    `max_groups` new ones, and `[]` is a valid answer. A second Pass 2
    then files the leftovers into the new groups only. More extend
    rounds follow while ops are left (step 3 above).
  * Every Pass-1 proposal whose key already exists in the connector
    scope (typed keys included) is dropped, so no persisted group is
    renamed or duplicated.
* `GroupingResult.groups` carries one `GroupSummary` per group in
  scope: `operations_added` this run, `created`, and how many typed,
  composite, and ingested ops the group now holds. The ingest job result and
  `meho connector ingest` show it; the CLI prints a warning for a typed
  group that also holds ingested ops.
* `GroupingResult.unassigned_op_ids` names the ops still without a
  group (same list as the audit row). The ingest response and the
  ingest job result carry it as `grouping.unassigned_op_ids`.
  `meho connector ingest` and `meho connector ingest-status` print
  each op id, and say how many more there are when the list was cut
  (`meho connector review` shows them all).

The LLM client is injected as a `LlmClient` `Protocol` (one async
method, `generate_json`). Tests pass a deterministic stub from
`tests/fixtures/llm_groups/{small,medium}_corpus.py`. The chassis
adapter (Anthropic Messages API) ships with T3 itself (#404, commit
864ef68f); the model id + retry policy live in `Settings`. T5
(#405) is purely the operator-facing CLI verb tree
(`cli/internal/cmd/connector/`) that drives the ingest → review →
enable workflow over the T6 REST routes.

### T7 (admin MCP tools) at a glance

The admin MCP tools register at module import across two files, split
by responsibility so neither grows past the code-quality file-size
budget:

* `backend/src/meho_backplane/mcp/tools/connector_ingest.py` — the
  two ingest-pipeline tools (`ingest` + `ingest_status`).
* `backend/src/meho_backplane/mcp/tools/connector_admin.py` — the list
  tool and the seven review / edit / enable / disable / delete tools.
* `backend/src/meho_backplane/mcp/tools/_connector_shared.py` — the
  `connector_id` / `tenant_id` schema snippets, op-class strings, and
  the JSON-safe serialiser both tool modules import.

| Tool | Required role | Wraps |
|------|---------------|-------|
| `meho_connector_ingest` | `tenant_admin` | `IngestionPipelineService.ingest()` (+ `IngestJobRegistry` on async) |
| `meho_connector_ingest_status` | `operator` | `IngestJobRegistry.get()` |
| `meho_connector_list` | `operator` | `list_ingested_connectors()` |
| `meho_connector_review` | `operator` | `ReviewService.get_review_payload()` |
| `meho_connector_edit_group` | `tenant_admin` | `ReviewService.edit_group()` |
| `meho_connector_edit_op` | `tenant_admin` | `ReviewService.edit_op()` |
| `meho_connector_enable` | `tenant_admin` | `ReviewService.enable_connector()` |
| `meho_connector_enable_reads` | `tenant_admin` | `ReviewService.enable_reads()` (always refused) |
| `meho_connector_disable` | `tenant_admin` | `ReviewService.disable_connector()` |
| `meho_connector_delete` | `tenant_admin` | `ReviewService.delete_connector()` |

These are administrative tools per CLAUDE.md's "What MEHO is NOT"
note — distinct from the agent-surface meta-tools (`meho_connector_list`,
`call_operation`, and so on). `meho_connector_list` is on the default
agent surface. The other connector tools are operator tools: a session
lists them only when it asked for the `mcp:admin` scope and its role
meets the tool's `required_role`. `handle_tools_call` checks both again
when the tool is called, so a client that guesses a hidden name is still
refused. Built-in-scope writes (ingest, edit, enable, disable, delete
with no `tenant_id`) also need `platform_admin`.

`meho_connector_ingest`, `meho_connector_edit_group`, `meho_connector_edit_op`,
`meho_connector_enable`, `meho_connector_disable` and `meho_connector_delete`
are for people only.
Their `caller_check` refuses a service or runner login with `tenant_admin`
and `mcp:admin` before the input check: `human_principal_required:` and the
`CONNECTOR_SETUP_PERSON_ONLY` text (`operations/ingest/person_only.py`).
These writes decide what every agent of the tenant can call (a group's
`when_to_use` text is shown to every agent in `list_operation_groups`).

Each tool's handler is a thin shim that wraps the canonical service
layer the REST routes (T6) and CLI verbs (T5) also consume:
`IngestionPipelineService` for `ingest`, `list_ingested_connectors`
for `list`, and `ReviewService` for the seven review / edit / enable /
disable / delete tools. There is **no parallel admin service class**; the
handler converts the JSON-Schema-validated `arguments` dict into the
canonical `IngestRequest` Pydantic model (from `api_schemas`) and
calls the service directly. Responses are `model_dump(mode="json")`-
ed onto the wire.

PATCH handlers (`edit_group`, `edit_op`) preserve PATCH-semantic
intent: the handler builds the kwargs dict from `if "field" in
arguments` key-presence checks so omitted fields never reach
`ReviewService` (an explicit `null` would otherwise be
indistinguishable from an omission with `arguments.get(...)`). Only
fields the operator explicitly named are forwarded.

**Async offload on the MCP path (G3.5-T2 #1531).** `meho_connector_ingest`
carries the same #1303 async-202 offload the REST route has: with
`async=true` (and `dry_run=false`) the handler creates a job row in the
shared `IngestJobRegistry`, fires the pipeline off the request via
`asyncio.create_task`, and returns an `IngestJobHandle` immediately —
well inside the agent's tool-call deadline. The agent polls
`meho_connector_ingest_status` with the returned `job_id` until the
status is `succeeded` (carries the final ingestion + grouping counts),
`degraded` (a partial success carrying the counts **and** an
`error_class` + `error` — either `ingested_not_dispatchable` when the
pipeline persisted nothing dispatchable, or `grouping_failed_after_register`
when register committed but grouping then crashed; see "Dispatchability
postcondition" and its sibling below), or `failed`
(the pipeline raised — carries `error_class` + `error`). Because both surfaces
share `get_job_registry()`, a run started over MCP is poll-able over
the REST `GET /api/v1/connectors/ingest/jobs/{job_id}` endpoint and
vice versa. `dry_run=true` and `async` unset keep the inline shape —
the pipeline runs on the request and the full `IngestResponse` returns
synchronously (no regression for small-spec / CI callers). This
parallels the `meho_agents_run` + `meho_agents_run_status` async
precedent (#811).

**Inline spec content on the MCP tool (#2326).** Each `specs[*]` entry
on `meho_connector_ingest` carries a required `uri` (the audit label)
and an optional `content` string. When `content` is set the handler
passes it straight to `SpecSource(uri=…, content=…)`, so the pipeline
uses the inline bytes verbatim and skips the fetch — the same
`SpecSource.content` on-ramp the CLI upload uses (`meho connector ingest
--spec file://… / docs:…` reads the file client-side and posts the bytes
here). Inline content skips the fetcher, so it adds no new network
fetch. It lets an appliance-served or hand-authored spec with no public
https URL be ingested over a fully MCP-drivable flow. The `uri` stays the audit label the origin
classification reads (a non-`spec:` label with inline content →
`inline`), so the resulting L1/L2 rows match what the CLI upload of the
same file produces. A `file://` on a **content-less** `uri` is still
rejected — inline content is the private-spec path, not a co-located
filesystem fetch (a separate deployment-topology question).

The `ingest` handler additionally maps **every typed `SpecError`
sibling** to JSON-RPC `-32602 Invalid Params` with the structured
detail on `error.data` **on the inline path**: `VersionMismatchError`
and `UncoveredVersionLabel` (the G0.9.1-T5 #777 originals),
`UpstreamNotSpecError`, `UnsupportedSpecError`, `InvalidSpecError`,
`InvalidSchemaError`, `OpIdCollision`, and `LlmOutputInvalid` (#1534).
Each describes a caller-input mistake — the operator's `version` label
disagrees with the supplied spec, the URL served HTML instead of a
spec, the document is the wrong OpenAPI flavour or structurally
invalid, two ops collide on an `op_id`, or the grouping LLM returned
invalid output — so `-32602` is the right code (not `-32603 Internal
Error`). Before #1534 only the first two were caught here; the other
six fell through to the dispatcher's generic `except Exception` and
surfaced as a bare `-32603 "internal error: <ClassName>"` with the
diagnostic message discarded — while the REST surface already attached
the detail for all of them, so this closes the MCP↔REST asymmetry.
(#1534's REST detail was still the bare `str(exc)` string for the
five parser-family siblings; #1610 upgraded that 400 to the same
structured envelopes, so both surfaces now ship the builders' dicts.)
The structured `data` payload is built by the shared helpers in
`operations/ingest/error_envelopes.py` (one `build_*_detail` per
class) so the REST 4xx detail and the MCP `error.data` member share
one source of truth; the MCP-side dispatch table that maps each class
to its builder lives in `mcp/tools/_connector_shared.py`
(`SPEC_ERROR_TYPES` + `raise_invalid_params_for_spec_error`), and the
REST-side five-way 400 dispatch lives in
`api/v1/connectors_ingest.py` (`_spec_error_http_exception`, #1610;
the 422-mapped siblings keep their per-class `except` arms). On the
**async** path the handle has already returned by the time the
pipeline raises, so the same failures surface via `error` /
`error_class` on the `ingest_status` poll response instead (the
trade-off the REST async path also makes).

## Key types

### `EndpointDescriptorProto` (`ingest/schemas.py`)

Frozen Pydantic v2 model. One per operation. Maps 1:1 to a subset of
`EndpointDescriptor` columns (the parser-populated subset):

| Proto field | ORM column | Notes |
|---|---|---|
| `op_id` | `op_id` | `f"{METHOD}:{path}"`; the connector-side natural key |
| `method` | `method` | Upper-case HTTP verb |
| `path` | `path` | URL template, `{var}` placeholders |
| `summary` | `summary` | Verbatim from spec |
| `description` | `description` | Verbatim from spec |
| `tags` | `tags` | Spec tags + optional `spec:<source>` marker |
| `parameter_schema` | `parameter_schema` | Flattened JSON Schema 2020-12 with `x-meho-param-loc`; `additionalProperties: false` (#293) |
| `response_schema` | `response_schema` | Success-response schema or `None`. The shared schemas it uses are bundled under `components.schemas`, like in `parameter_schema` |
| `op_class` | `op_class` | `None` from the parser; set only by a connector floor, to `credential_read` or `write` (see "A floor sees the answer and sets the op class") |
| `safety_level` | `safety_level` | HTTP-verb heuristic, narrow VIM destructive-action hint, then any connector-owned minimum safety floor, then the catalog `safety_overlay`, then the op class floor (a `credential_read` is at least `caution`), then the caller-address floor (an op with a parameter marked `x-meho-caller-address: true` is at least `caution`) |
| `requires_approval` | `requires_approval` | `False` for ordinary operations; `True` for every `DELETE`, destructive-action hints, a connector-owned minimum safety floor, a catalog `safety_overlay` rule, a `credential_read`, `credential_write` or `credential_mint` op class, or a parameter marked `x-meho-caller-address: true` |
| `llm_instructions` | `llm_instructions` | `None` from the parser; set only by a connector-owned spec correction |

Every `DELETE` lands `dangerous` with `requires_approval=True` (#3827). A
delete usually removes something that cannot be brought back. Without the
approval flag, a human operator seat ran it at once. Now it waits until a
second person approves, on every seat. The parser does not use the
`destructive` tier by itself: that tier also needs a blast-radius statement
from a preview builder before the op can wait for approval, and a generic
ingested delete has no builder, so a `destructive` default would make every
ingested delete un-runnable. A connector floor raises an op to
`destructive` when the connector ships the builder. The VMware connector
package does this for some vCenter deletes.
`test_operations_ingest_delete_approval.py` checks that no `DELETE` in a
shipped spec, or in the pinned Keycloak spec, lands without approval.

The parser treats a VIM-style operation whose `operationId` or final path
method starts with `Destroy`, `Delete`, `Remove`, or `Unregister` as
`dangerous` and `requires_approval=True`. The word may also follow a vSAN
prefix (`VsanClusterRemoveShare`), and a path whose query has the part
`action=delete` (`POST /hvc/links/{link}?action=delete`) counts too
(#4973). VI-JSON exposes managed-object
methods as `POST /<Type>/{moId}/<Method>`, so its HTTP verb alone would
otherwise classify an object destroy as `caution`. This is a raise-only rule:
it never weakens a stricter existing classification. The vocabulary is narrow
by design; connector-owned safety floors remain the explicit scoped overlay
for vendor- and version-specific rules. The word list and the rule live in
one module, `meho_backplane/delete_names.py`, and the standing-grant checks,
the governed-step list, the flight recorder and the stored-delete review use
the same list, so an op id such as `POST:/VirtualMachine/{moId}/Destroy_Task`
counts as a delete everywhere MEHO makes that decision (#4632).

#### Connector safety floors

The parser is vendor-neutral and assigns only its HTTP-verb baseline. Before
registration, `ingest/safety_floors.py` applies the matching connector
advertisement registered during connector startup
(`register_ingest_safety_floor`). Vendor rules live in the connector, not
in the generic parser. Hetzner Robot's floor
(`connectors/hetzner_robot/ingest_safety.py`) makes every vSwitch write
wait for approval and marks the vSwitch cancel `destructive`. The
meho-automation floor (`connectors/meho_automation/ingest_safety.py`)
pins its four write POSTs at `caution`. Connector packages register
their own floors the same way. Floors
are monotonic: they only raise the parsed tier and set approval; re-ingest keeps
an already stricter safety tier and an existing approval requirement.
An ingested operation declared as a credential write or mint (class
`credential_write` or `credential_mint`) counts as governed by a floor
(`has_safety_floor`), so a re-ingest only raises its stored risk level and
approval flag and never lowers them. Existing
enablement, review state, and other operator metadata are unchanged by this
promotion. The dry-run path applies the same floor before reporting its result.

#### A package marks its own generic operations for its connector

A connector package can mark a generic operation (an op id such as
`POST:/v1/users`) without a floor, and the mark holds for its own connector
only. It names the connector with `product=` and `impl_id=`. The two
functions are in `meho_backplane.op_classes`. They are not in the connector
kit, so today only a package that imports `meho_backplane` directly can
use them; a package made from the public template cannot:

```python
from meho_backplane.op_classes import declare_op_classes, declare_per_call_approval

declare_op_classes(
    credential_write=("POST:/v1/users", "PATCH:/v1/clusters/{id}"),
    product="example",
    impl_id="example-rest",
)
declare_per_call_approval(("POST:/v1/users",), product="example", impl_id="example-rest")
```

- **One connector.** The marks are keyed by product, `impl_id` and op id
  (`op_classes.py`). Another connector with the same op id keeps its own
  class, and its calls can still be covered by a standing grant or a run
  approval.
- **Path parameter names do not matter.** The key takes the names out of
  path parameters, so `{id}` matches `{clusterId}`. An operator before the
  name stays in the key, because it changes how MEHO sends the value:
  `{+path}` does not match `{path}`. Two marks of one connector that give
  one path two classes stop the import with `ValueError`.
- **Allowed classes and methods.** The classes a floor may set:
  `credential_read`, `credential_write`, `credential_mint` and `write`.
  The op id must start with an HTTP method the importer reads
  (`GENERIC_OP_METHODS`). Another class, an op id that is not generic, or
  an unknown method (`POTS:/v1/users`) stops the import with `ValueError`.
- **Stored on the rows.** An ingest stores the class after the connector
  floor (`_apply_declared_class` in `ingest/safety_floors.py`), unless the
  floor already set a secret class. When the floor and the mark set two
  different secret classes (for example `credential_read` and
  `credential_write`), the ingest stops with `InvalidOpClassError`, which
  names the operation, the connector and both classes. Only the ingest
  that stores the class stops. A read of a stored row, such as the
  connector review (`GET /api/v1/connectors/{id}/review`), takes the
  row's stored class and answers. The review gives the connector floor
  the same inputs as the ingest: the row's stored texts, tags and
  schemas. So it says what a new ingest gives, or, for a stored delete
  with two secret classes, its `reason` says that the floor and the mark
  must agree before a new ingest can run. A stored parameter schema that
  fails the switch check a new ingest runs first (for example a switch
  name this version does not know) does not stop the review either: its
  `reason` says so. `meho connector review` prints
  each listed row's `reason` and adds no advice of its own. At start,
  `ingest/connector_op_classes.py` stores it on the rows an earlier ingest
  wrote, so no new ingest is needed. It runs in the start-up transaction
  of the operation rows (`operation_catalog_write`), so a start that fails
  changes no row. Each write checks the stored class in the database, so
  it never replaces a secret class, also not one an ingest saved at the
  same time. When a row keeps its secret class and the mark names another
  secret class, MEHO logs one warning line
  (`connector_op_class_not_stored`) with the connector, the operation and
  both classes. The start step and an ingest of the same connector never
  run at the same time: both take one lock per connector
  (`lock_connector_op_classes`, a PostgreSQL advisory lock for the
  transaction). The start takes the locks of all marked connectors first,
  in the order of the key, and then reads, decides, writes and warns
  under them. An ingest by an older MEHO version that runs at the same
  moment can still store its own class; the next start warns about it.
  It writes
  only the rows that need the class, at most 1,000 in one write, so a
  second start writes nothing. It runs no package code.
- **The start writes the class only.** The stored risk level and approval
  flag stay as they are. The look-up of the row
  (`lookup_descriptor`, through `apply_effective_policy`) applies the class
  on each call, so a row that got `credential_write` at start waits for
  approval.
- **A release that drops a mark.** The stored class stays. The start step
  only adds classes, and a new ingest never lowers a stored class
  (`_apply_safety_metadata` in `ingest/_upsert.py`). The class goes away
  only when the connector's ingested operations are deleted and ingested
  again.
- **Per-call marks.** `needs_per_call_approval(op_id, product, impl_id)`
  checks the connector of the call. The grant, run approval, approval
  edit and policy readers pass the connector of the row. A reader that
  names no connector, or finds no row, gets "yes" when any connector
  marked the op id, so the call waits.
- **The form without a connector.** A generic op id marked without
  `product=` and `impl_id=` holds for every connector with that exact op
  id. MEHO logs one warning line at start for each such op id
  (`generic_op_marked_without_connector`). This form works as before,
  also with a method the importer does not read. Hand-written op ids
  (`example.user.set_password`) take no connector.

#### A floor sees the answer and sets the op class

A connector floor gets one operation at a time, with its full answer
schema. The stored `response_schema` holds the shared schemas the answer
uses, under `components.schemas`, the same way `parameter_schema` does. A
`$ref` to a shared schema that the file does not define is left as it is
and does not fail the ingest, because nothing validates an answer schema at
dispatch. The shared schemas that the file does define are still bundled.
So a floor must treat a `$ref` it cannot find as unknown: the field behind
it may hold a secret.

Example: an API has `GET /clients`. Its answer is a list of
`#/components/schemas/Client`, and `Client` has a `password` field. The
floor reads `proto.response_schema["components"]["schemas"]["Client"]`,
finds the field, and returns a copy of the operation with
`op_class="credential_read"`.

- **Allowed values: `credential_read`, `credential_write`,
  `credential_mint` and `write`** (`FLOOR_OP_CLASSES` in
  `ingest/safety_floors.py`). MEHO has a rule for each of them on every
  call, because every place that reads the class of an operation reads the
  stored class first (below). Any other value stops the ingest with
  `InvalidOpClassError`. The message names the operation and the allowed
  values, and nothing is stored.
- **Stored on the row.** `EndpointDescriptor.op_class` (nullable). A
  re-ingest stores the class when the floor gives one. When the floor gives
  none, the class of an earlier ingest stays: a floor never weakens a row.
  A stored secret class (`credential_read`, `credential_write` or
  `credential_mint`) is never replaced by another class: a floor that later
  gives `write` leaves it in place. A floor may still raise a row from no
  class, or from `write`, to a secret class. A row with a
  class also keeps its stored risk level and approval flag when they are
  stricter: a re-ingest only raises them.
- **One helper gives the class.** `operations/op_class_of.py` gives the
  class of an operation from the row first and the op id second.
  `descriptor_op_class(row)` is the class of a run. The audit row, the
  approval request and the preview all store this same value, also for a
  typed operation (a typed `caution` operation is `write` on both). An
  approval request has no row: it carries that class in
  `proposed_effect["op_class"]`, and `request_op_class(op_id,
  proposed_effect)` reads it. A stored class never replaces a credential or
  audit class that the op id already gives (`resolve_op_class`). So it also
  holds in a process that has no floor and no op class list.
- **No place reads the op id alone.** Each place below reads the stored
  class, and the tests `tests/test_op_class_stored_*.py` have a test for
  each one with an operation whose class is only stored.
  - The credential read floor, at ingest and at lookup (`op_policy.py`):
    a stored `credential_read` is at least `caution` and waits for a
    person. A stored `credential_mint` gets the same floor
    (`operations/credential_read.py`).
  - The dispatcher's secret read flag and new-secret flag
    (`dispatcher.py`). They are read from the row that runs, after any
    switch to a sibling catalog, so the audit row, the policy and the flags
    use the same row.
  - The audit row of a call (`_audit.py`) and the audit row written when a
    call waits for approval (`approval_queue.py`).
  - The approval request: the class in `proposed_effect`, and the preview,
    which hides the parameters for a secret class (`_preview.py`,
    `_request_preview.py`). The preview of a `credential_write` or
    `credential_use` call also marks the secret-named values of its request
    body and query (`_redact_request_body` in `_request_preview.py`).
  - The subject and the preview subject of the approval card
    (`approval_context.py`): no subject for a secret class. The check of an
    approved reveal (`approved_reveal.py`) and the guidance stamp of a run
    (`approval_outcome.py`) read the class of the request too. For the
    approved reveal, a stored `credential_read` on an operation that also
    changes something (a `POST`, `PUT` or `DELETE`) counts as a change, so
    an approve in order stops at it.
  - The stored parameters of an approval request (`approval_queue.py`):
    for a `credential_write` or `credential_use` the parameters are not
    stored in plain. They go to the encrypted payload. When the effect of a call cannot be built,
    the dispatcher still passes the class of the row.
  - The vendor error text (`_vendor_text.py`): kept for no
    `credential_write` and no `credential_use`.
  - The policy file check (`policy/validate.py`): an operation that shows a
    secret is known as one.
  - The result reducer (`jsonflux_reducer.py`): it gets the class of the row
    in its context. For a stored `credential_mint` the dispatcher also tells
    it to store nothing, so the result store never holds the new credential.
  - The outer MCP row of `call_operation` (`mcp/handlers.py`): the
    dispatcher notes the class of the row it really runs (it can pick
    another catalog or version than the one named; `note_ran_op_class` in
    `op_class_of.py`). The row the caller named is looked up too. A secret
    class on either makes the broadcast detail the aggregate only. When the
    request sees no row picked (a call started with `async: true`, a check
    with `run_id`, or a call that stopped early), the rows of every version
    of the named catalog count (`lookup_secret_op_class_any_version`).
  - The console drawers (`ui/routes/broadcast/aggregate_gate.py`): the
    secret class that the audit row stored wins. The count of write calls in
    `reflex/adoption.py` also counts the stored class.
  - Standing grants, agent grants and run approvals (`service_grants.py`,
    `credential_grant_reason` and `never_covered_reason`): none covers an
    op of any credential class, stored on the row or given by its op id.
    Grant create and a run approval request refuse such an op, and an
    existing grant or run approval does not run it.
  - The call trace (`flight_recorder/capture.py` and `typed.py`, through
    `classify_body_exclusion`): no request body and no answer body is
    recorded. For a stored `credential_write`, the trace address also
    masks the call's values in the path (`_op_sends_secret` in
    `capture.py`).
  - The step journal of a multi-step operation (`composite_steps.py`): the
    dispatcher keeps the class of the row a step runs on the step's entry
    (`note_child_op_class`). A step whose row stores `credential_mint` or
    `credential_write` keeps no value, and a stored `credential_read` step
    is a credential read when a resumed run stops at it (`composite.py`).
- **A guard keeps it that way.** `tests/cross/test_op_class_readers.py` reads the
  source and fails when code calls `classify_op(op_id)` or
  `resolve_op_class(op_id)` on an op id alone. Its list of allowed files
  holds only places that read the stored class first, or that have no row
  (the parent of a waiting step in `approval_queue.py` is a multi-step
  operation written in code), and says why.
- **Write notes of a stored `credential_read`.** The run row of a stored
  `credential_read` on an operation that also changes something (a `POST`,
  `PUT` or `DELETE`) says `credential_read`, because that class decides what
  is hidden. The call still waits for a person on every call. Such an
  operation also keeps the write notes (the target activity note, the
  announce reminder and the announce gate): they read
  `write_note_op_class(row)`, which gives `write` for it. An audit filter on
  `op_class=write` does not find the row. Filter on `credential_read` too.
- **Correct a wrong stored class.** A re-ingest never removes a stored
  secret class: a floor may only raise a row. To remove a wrong
  `credential_read`, `credential_write` or `credential_mint`, delete the
  connector and ingest it again (`meho connector delete <id>`). The
  connector's operations go, so do this on purpose. Fix the floor first:
  the new rows get the class of the floor.
- **Not a global list.** The class is not added to `op_classes.py`.
  Ingested op ids such as `GET:/clients` are not unique across connectors.
- **A two-argument floor** (version, operation) works as before.

The bundle makes stored answer schemas bigger, because each operation
stores the shared schemas it uses. The size is in the pull request that
added it (#6485). Tests: `tests/test_ingest_floor_answer_schema_op_class.py`
and `tests/test_ingest_floor_op_class_calls.py`.

#### Connector spec corrections

Some vendor specs describe an operation's request body wrongly. The parser
stays vendor-neutral, so a connector can register a correction in
`ingest/spec_corrections.py`. A correction gets the catalog `version` and one
parsed proto, and returns the same proto or a fixed copy. It runs just before
the safety floor, on both the register path and the dry-run path.

A connector can also register a batch correction
(`register_ingest_batch_correction`). It gets the catalog `version` and every
proto of one spec, for a fix that must compare operations with each other.
`apply_spec_corrections` runs the per-operation correction on each proto and
then the batch correction; both ingest paths call it.

A correction may also set `llm_instructions`. Registration stores it on a new
row. On re-ingest it fills `llm_instructions` only when the row has none, so
an operator's own edit is never replaced.

No connector in the public tree registers a correction. The VMware
connector package uses this hook.

#### Catalog safety overlay (#3340)

A catalog row can also declare `safety_overlay`: a list of
`(method, path glob) -> safety_level, requires_approval` rules
(`SafetyOverlayEntry` in `ingest/catalog.py`). `apply_safety_floor` runs
the connector floor first and then the overlay. The overlay only raises:
the strictest level wins and approval is never cleared. An op that a rule
matches counts as governed in `has_safety_floor`, so re-ingest uses the
same raise-only update for existing rows. The overlay is keyed on the
catalog `(product, version)`, like `op_allowlist`. Operator guide:
`docs/cross-repo/connector-catalog.md`, "Safety overlay".

#### Rules version of an import label (#8129)

An import may use a more exact label than the catalog row: `9.0.2`
when the catalog row is `9.0`. `rules_version_for` in
`ingest/rules_version.py` finds the catalog version the label belongs
to: the label starts with the same numbers, and `x` stands for any
number (`1.29` belongs to `1.x`). When more than one fits, the one with
the most numbers wins. The import then runs the allow list, the spec
corrections, the connector floor, the safety overlay and the attributes
overlay under that version. The rows keep the typed label in `version`
(so the connector name does not change) and store the catalog version in
`endpoint_descriptor.rules_version`. A product with no catalog row has no
rules version: its rules run under the label, and the column stays
`NULL`. A product with catalog rows whose versions all miss the label is
refused before any download (`UnknownRulesVersionError`, a kind of
`UncoveredVersionLabel`: REST 422, MCP `-32602`). The stored-delete review
(`delete_review.py`) reads `rules_version`; a row stored before the column
existed gets it from its label, and a row whose label belongs to no
catalog version is flagged for a new import. Tests:
`tests/test_ingest_rules_version.py`.

An ingested read whose answer holds credentials gets two guards, the same
as its hand-written twin (#4617): a `safety_overlay` rule on its catalog
row (`caution`, with approval) and a `credential_read` declaration in the
connector's `op_classes.py`, so the dispatcher replaces every secret field in
the answer with `[REDACTED:param_name]`. That list stays the only list of
secret reads. A REST path must be on both guards in every spelling the
parser makes: as the vendor file writes it and under the API base,
because the parser folds a relative `servers.url` into every path
(`_server_base_path` in `ingest/openapi.py`). No row in the public
catalog carries an overlay today; connector packages bring their own
rows and op classes (the VMware connector package does). Stored rows
change at the next ingest (see "Applying corrected floors to existing
rows" below).

#### Op class floor for credential reads

The op class is the third floor. An ingested operation that a
connector declares as `credential_read` (`declare_op_classes` in its
`op_classes.py`, read through `classify_op`) is at least `caution` and
waits for a person's approval. `apply_safety_floor` applies it after the
connector floor and the catalog overlay, and it only raises. So the same
marker that makes the dispatcher hide the values of the answer also sets
the lowest risk level of the read. A catalog row and its `safety_overlay`
can raise such a read further, but a product without a row, or a row
without a list, does not leave a credential read at `safe`. A declared
credential read counts as governed in `has_safety_floor`, so a re-ingest
never lowers a stricter stored row. Tests:
`tests/test_credential_read_safety_floor.py`.

The rule lives in one place, `operations/credential_read.py`
(`raise_for_credential_read`), and holds for every connector kind:

- **Where it runs.** At ingest (`apply_safety_floor`, above). At every
  lookup: `effective_policy_map` in `op_policy.py` applies it last,
  after the operator overrides, next to the caller-address floor. So
  dispatch, the call contract, search, the operation read, the connector
  review and the console page show the same values, for typed and
  ingested reads, also when an override turned approval off and also for
  a row stored before the floor. And for a call with
  `reveal_secret: true` (below): in the dispatcher and in the preview
  (`raise_descriptor_for_reveal`), so the preview reports the level and
  the wait of the real call.
- **Reads that return no secret value.** A connector marks such a read in
  code with `declare_no_secret_value` (`op_classes.py`); the mark keeps
  the read at its own level. A spec import and a tenant override cannot
  set it. The marked built-in reads: `vault.kv.list` (key names),
  `vault.kv.compare` and `k8s.secret.compare_to_ref` ("same" or
  "different"), `bind9.config.show` (the redaction replaces every key
  secret), `vault.kv.read_hidden` (key names and version only), and
  `vault.kv.read` without `reveal_secret` (every value is hidden). The Vault marks sit in `credential_read.py`, because the Vault
  reads get their class in core code too.
- **`vault.kv.read` with `reveal_secret: true`.** Only a call from a
  value page of the web console gets the values; every other call with
  the flag is refused and does not run
  ([redaction.md](redaction.md#secret-named-fields-in-every-answer-reveal_secret-for-people-and-service-principals)).
  For a call from a value page, the dispatcher raises the call to at
  least `caution` with approval before the policy gate, so a person's
  reveal waits for a second person. Approving runs nothing: the
  read runs once when the person who asked fetches the value on the
  console's value page (`operations/approved_reveal.py`),
  and MEHO stores the result without the value. The Vault console's
  secret view sends the flag, so it shows "waiting for approval" with a
  link to the request and a "Show value" link to the console's value page
  (`/ui/secret-values/{id}`). The view sends the read only after a fresh
  second sign-in ([approvals.md](approvals.md)).

#### Caller-address floor

The caller-address floor is the fourth and last floor. It covers an
operation that connects to an address the caller gives: a URL, a host
name, or a host and port. The connection can come from MEHO or from the
target for MEHO.

- **The marker.** Such a parameter carries the schema keyword
  `x-meho-caller-address: true`, next to `x-meho-param-loc`. The keyword
  counts at any depth of the parameter schema, also inside nested
  objects and lists. The name and the floor live in
  `meho_backplane/operations/caller_address.py`; the connector kit
  exports the name as `CALLER_ADDRESS_MARKER`.
- **What it does.** A marked operation is at least `caution` and waits
  for a person's approval. The floor only raises: a connector may set a
  higher level, never a lower one.
- **Where it runs.**
  - Ingest: `apply_safety_floor` applies it after the op class floor. An
    ingested operation gets the marker from the connector's spec
    correction (`register_ingest_spec_correction`). A marked operation
    counts as governed in `has_safety_floor`, so a new ingest never
    lowers a stricter stored row.
  - Typed and multi-step registration: `register_typed_operation` and
    `register_composite_operation` apply it before they store the row.
  - Dispatch: `effective_policy_map` in `op_policy.py` applies it last,
    after the operator overrides. So an override that turns approval off
    does not remove it, and a row stored before the floor is raised when
    it is looked up. Dispatch, preview, search and the satellite runner
    all read this value.
  - Operator edits: `apply_policy_edit` refuses an edit that turns
    approval off for a marked operation (`approval_off_caller_address`).
    The override report (`list_overrides`) applies the floor too, so it
    never lists approval as off for a marked operation, also not for an
    override stored before the floor.
  - Standing grants: a service principal's grant does not run a marked
    operation. `consult_and_record_grant` in `service_grants.py` refuses
    the operation before it looks a grant row up, so a grant stored
    before the marker never auto-approves it, and grant create refuses a
    new grant for it (`caller_address_grant_reason`). The call waits for
    a person, and the park reason says so. A grant covers an operation,
    a connector and a target, never the address in the call.
- **Sensors.** A sensor runs only `safe` operations. So a sensor cannot
  use a marked operation: a new one is refused, and the runner reports
  an existing one as `unknown` with the reason `op_not_safe_at_dispatch`.
  This holds for connector operations such as `pfsense.diag.ping`.
- **Built-in network checks.** The nine `net.*` checks carry no marker.
  The probe allowlist (`MEHO_NETDIAG_PROBE_ALLOWLIST`) bounds where they
  connect. So they stay `safe` with no approval, and a sensor can use
  them. See `docs/codebase/connectors-net-diagnostics.md`. A check row
  stored earlier with the marker (`caution`, approval on) goes back to
  `safe` with no approval at the next registration
  (`operations/built_in_check_upgrade.py`). A disabled row, a stricter
  level or other values set by hand stay as they are.
- **The contract check.** Rule 13 (`caller_address`) of
  `tests/cross/test_operation_contracts.py` fails for a parameter that looks
  like an address but has no marker. A field looks like an address by
  its name (for example `url`, `host`, `fqdn`, `server`, `remote`,
  `peer`, `endpoint`, or a name that ends in `_url`, `_host` or
  `_address`) or by its schema `format` (for example `hostname`, `ipv4`
  or `ipv6`). A field that only
  looks like an address is listed with its reason in
  `NOT_CALLER_ADDRESSES` (`tests/_operation_contract_addresses.py`): MEHO
  and the target never connect to it, MEHO connects to it only on the
  target's own host, or it is the address of a built-in network check.
  Rule 14 (`stored_secret_address`) fails for an operation that takes a
  reference to a stored secret (for example `secret_ref`) and an address
  the caller gives, unless it is `caution` or higher with approval. The
  gap list may not hold such an operation under either rule.

Tests: `tests/test_caller_address_floor.py` (a fixture operation, no
connector package), `tests/test_operation_contract_rules.py`, and
`tests/test_built_in_checks_no_approval_floor.py` (the built-in checks
need no approval; `pfsense.diag.ping` keeps the marker).

#### Ingested licence reads stay off

A vendor file can describe a read whose answer carries the product's
licence keys unmasked (SDDC Manager `GET /v1/license-keys`, the vCenter
licence manager's `licenses` property, an NSX `/licenses` list). The
ingest would give it the `safe` level of its HTTP method. A licence key
is a paid secret, so MEHO never runs such a read. The rule is one word:
an ingested operation whose path names licences (`license-keys`,
`licenses`, `licensing`, `licence`) is a licence read, whatever its HTTP
method (`operations/license_reads.py`). The method does not count
because a vendor file can read licences with `POST` (the vSphere API
file's `QueryAssignedLicenses`, `QueryLicenseUsage`, `DecodeLicense`),
and a licence change such as `AddLicense` answers with the licence key.
It is broad by design, like the flight recorder's family rule, and needs
no list of vendor paths. Two places apply it:

- `call_operation` and `preview_operation` answer `license_read_off`
  before the target check, the catalog guard, the policy gate and any
  vendor call. The row that is off gets this answer too
  (`op_miss_result`, when the caller can see the row), and so does a row
  an operator turned on by hand. Nothing runs. A refused call writes one
  `policy_decision` audit row: it names the op id, has `result_status`
  `denied` and the code `license_read_off` under `payload["error"]`, and
  has no result (#5791, `operations/_license_refusal.py`). A refused
  preview writes no row. The message names the way to read licences: the connector's
  hand-written licence read, which shows each key masked. A row another
  tenant owns is not visible, so it stays `unknown_op`.
- The flight recorder never records the body of an op whose id names
  licences in any case (`licen` in `SECRET_FAMILY_WORDS`, matched
  case-insensitively, because a vendor path keeps the vendor's spelling).

Tests: `tests/test_operations_license_reads_stay_off.py`.

#### Which connector class ingested operations run on

An ingested operation runs on the connector class that the target
resolves to. It sends the method and path of its API file with that
class's login, and it runs none of the checks of the class's
hand-written operations. So a
class says whether ingested operations may run on it:
`Connector.accepts_ingested_operations` (`connectors/base.py`), default
`False`.

- `True` on `GenericRestConnector` (the shim), on
  `ProfiledRestConnector`, and on the hand-written classes that serve an
  ingested catalog: `GitHubRestConnector`, `HetznerRobotConnector`,
  `HarborConnector` and `ArgoCdConnector`. A connector package sets it
  on its own classes that serve an ingested catalog
  ([connector-packages.md](connector-packages.md)).
- **At ingest.** `IngestionPipelineService.ingest` refuses an API file
  under the name of a class that does not accept ingested operations
  (`assert_ingest_target_accepts` in `operations/_ingested_owner.py`):
  the class registered for the `(product, version, impl_id)`, or the
  hand-written class that serves the `(version, impl_id)`. It runs right
  after the product check, before any file is read or row written, also
  on a dry run. REST answers 422 and MCP `-32602`, both with the detail
  `kind=ingested_ops_not_accepted`, the triple and `connector_class`. An
  async ingest job fails with this error.
- **At run time.** The ingest check cannot see every case: a file under
  a new impl id gets a shim, but a target of the product can still
  resolve to the hand-written class. So the dispatcher checks the class
  it resolved (`_resolve_connector_instance`, and the class the catalog
  guard picked). When the class does not accept ingested operations, the
  call answers `ingested_ops_not_accepted`: before it waits for approval
  (`_handle_needs_approval`), when an approved call runs, and in
  `preview_operation`. Nothing reaches the vendor. A refused call writes
  one `policy_decision` audit row with `result_status` `denied` and the
  code under `payload["error"]`; a refused preview writes none.
- **The import name is one of the class's own names.** MEHO's code keeps
  the safety rules for imported operations under a connector name: the
  connector's safety floor and its per-operation and batch corrections
  (by product and impl id), the op classes and per-call marks a connector
  declares (by product and impl id), and the catalog's safety overlay and
  operation allow list (by product and version). MEHO applies them at
  import, by the name of the import. So a class that accepts ingested
  operations runs an imported operation only when it was imported under
  one of the class's own names: a product and connector name (impl id)
  the class is registered under, in the view of the target's tenant
  (`connectors_for_tenant`, the view the resolver picks the class from;
  `import_name_refusal` in `operations/_ingested_owner.py`). MEHO does not
  compare rule sets: another product or connector name, also one with the
  same rules, is refused. The name check passes for every version label
  of the own name; which rules then hold is decided by the import's label.
  The version label is checked by the class's version range, as before.
  Otherwise the call
  answers `imported_under_another_name`, at the same places as
  `ingested_ops_not_accepted` and with the same audit row. The message
  names the import name and the names the class registers, and says to
  import the description under a name the connector registers. For
  example, the Hetzner Robot file imported as `hzx-rest` is refused on a
  Hetzner target: the class registers `hetzner/hetzner-rest`.

Tests: `tests/test_operations_ingested_ops_owner.py`,
`tests/test_ingested_import_name_rules.py`.

#### Applying corrected floors to existing rows

Deploying a corrected connector floor or catalog safety overlay does not rewrite rows that were already
ingested. Run the next connector ingest — `POST /api/v1/connectors/ingest` or
`meho connector ingest` — to apply the corrected `safety_level` and approval
posture to existing `endpoint_descriptor` rows. That re-ingest is the
operator action that performs the monotonic existing-row update; it does not
change the floor mechanism or lower an already stricter row.

The VMware connector floors (VM hardware, power, tagging removals, the
content-library item delete) and their preview builders ship with the
VMware connector package.

T2 owns the rest of the ORM columns: `tenant_id`, `source_kind`
(always `'ingested'`), `product`, `version`, `impl_id`, `embedding`,
`is_enabled` (always `False` on ingest), `handler_ref` (always
`None` on ingested rows — the dispatcher uses `method`+`path`). T3
owns `group_id` (NULL until grouping runs). T4 owns
`custom_description`, `custom_notes`, `llm_instructions` (operator-
authored overrides at review time).

#### RFC6570 operator-bearing path-param names (#2003 / #2066)

A vendor spec may declare an `in: path` parameter whose `name` carries a
leading RFC6570 expression operator — VCF Operations-for-Logs uses
`{"name": "+path", "in": "path"}` for the template `/events/{+path}`
(reserved expansion, so the constraint's `/` stays literal on the wire). The
parameter-schema builder keys the JSON-Schema property on the **bare** name
(`path`), not the operator-bearing one, because that is the name the dispatch
renderer (`operations/_branches._substitute_path`) resolves the value by after
stripping the operator from the template. `descriptor.path` keeps the operator
verbatim — the renderer needs it to pick reserved expansion. The operator set
both stages strip is shared via `operations/_rfc6570.RFC6570_PATH_OPERATORS`,
so the property key and the lookup key can never drift (the keying-vs-rendering
mismatch that made these ops undispatchable at v0.19.0). Reserved expansion
keeps `/` literal by design, so `_substitute_path` hardens the value before it
renders (#S04): the reserved safe set excludes `?` / `#` (a path value can
never open a query string or fragment) and a `.` or `..` dot-segment
(`operations/_rfc6570.has_dot_segment` — the same shared leaf) is rejected with
`ValueError` before encoding (the HTTP client drops a `.` part, so `id="."`
would also reach another endpoint), so the resolved wire path can never leave the op's
declared template that the audit gate authorised. A spec declaring both
`path` and `+path` as **path** parameters collapses onto the same bare key and
raises `InvalidSchemaError` rather than silently dropping one. The collision
guard is scoped to path-vs-path only: a name shared *across different* `in`
locations (the legal OpenAPI `id`-in-path + `id`-in-query) is **not** a fault —
it flattens to one property, and the **path** location wins regardless of
declaration order so the path template var stays substitutable (a query/header
twin can't shadow the op into being undispatchable).

#### Header parameters never replace the sign-in headers

An `in: header` parameter whose name is reserved (any case:
`Authorization`, `Proxy-Authorization`, `Cookie`, `Host`, `Content-Length`,
`Transfer-Encoding`, and the one-hop connection headers `Connection`,
`Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`, `Upgrade` —
`connectors/_shared/call_headers.RESERVED_CALL_HEADERS`) gets no property in
the stored parameter schema, so `additionalProperties: false` refuses a call
that names it. MEHO sets these headers itself; OpenAPI also says an
`Authorization` header parameter is ignored. At dispatch, the header
parameters ride `extra_headers` as a `CallHeaders` dict
(`resolve_ingested_request` in `operations/_branches.py`).
`HttpConnector._request_json` / `_post_json` add them with
`merge_call_headers`, which raises `ValueError` before any request when a
call header is reserved or has the name of a header `auth_headers` set for this
request (an `X-API-Key` sign-in, for example). This also covers operations
stored before the ingest rule. The error names the headers, never their values.

A plain `dict` in `extra_headers` is connector code's own headers (a session
token, an `Accept` version). It is not checked, and its value replaces a
header `auth_headers` set with the same name in any case, so only one goes
out (`request_headers` in `call_headers.py`). A connector that overrides
`_post_json` and passes `extra_headers` on, or copies it with `copy()` or
`|`, keeps the `CallHeaders` type, so the check still runs.

### `GroupProposal` / `GroupingResult` / `GroupingConfig` (`ingest/llm_groups.py`)

Pydantic `frozen=True` model + two frozen-slotted dataclasses, one
per role in the T3 grouping run:

* `GroupProposal` — the per-group dict the LLM emits in Pass 1
  (`group_key`, `name`, `when_to_use`). Snake-case key enforced via
  validator; oversized prose rejected via bounded `max_length`.
* `GroupingResult` — counts + timings the orchestrator returns
  (`groups_created`, `operations_assigned`, `operations_unassigned`,
  `unassigned_op_ids`, `llm_call_count`, `llm_duration_ms`, and
  `groups`: one `GroupSummary` per group). Surfaced in the operator-facing CLI / API
  at T5.
* `GroupingConfig` — tunable knobs (`batch_size`, `min_groups`,
  `max_groups`). Constructed from the keyword arguments to
  `run_llm_grouping()`; `validate()` raises `ValueError` before any
  LLM or DB I/O.

`LlmOutputInvalid` (in `exceptions.py`) raises when either pass
returns malformed JSON or output that fails schema validation. It
carries `pass_name` (`"propose_groups"` / `"assign_ops"`),
`raw_output` (the verbatim model response, capped in the message
preview), and `parse_error` (the underlying `ValidationError` or
`JSONDecodeError`).

### `IngestionResult` (`ingest/register_ingested.py`)

Frozen dataclass returned from `register_ingested_operations()`.
Carries per-call counts (`inserted_count`, `updated_count`,
`skipped_count`) plus two flags (`connector_registered`,
`operations_grouped`) the CLI / API caller surfaces in operator
output. `operations_grouped` is always `False` in v0.2 — T3
flips it after the LLM-grouping pass runs.

`safety_changes` (#2702) is a tuple of frozen `SafetyChange`
entries — one per **existing** row whose `safety_level` the call
overwrote with a different value. An operator's stricter level is an
override kept apart from the row (#4711, see
[Operator overrides of risk level and approval](#operator-overrides-of-risk-level-and-approval-4711)),
so a re-ingest never overwrites it and it never shows up here. Both existing-row update paths in
`_upsert.py` capture the diff (the body hash covers embedding text,
not safety metadata, so the skip-re-embed branch can carry a
reclassification too). After the upsert loop,
`_collect_safety_changes` joins the changed op_ids against `Sensor`
rows pinning `(connector_id, op_id)` and attaches each pinning
sensor's id / name / tenant_id as `AffectedSensor` entries. The join
follows the ingest's own tenant scope: a tenant-scoped ingest
overwrote only that tenant's descriptor rows, so it filters
`Sensor.tenant_id` to match — other tenants' sensors resolve their
own or the built-in rows (the tenant row is authoritative, see
[Tenant connector row is authoritative](#tenant-connector-row-is-authoritative-3870)) and
listing them would show other tenants' sensor identities. Only a built-in /
global ingest (`tenant_id IS NULL`) is deliberately unfiltered,
since the built-in rows serve every tenant's Sensors. One structlog
warning `ingest_safety_class_changed` fires per change (keyed with
op_id, old, new, affected sensor count). The wire twin
`SafetyChangeModel` rides `IngestionResultModel.safety_changes`
(additive, `default_factory=list`), so the REST ingest response, the
async job report, and the MCP `meho_connector_ingest` tool all carry
it with no breaking shape change. Report-only: nothing is re-gated
at dispatch and no Sensor is parked — this is the platform-level
half of the create-time-only trade-off documented in
`checks/runner.py` (see `docs/codebase/sensor.md`).

### `GenericRestConnector` (`ingest/connector_registration.py`)

Auto-generated `HttpConnector` subclass synthesised on first ingest
of a `(product, version, impl_id)` triple. Concrete `auth_headers`
raises `NotImplementedError` with operator-readable guidance; the
review-queue gate (T4) keeps every ingested op `is_enabled=False`
until the operator replaces the shim with a hand-rolled per-G3.x
subclass that adds the auth path. The shim makes the connector
resolvable through the v2 registry so spec ingestion can proceed
before the per-product Initiative work lands.

Two operator-facing surfaces flag an unreplaced shim:

* **Dispatch-time** (G0.23-T1 #1627) — the shim's
  `NotImplementedError` maps to the structured
  `connector_unsupported` error with
  `extras.cause='unreplaced_auto_shim'` (see
  `docs/codebase/error-message-shape.md`). G0.25-T2 (#1753) adds
  `extras.sibling_impl_id`: when a hand-rolled class for the same
  `(product, version)` already ships under a different `impl_id`
  (i.e. the shim is shadowing it — the near-miss footgun), the
  remediation names that sibling and says "re-ingest under it"
  instead of "write a subclass" (one already exists). Resolved via
  `sibling_handrolled_impl_id()`.
* **Enable-time** (G0.23-T4 #1630) — `ReviewService.edit_op` with
  `is_enabled=True` probes `resolved_auto_shim_class()` (same
  module): a resolver replay against the op's `(product, version)`
  label that returns the winning class's name when the production
  tie-break ladder would still land on a `GenericRestConnector`
  subclass. The PATCH `…/operations/{op_id}` route then returns 200
  with `warnings=[{code='unreplaced_auto_shim', connector_class,
  message}]` (it returned 204 before #1630), the
  `meho_connector_edit_op` MCP tool mirrors the same `warnings`
  list, and `meho connector edit-op --enable` prints
  `warning (unreplaced_auto_shim): …` to stderr. Advisory only —
  the flag is still set (a shim-backed op may be pre-enabled ahead
  of its subclass landing), and resolver misses/ties fail soft to
  "no warning" rather than blocking the write.

### `ProfiledRestConnector` + the tri-state `shim_kind` predicate (G0.28-T1 #1967)

`ProfiledRestConnector` (`connectors/profiled.py`) is the **sibling** of
`GenericRestConnector` — an `HttpConnector` subclass, **not** a
`GenericRestConnector` subclass — that a reviewed declarative
`ExecutionProfile` plugs into to make an ingested REST connector
dispatchable (Initiative #1965; the profile schema/machinery land in
T3–T7). `ProfiledRestConnector` runs calls from its attached profile. Its login
and request code raises `NotImplementedError` only when no profile is
attached, or when the target asks for an auth model other than a shared
service account. Its `execute` always raises `NotImplementedError`: like
every typed connector's `execute`, it is an unused shim, because an
ingested operation runs through the dispatcher from its stored row.

The gate that makes this possible is the **tri-state dispatchability
classifier** that replaces the binary `issubclass(GenericRestConnector)`
predicate. Each connector class advertises a `_shim_kind`
(`connectors/base.py`), read everywhere via the `shim_kind()` helper —
never `issubclass`:

| `shim_kind` | Class | Dispatchable? | Resolver tier |
|---|---|---|---|
| `"none"` | hand-coded (default) | yes | highest — a bespoke class always wins |
| `"profiled"` | `ProfiledRestConnector` | yes (once profiled) | middle — beats a bare shim, loses to a hand-coded class |
| `"bare"` | `GenericRestConnector` auto-shim | no (`auth_headers` raises) | lowest — demoted whenever any dispatchable candidate exists |

`"profiled"` is its own tier (not folded into `"none"`) because a
profiled connector carries a bounded `supported_version_range` derived
from the ingested spec that can be *narrower* than a hand-coded class's
broad range. Were it classified identically to a hand-coded class, the
resolver's most-specific-version-match step would let a profiled
connector out-specific — and so shadow — a bespoke connector for the same
`(product, version)`, reinstating the #1750/#1798 product-shadowing
footgun. The resolver's tier-demotion rung
(`_demote_lower_dispatch_tiers`, `connectors/resolver.py`) runs *before*
the specificity step and keeps `none > profiled > bare`, so a hand-coded
class always wins regardless of version-range span or `priority`.

The six former binary-predicate sites all read `shim_kind` now:
`resolver._demote_lower_dispatch_tiers` (tri-state ladder),
`dispatcher` (`is_auto_shim` = `shim_kind == "bare"` so only a bare shim
yields `cause='unreplaced_auto_shim'`; a profiled connector that raises
gets the generic `unsupported_feature`), `handrolled_class_for_impl_id`
and `sibling_handrolled_impl_id` (defer to / name any *dispatchable*
class, `shim_kind != "bare"`), `resolved_auto_shim_class` (warns only on
a `"bare"` resolve), and `delete_connector._auto_shim_keys_for_triple`
(auto-deregisters only `"bare"` shims; a profiled connector's
registration lifecycle is owned by the profile-stamping path, T5 #1971).
The `register_connector_v2` product↔impl_id round-trip hard-fail is
class-agnostic, so it still rejects a divergent profiled registration.

### Profile review-gate interlock (G0.28-T5 #1971)

Stamping an `ExecutionProfile` makes a connector **dispatchable** but must
never **auto-enable** dispatch — that property is security-load-bearing.
`ReviewService.record_login_setup(connector_id, *, tenant_id,
connector_class)` (`ingest/service.py`) is the stamp seam;
`record_profile_stamp` is a thin wrapper that returns `True` when the
scope's calls use the new class:

- It registers the `ProfiledRestConnector` (carrying the vetted profile)
  for the connector's `(product, version, impl_id)` key in the table of
  its scope (see "Login setups are kept per tenant" below), making it the
  resolved class for dispatch in that scope.
- It does **not** touch any op's `is_enabled` or any group's
  `review_status`. Every ingested op stays `is_enabled=False` /
  `review_status='staged'` exactly as ingested.
- It writes one `meho_connector_profile_stamp` (`OP_PROFILE_STAMP`) audit
  row when the outcome is `registered` or `replaced`; a stamp of the same
  login setup again is `unchanged` (no duplicate row). Passing a
  non-profiled class (`shim_kind != "profiled"`) raises `TypeError`.

The interlock that blocks dispatch is the same one that blocks a staged
bare-shim op: `lookup_descriptor` (`operations/_lookup.py`) hard-filters
`is_enabled = TRUE`, so a staged op is invisible to dispatch regardless of
whether its connector is a bare shim, a profiled connector, or a
hand-coded class. Registering a profiled connector changes *what class
dispatch would resolve to*; it changes *nothing* about which ops are
callable. An operator clears the gate per-op via `edit_op(..., is_enabled=
True)` (or connector-wide via `enable_connector`), exactly as for any
ingested connector.

`edit_op`'s enable-time advisory (`enable_time_auto_shim_warnings`) is
tri-state to match: a `"bare"` resolve still yields the
`unreplaced_auto_shim` dead-end advisory; a `"profiled"` resolve yields a
`profiled_but_unreviewed` advisory (`EditOpWarning.code`) confirming the
enable — not the stamp — is what cleared the review gate and made the op
callable. Both advisories decorate a write that already landed; neither
blocks it.

**Boot-time stamping (#2288).** `record_profile_stamp` had no production
caller until #2288 — shipped profile-backed rows were boot-validated
package data that never became connector classes.
`stamp_catalog_profiled_connectors()` (`ingest/boot_stamp.py`) is the
production wiring: the lifespan calls it once, immediately after
`validate_shipped_artifacts()`, so every catalog row carrying a
`profile_resource` registers a `ProfiledRestConnector` (synthesised from
the already-validated profile by `synthesise_profiled_class`) under the
built-in (`tenant_id=None`) scope. It runs as a synthetic
`system:boot-profile-stamp` operator and does **no** network I/O (it only
re-parses the package-data bytes the boot validator already read). The
result: a fresh deploy has profiled connector classes registered and
resolvable for every profile-backed row, with dispatch still behind the
per-op review gate above (stamping never enables an op).

The path is idempotent and gated by construction: a `(product, version,
impl_id)` triple already served by a hand-coded class — or an already-
stamped profiled class with the same profile — no-ops (logged at debug,
not an error). A key of a shipped profile is never replaced. The
synthesised class's triple is derived from the connector_id
(`parse_connector_id`), not the catalog's raw `product`, so it agrees with
the registry key `record_profile_stamp` lands it under even when the raw
product does not round-trip (a product `_fixture` parses to
`fixture`). A malformed profile has already crashed the lifespan at
`validate_shipped_artifacts()`; the stamp path re-parses with the same
model, so it stays fail-closed as a second line of defence.

### Tenant connector row is authoritative (#3870)

A tenant-scoped ingest gives a tenant its own `endpoint_descriptor` rows
for a connector triple `(product, version, impl_id)`. When such rows
exist, they are the only rows that count for that tenant:

- An op that is **enabled** on the tenant row runs from the tenant row.
- An op that is **disabled** on the tenant row is refused (`unknown_op`).
  It does not fall back to the built-in row, even when the built-in row
  has it enabled.
- An op that is **absent** from the tenant row is refused the same way.
- A tenant with **no** descriptor row for the triple uses the built-in
  rows (`tenant_id IS NULL`), as before.

Ownership is decided by descriptor rows in any `is_enabled` state, so
disabling every op on the tenant row leaves the tenant with nothing to
run on that connector. To use the built-in row again, delete the tenant
row (`meho connector delete <id>`, which works on the tenant scope).

One predicate, `visible_scope_clause` in `operations/_lookup.py`, carries
this rule. `lookup_descriptor` (dispatch, preview, sensors, gateway
commands), `descriptor_exists_any_state`, `count_known_ops`,
`list_operation_groups`, and `search_operations` (both the PostgreSQL SQL
in `_search.py` and the SQLite fallback) all filter on it, so they always
agree. The `GET /api/v1/connectors` listing still shows both rows; its
`shadowed_by_tenant_scope` marker on the built-in row now means the
built-in row is not used at all for that tenant. The marker is set only
when the tenant row has the same product as the built-in row (the rule
dispatch uses); see the next section for the case where it does not.

### Old tenant copy under a former product name (#4889)

A connector id such as `vrli-rest-9.0` names the product by its first
part (`vrli`). Before v0.17.0 the vRLI connector used the product name
`vcf-logs` (#1814). A tenant that ingested its own copy back then still
has `endpoint_descriptor` and `operation_group` rows under
`product='vcf-logs'`. Migrations 0038, 0049 and 0052 moved or removed
only the built-in rows, on purpose, so such tenant copies stay. Since
#1817 the ingest refuses a product that does not match the id, so no
new copy like this can be made.

This old copy is never used: dispatch reads the product from the id
and looks for `vrli` rows, so the tenant keeps running the built-in
copy. Every product-scoped probe in `ReviewService` misses the old rows
too. Before #4889 that meant: `review --prefer tenant` answered a 404
that said "not yet ingested", enable / disable and the
edits fell back to the built-in row (a 403 for a tenant admin, a change
to the shared built-in row for a platform admin), delete answered 404,
and the list marked the built-in row as shadowed even though calls used
it.

The rule now:

- `legacy_tenant_products` in `operations/ingest/_internals.py` finds
  the tenant's rows for the id by `(tenant_id, version, impl_id)` only
  and returns the products that differ from the one in the id. It
  never looks at built-in rows.
- **Review.** `--prefer legacy` resolves to the old copy, and only to
  it; the payload carries the former name in `product`. It also works
  when the tenant has a copy under the current product, so the operator
  can look at the copy the delete removes first. `--prefer tenant`
  resolves to the old copy only while the tenant has no current copy;
  with one, it shows the current copy. `--prefer builtin` shows the
  built-in copy. Without `--prefer` the service raises
  `LegacyTenantConnectorCopyError` (whether or not a built-in row
  exists) instead of showing the built-in row as if the tenant had
  nothing. `--prefer legacy` without an old copy is a 404, never a
  slide to another copy.
- **Enable, disable, edit group, edit operation, enable group, confirm
  the attributes of a group.** They raise `LegacyTenantConnectorCopyError`
  instead of falling back to the built-in row.
- **Delete.** In the tenant scope the delete targets the old copy
  first, also when the tenant has a copy under the current product.
  The old copy can never be called, so removing it first never takes
  away a working operation, and the list's clean-up hint stays safe to
  follow. A second delete then removes the current tenant copy. The
  built-in copy stays, and the audit payload records the deleted
  `product`. The
  residual probe and the auto-shim walk in `delete_connector.py` use
  the triple parsed from the id, so rows under a former name never keep
  a shim alive and never count as residual.
- **Error shape.** The fronts map the error to REST `409` and MCP
  `-32602` with the structured detail `connector_legacy_tenant_copy`
  (`connector_id`, `legacy_product`, `product`, `tenant_id`,
  `message`). The message names the old copy, says that calls use the
  current product name, and gives the way out: review it with
  `prefer=legacy`, or `meho connector delete <id>`. It never suggests
  an ingest. The CLI prints the message as a plain `HTTP 409` error.
- **List.** The built-in row is marked `shadowed_by_tenant_scope` only
  when the tenant row has the same `(connector_id, product)`. The old
  tenant row is listed with `dispatchable=false` and a `next_step`
  whose `verb` is `meho connector delete <id>` and whose `rationale`
  says the copy can never be called and that the delete removes the
  old copy first. The old row skips the dispatcher round-trip filter
  (`_resolves_through_dispatcher`), which probes the product parsed
  from the id: without a built-in or current-product copy that filter
  would hide the old copy. When the tenant also has a current copy,
  two `scope=tenant` rows share the id; `product` tells them apart.
  No new list field was added.

Do not fix such a copy by renaming its rows to the current product.
Since #3870 a tenant's own copy is the only copy used for that tenant,
and the old copy lacks the hand-written ops of the built-in copy
(`vrli.event.query`), so the tenant would lose them.

### Operator overrides of risk level and approval (#4711)

An operator can make an operation stricter: raise its risk level,
require approval, or turn it off. The change stays after a restart, an
upgrade and a new ingest of the API description.

**Where the values live.**

* `endpoint_descriptor.safety_level` / `requires_approval` hold the
  *classification*: the value in code (typed and composite operations)
  or from the API description plus its safety floors (ingested
  operations). Typed registration at every start and every re-ingest
  write only these columns.
* `operation_policy_override` (migration `0127`, model
  `OperationPolicyOverride`) holds the operator's choice, one row per
  scope and operation name `(product, version, impl_id, op_id)`.
  `tenant_id` is the scope: a tenant UUID (that tenant only) or `NULL`
  (the whole install). Keyed on the name, not on a descriptor id, so a
  re-ingest that deletes and re-creates rows keeps it.
* Turning an operation off still writes `endpoint_descriptor.is_enabled`
  as before; both registration paths already keep it. A per-tenant
  on/off switch for built-in operations is a separate task.

**The effective values** (`operations/op_policy.py`,
`effective_policy`):

* risk level: the highest of the classification and every override that
  applies (install-wide plus the caller's tenant);
* approval: required when the classification or any override says so.
  The only way to turn it off is an override with
  `requires_approval=false` (see below). A destructive operation always
  requires approval.

A write step of a multi-step operation uses the override rows of its
operation the same way, at the step gate and in the step preview
(`apply_step_policy`, see
[policy-classification.md](policy-classification.md)). There an override
only makes the step stricter: one with `requires_approval=false` leaves
the step's own approval flag as it is.

A classification entry for the connector, group or operation raises no
level and adds no wait: no call reads it; see
[policy-classification.md](policy-classification.md).

`lookup_descriptor` (dispatch, preview, checks, gateway mint, governed
sub-operations, service grants), the operation contract,
`search_operations` hits, `describe_descriptor` (`GET
/api/v1/operations/{descriptor_id}`, the console operation drawer and run
window), the operations list on the console connector page and the review
payload all read these effective values, so a call, a preview and the
approval check always agree. For example, a typed operation raised to
`destructive` shows the preview step in the console, because a
destructive call needs a preview. The
review payload also carries `classified_safety_level` /
`classified_requires_approval` (the floor).

The review payload's `requires_approval` stays the setting "always wait,
also in the web console". Next to it, `token_call_waits` says whether a
call made with a token (CLI, REST, MCP, an agent, a service login) waits
for approval by the default policy: such a call runs only `safe`
operations at once, so every other level waits
(`operations/caller_waits.py`, evoila/meho#8170). `meho connector review`
shows it as the `tok` column. `meho policy explain` gives the answer of one
call.

**Edit rules** (`apply_policy_edit`, called by `ReviewService.edit_op`):

A reason never holds a secret. Before anything else, `apply_policy_edit` and
`remove_override` check the reason with `reason_refusal`
(`operations/change_reason.py`, which uses `contains_secret` from the
settings schema). A reason that looks like a secret raises
`OpPolicyEditError` with code `reason_looks_like_secret`: REST answers 400,
MCP answers invalid params, and the console shows the refusal. MEHO writes
nothing, and no audit row, answer or log line holds the reason. The check
is in the service, so every way in gets it.

| Edit | Who | Scope | Result |
|---|---|---|---|
| raise the risk level (any of the four levels) | tenant admin | own tenant | override; `destructive` also requires approval |
| raise the risk level | platform admin, built-in operation | whole install | override |
| require approval | tenant admin / platform admin | as above | override |
| set the level back to the classification | same scope | same scope | override field removed, value from code applies |
| remove an override (`remove_override`, `ReviewService.remove_op_override`) | platform admin: any scope; tenant admin: own tenant only | the named scope | override row deleted; when that ends approval in the scope, the approval-off checks apply |
| a level below the classification | anyone | - | refused, `risk_level_below_classification`: open a pull request |
| `requires_approval=false` where the classification requires it | platform admin, with a non-empty `reason` and a fresh sign-in | whole install (built-in) or the row's tenant | override `false`; listed in the reduced-approval report |
| `requires_approval=false` on a destructive operation | anyone | - | always refused, `approval_off_destructive` |
| `requires_approval=false` on an operation with a caller-address parameter | anyone | - | always refused, `approval_off_caller_address` |
| `requires_approval=false` on an operation registered as a change of rights (`register_rights_change_op`, `register_grant_op`) | anyone | - | always refused, `approval_off_rights_change`; an older override row with approval off does not count either |

For an operation that a connector marked with `declare_per_call_approval`,
the edit "approval off" also ends the per-call wait. After it, a person in the
web console runs a `caution` operation at once, and a `dangerous` operation
still waits because of its risk level. A standing grant or a run approval still
does not cover the operation. The edit is refused for a destructive operation
(`approval_off_destructive`), for an operation with a caller-address parameter
(`approval_off_caller_address`), and for a change of rights
(`approval_off_rights_change`).
An operation that writes or makes a credential, for example `harbor.robot.create`
or `pfsense.openvpn.user.create`, keeps its approval: the edit does not end its
wait.

**Every edit that ends approval passes the same checks.** The rule looks
at the result, not at the field in the request. When the effective
approval goes from required to not required, the edit needs
`platform_admin`, a reason and a fresh sign-in, and it is refused for a
destructive operation and by the MCP tool. This also covers removing an
override that required approval, and setting a level back from
`destructive` (which ends the approval that `destructive` brings). A
tenant admin who lowers their own `destructive` override can keep
approval by also sending `requires_approval=true`.

**An install-wide change is checked in every scope it reaches.** An
install-wide override also applies to a tenant's own copy of the
operation (a tenant row with the same name), and that copy may have its
own classification. Before an install-wide override is lowered or
removed, `apply_policy_edit` / `remove_override` look at every tenant
with its own copy or its own override: when approval ends for any of
them, the approval-off checks apply, even when the built-in operation
keeps approval. The audit row names those tenants in
`approval_ended_for_tenants`. An install-wide `requires_approval=true`
is stored when any tenant needs it: because its copy's classification
does not require approval, or because an approved tenant override turned
approval off. So a platform admin can lower the level, or require
approval again after a tenant exception, and it holds for everyone.

**Edits of one operation run one at a time.** `apply_policy_edit` and
`remove_override` first take a transaction-level PostgreSQL advisory
lock on the operation name (`_lock_operation`), before they read any
override. A second edit or removal of the same operation, in any scope,
waits until the first commits and then reads what it wrote. Without the
lock, two removals in different scopes (the install-wide override and a
tenant's, both requiring approval) could each see the other's row, both
pass the approval-off checks, and leave the tenant without approval.
PostgreSQL releases the lock with the transaction. On SQLite the call
does nothing; `tests/integration/test_operation_policy_override_pg.py`
proves the rule against the real database.

**Each scope's override stands on its own.** The stored value is
measured against the classification, not against the other scopes'
overrides. A tenant that selects `destructive` while the install-wide
override already says `destructive` still gets its own row, so the
tenant's choice holds when the install-wide override is removed. The
same holds for approval: a tenant's `requires_approval=true` is stored
unless the classification itself requires approval and no override turns
it off.

**Removing a tenant's override.** A platform admin's edit of a built-in
operation targets the install-wide override, so it cannot reach a row a
tenant stored. `DELETE
/api/v1/connectors/{id}/operation-overrides/{op_id}?tenant_id=<uuid>`
(`meho connector remove-override <id> <op_id> --tenant <uuid> --reason
<text>`) asks to remove the named tenant's override; without `tenant_id`
it asks for the install-wide one. The request answers `202` and waits
until an admin approves it in the web console (see `policy.md`, "Risk
level and approval edits"). The caller names only an override of the
tenant they act in, or the install-wide one: a request that names
another tenant's override gets `403`, also for a platform admin. When
the removal ends approval in that scope, the request needs
`platform_admin` (`403`) and a reason (`400`). The ask needs no fresh
sign-in: the sign-in that counts is the one of the person who approves
it. `404`
when the scope has no override. The audit row is a
`meho_connector_edit_op` row with `override_removed=true` and
`override_tenant_id`.

An edit that ends approval in any scope it reaches, lowers the level in
force in any of them, or asks to turn approval off, needs a fresh sign-in of the
person who changes it: the sign-in time of that login is at most
`PER_ACTION_SIGN_IN_MAX_AGE_SECONDS` old (`op_policy._refuse_without_fresh_sign_in`,
`auth/fresh_sign_in.py`, see `approvals.md`). That holds on every door:
the edit in the console reads the session's login, and the approved run
reads the login of the person who clicked. A tenant admin may now edit the risk level and approval of a
built-in operation without `platform_admin`: the change is an override
for their tenant, not a write to the shared row. Every other field of a
built-in row still needs `platform_admin`.

**Surfaces.** REST `PATCH /api/v1/connectors/{id}/operations/{op_id}`
(body field `reason`), the CLI `meho connector edit-op --safety
safe|caution|dangerous|destructive --reason <text>`, and the MCP tool
`meho_connector_edit_op`. The MCP tool passes `tighten_only=True`: it
refuses `requires_approval=false` and any level below the current one
(`edit_tool_cannot_loosen`), so an AI client can never loosen approval
with an admin's token. REST maps refusals to `400` and a tenant admin
turning approval off to `403`. An edit of the risk level or approval
answers `202` and waits until an admin approves it in the web console;
the ask needs no fresh sign-in (see `policy.md`, "Risk level and approval
edits"). The MCP tool also refuses an install-wide edit that would lower
the level of a tenant's own copy.
The console review drawer has no control for the risk level or approval:
each operation row shows them as read-only badges with a link to the
Policy page (`/ui/policy`), which sets them. The row edits only the
catalog: the enabled switch and the custom description.

**Audit.** The `meho_connector_edit_op` row carries `changes`
(`{field: {"old", "new"}}` for the risk level, approval and
`is_enabled`, with effective values; a field that changed as a side
effect is recorded too, for example approval when a raise to
`destructive` turns it on), `scope` (`tenant` / `install`),
`approval_ended_for_tenants` (the tenants whose own copy of a built-in
operation lost its approval requirement through an install-wide change)
and `reason`, next to the existing `fields_updated` and
`is_enabled_set_to`. An edit of `is_enabled` also records
`row_tenant_id`: the tenant of the edited row, or `null` for a built-in
row. When a group or connector is switched on, the operations a person
switched off stay off, and MEHO reads those choices only from the audit
rows of the same copy: the same tenant, or the built-in copy. One
tenant's switch-on or switch-off of an `op_id` never changes another
tenant's copy or the built-in copy. Older rows without `row_tenant_id`
are matched by the tenant that wrote them and by `scope`. A row that
names neither may come from another tenant, so it can keep an operation
off but never turn it back on. When two edits have the same time, the
switch-off wins.

**Report.** `GET /api/v1/connectors/operation-overrides`
(`?reduced_approval=true` for the operations running with reduced
approval), `meho connector overrides [--reduced-approval]`, and the
console page `/ui/connectors/overrides`. A tenant admin sees the
install-wide rows and their own tenant's; a platform admin sees all.
The CLI table shows the tenant id in the scope column, so a platform
admin can pass it to `remove-override --tenant`.
Each row shows the risk level and approval that apply in the row's scope
(the classification with every override there), not the stored override
fields. The reduced-approval view lists an override only while approval
is really off, so an exception that a later raise to `destructive` made
void drops out. A later edit that does not touch approval keeps the
reason, author and time of an approval exception.

**Upgrade.** An edit made with an older release wrote the descriptor row,
so it is lost at the next start (typed) or re-ingest (ingested). Existing
stricter edits on rows stay until then; re-apply them once with
`edit-op` to make them stick.

### Confirm the attributes of a group (#7327)

An imported operation has the same nine attributes as a typed one (the
rule table in `operations/attribute_rules.py`, see
`docs/codebase/policy-classification.md`). Nobody writes them in code. A
person confirms them, one group of operations at a time. Until then the
stored attributes are empty, and the rule table gives `destructive` for
the operation.

- **The suggestion.** `suggestion_for(row)` in
  `ingest/attribute_suggestion.py` reads the HTTP verb, the import's own
  delete decision and the marks of the floors. The delete decision comes
  from the import, which stores it on the row as `deletes_at_import`: true
  for a `DELETE`, or when a delete name is in the `operationId` or the
  path (the same rule that turns approval on). The import sets it for
  every operation it parses; the parsed operation has no value until
  then. When it is true, the suggestion is `change`, deletes, cannot be
  undone, whatever the verb. So a `GET` with a delete name is suggested as
  a change that deletes: that is the stricter answer, on purpose.
  Otherwise `GET` and `HEAD`: `read`, every yes-or-no attribute no;
  every other method (`POST`, `PUT`, `PATCH`, `OPTIONS`, `TRACE`):
  `change` with no delete. A removal that only a connector's own
  safety floor knows is not part of the import's decision. The
  credential class and the caller-address mark come from the floors (the
  op class and `x-meho-caller-address` on the row). MEHO uses the
  suggestion only to show it, and when a person confirms "as suggested".
  It is never stored on its own and decides nothing. No answer that an
  agent reads holds `deletes_at_import`.
- **A row imported with an earlier release.** Its `deletes_at_import` is
  empty. MEHO stores only the address and the checksum of an API file,
  not its text, so it cannot read the `operationId` again.
  `import_delete_decision(row)` says what it knows: a `DELETE` or a delete
  name in the path gives "deletes". For any other such row the suggestion
  has no answer for "deletes" and "cannot be undone": its stored risk
  level and approval flag do not prove whether a delete name raised them.
  A confirm "as suggested" of a group that holds such a row
  is refused: the REST route answers 400, the CLI reports it, and the
  console shows the refusal beside the button. The refusal says how many
  operations have no answer, names the first ten, and gives the two ways
  out: import the API file again, or send explicit answers for the group.
  Nothing is stored. In the console's bulk step such a group has no tick
  box: the bulk route refuses a request that names it before any write,
  and the console shows the refusal below the table; the text names the
  group too. One helper builds this check and its text for both steps
  (`refuse_unknown_deletes` in `ingest/group_attributes.py`). A new import writes the decision; a new import that
  only writes it keeps a confirmed group confirmed. A person's explicit
  answer is not changed by a new import: with an empty decision, a "does
  not delete" for such a row can only come from a person's explicit
  answer.
- **The confirmation.** `POST /api/v1/connectors/{connector_id}/groups/{group_key}/confirm-attributes`
  (`api/v1/connectors_group_attributes.py`), the CLI verb
  `meho connector confirm-group <connector_id> <group_key> (--as-suggested | --file <answers.json>) [--prefer tenant|builtin]`,
  or the button "Confirm as suggested" in the console review drawer. The
  body is `{"as_suggested": true}`, or `{"operations": [...]}` with one
  answer per imported operation of the group: its `op_id` and all nine
  attributes (`effect`, `credential`, `changes_rights`, `caller_address`,
  `cannot_be_undone`, `runs_caller_code`, `turns_off_safeguard`,
  `interrupts_service`, `deletes`). A missing operation, an unknown
  operation or a missing attribute refuses the whole request (400 with the
  op id; for a missing attribute also its name, never a value the caller
  sent); nothing is written.
- **A missing connector package.** A group that holds an imported
  operation of a connector package that is not installed is refused, as
  suggested and with explicit answers alike. The list of imported groups
  and the "not confirmed" table of the review drawer leave that operation
  out (`listed_imported_row_clauses`). The REST route answers 400, the CLI
  reports it, and the console shows the refusal beside the button. The
  text names the group and how many of its operations belong to a
  connector package that is not installed, and says what to do: install
  the missing package, or remove the import. Nothing is stored, also not
  on that operation. `confirm_group` in `ingest/group_attributes.py`
  checks this for the single step and for the bulk step, with the same
  text (`refuse_hidden_rows`), as the first check. In the bulk table
  such a group has no tick box, and its row gives this text first, also
  when another operation of the group has no delete answer. The group body
  shows its "Confirm as suggested" turned off with the same text
  (`GroupAttributes.not_confirmable`, from `not_confirmable_reason`), so
  the table and the group never disagree.
- **Who.** The role is checked against the group's scope after MEHO finds
  the group: an Admin of the tenant for a tenant import, a platform admin
  for an install import, and only a person: a machine login gets
  `403 human_principal_required`. A platform admin counts as an Admin of
  the tenant, whatever their role group there is (also Readers), in the
  console and over REST (`Operator.effective_tenant_role`). The REST
  route checks the Operator role first (`require_role(TenantRole.OPERATOR)`,
  the rule of the console drawer): a person below it gets
  `403 insufficient_role`, before any copy is named. The console
  shows "Confirm as suggested" to an Admin of the tenant. The console
  review drawer opens for an Operator or an Admin of the tenant. When
  MEHO cannot read the connector (the "ambiguous" or "not found" panel),
  it shows the panel only to such a person; any other person gets
  `403 operator_required`. The
  two console confirm routes (the single "Confirm as suggested" and the
  bulk step) check this read role first. A refusal that tells about the
  connector (not found, a former product name, no Admin role) is shown
  only to a person who may open the drawer; anyone else gets
  `403 operator_required`, for an existing connector and a missing one
  alike.
- **Pick a copy (console).** One connector id can be stored in more than
  one copy: the tenant's own import, an install-wide import, and a tenant
  copy under a former product name (`find_copies` in
  `ingest/connector_copies.py`). When the drawer request names no copy,
  the drawer asks this shared copy lookup first. With two or more copies
  it answers `409` with the dialog "Pick a copy"
  (`ui/routes/connectors/review_copy.py`, `_review_pick_copy.html`; the
  header `Meho-Review-Pick-Copy` lets `review-pick-copy.js` swap it in).
  It lists the copies the person may read: every copy for an Operator or
  an Admin of the tenant; a platform admin counts as an Admin. The parts of the drawer answer the same way when the
  request names no copy: the group body, the table "Groups not confirmed"
  and the line "Operations in no group". With one copy, also one under a former product name,
  the drawer opens as before, with no `prefer`. A click opens the drawer
  with `?prefer=tenant`, `builtin` or `legacy`, the `prefer` value of the
  REST review read. The label, the controls and every URL of the drawer
  come from the copy the read loaded (`loaded_copy`), not from the
  request: `?prefer=tenant` loads a copy under a former product name when
  the tenant has no current copy, and the drawer then shows that copy
  read-only with `?prefer=legacy`. Every URL carries the value: the
  groups, the table, the line "Operations in no group", both confirm steps
  and the single-operation edit. The writes resolve the named copy
  (`_resolve_writable_scope` with `prefer`) and keep their role checks, so
  a tenant Admin who picks the install-wide copy is refused at the confirm
  step. A copy under a former product name opens read-only: MEHO never
  calls it, so the drawer offers no edit and no confirm, and a hand-made
  write to it is refused with `409 connector_legacy_tenant_copy`.
- **A console write that names no copy.** The console calls the writes
  with `one_copy_only=True`. When the request names no copy, the write
  reads the copies one time, in its own transaction, and writes to exactly
  that copy (`_resolve_picked_copy`); no second query chooses a copy.
  With more than one copy it is refused before anything is stored (`409
  connector_scope_ambiguous`). Before it reads the copies, the write
  takes the lock that an import of the connector holds until its commit
  (`lock_connector_op_classes`). So an import of a second copy commits
  before the write reads the copies, and the write is refused, or waits
  until the write has committed. Right before the commit the write checks
  the copies once more (`_check_copies_before_commit`). This covers a
  drawer opened on the only copy, with a second copy imported before or
  during the click. The console then shows the
  dialog "Pick a copy" in place of the drawer, with the line that nothing
  was stored. The dialog lists the copies the person may act on, and the
  role check runs on the copy that is picked. It holds for
  the confirm of a group, the confirm of the line "Operations in no group"
  and the edit of one operation. The REST routes keep their own rules.
- **Risk level and approval with more than one copy.** An edit of the
  risk level or of the approval setting is stored as an override keyed on
  the name of the operation (`OperationPolicyOverride`: product, version,
  implementation, operation id), in the tenant or for the whole install.
  The tenant's import and the install-wide import share that name, so the
  override holds for both. When the id has a tenant copy and an
  install-wide copy, each operation row shows these two values read-only;
  one sentence at the top of the group body says that they hold for this
  tenant's import and the install-wide import and are not changed in this
  view. A console request
  that changes them anyway is refused with `400
  policy_holds_for_every_copy` and stores nothing. A copy under a former
  product name has a product name of its own, so its override is its own:
  it does not count here (`op_policy_is_shared` in
  `ingest/connector_copies.py`). With a current tenant copy and a copy
  under a former product name, and no install-wide copy, the drawer of the
  tenant copy has these controls, and an edit stores one override. With one
  copy the controls work as before.
- **What is stored.** `ReviewService.confirm_group_attributes` writes, in
  one transaction: the attributes on each imported row of the group
  (`effect`, `changes_rights`, `deletes`, `cannot_be_undone`,
  `runs_caller_code`, `turns_off_safeguard`, `interrupts_service`), the
  person's `sub` and the time in `operation_group.attributes_confirmed_by`
  and `attributes_confirmed_at`, and one
  `meho_connector_confirm_group_attributes` audit row (event class
  `config_change`) with the group, the scope, the count and whether it was
  "as suggested". The group row is locked first, and each row gets all of
  its attributes written, so two confirmations of one group never mix:
  the group holds the answers of the last person. Typed rows of a
  mixed group are not touched: their code declares them.
- **Credential class and caller address.** These two come from the
  connector's code and its spec corrections, stored in the op class and
  the parameter schema. Decisions read those today, so a confirmation
  never changes them. An answer for these two must be what the floors set;
  another answer is refused with the op id.
- **The decision of a call reads the confirmation.** The stored risk
  level, the approval flag, `is_enabled` and the op class of a row stay
  as they are. Since release 0.50 the decision of every call
  (`decide_call`) reads the level in force, which uses the rule table on
  the stored attributes of an imported row (`facts_of`). An imported
  operation whose facts nobody confirmed has the level `destructive` by
  the table; with no preview it is `dangerous` and waits on every call,
  and no grant covers it. On a target marked high risk such a call is
  refused. So confirm the groups of an imported connector. The step
  rules do not read `changes_rights`: a change of rights in a target
  system adds no wait by itself.
- **Read the stored facts of one operation.** `GET
  /api/v1/operations/{descriptor_id}` (role Admin, as before) has a `facts`
  block with the nine facts the policy model reads. They come from
  `facts_of`, the function the decisions use
  (`operations/stored_facts_read.py`), so the read shows what a decision
  sees, also after a confirm with own answers that differ from the
  suggestion. A fact that is not stored is `null`. For an imported
  operation, `facts_confirmation` says who confirmed its group and when
  (`confirmed`, `confirmed_by`, `confirmed_at`); `confirmed` is false for a
  group nobody confirmed and for an operation in no group. It is also false
  when the confirmation is not whole: a blank name, no time, or a stored
  answer missing on the operation. Only a group of the operation's own
  tenant counts, and `confirmed_at` is in UTC. For any other operation
  `facts_confirmation` is `null`.
- **See which groups still wait.** `GET /api/v1/connectors/imported-groups`
  (`api/v1/connectors_imported_groups.py`), or the CLI verb
  `meho connector groups [connector_id] [--unconfirmed] [--json]`. One row
  per group that holds an imported operation, for all connectors the
  caller may read (the install's and its own tenant's; role Operator, like
  the review read): `connector_id`, `product`, `scope`, `group_key`, `name`,
  `review_status`, `attributes_confirmed_by`, `attributes_confirmed_at`,
  `imported_op_count`, `enabled_op_count` and `undeclared_op_count`.
  `enabled_op_count` counts the imported operations whose install setting
  is on, the value the review read shows as `is_enabled`; a tenant's own
  setting for a built-in operation is not part of it.
  `attributes_confirmed_at` is a UTC time with its offset. The last count
  counts the imported operations of the group with an empty
  stored fact: the level code reads the facts of the operation, not the
  mark of the group, so these are the operations whose calls wait for a
  person. The list `connectors` holds, per connector, the imported
  operations in no group (`ungrouped_imported_op_count`) and the ones of
  them with an empty stored fact (`ungrouped_undeclared_op_count`). The filter
  `connector_id` keeps the connector whose listed id (`<impl_id>-<version>`)
  equals the given string, character for character; the read does not split
  the id into parts, so an id copied from the list finds its groups. `unconfirmed=true` keeps the groups
  with no mark or with an operation with an empty fact. The counts come
  from one place, `ingest/imported_groups.py`, and from one SQL statement,
  so the group counts and the counts of operations in no group show the
  same moment. No MCP tool reads them. A tenant can hold an old copy of a
  connector under a former product name: its rows have the same
  `connector_id` and `scope` as the current copy, and `product` tells the
  two apart (the CLI table shows it as `PRODUCT`).
- **Confirm many groups in one step (console only).** The console review
  drawer loads a table of the connector's groups that still wait
  (`GET /ui/connectors/registry/{connector_id}/review/waiting-groups`,
  `ui/routes/connectors/review_bulk.py`). `ReviewService.waiting_groups`
  resolves the connector's scope like the review read, then
  `waiting_groups` in `ingest/bulk_confirm.py` reads the groups of that
  scope with their imported operations in one SQL statement. It selects
  the rows the list read selects (`listed_imported_row_clauses` in
  `ingest/imported_groups.py`): a row of a connector package that is not
  installed is in neither. Only the product the drawer shows counts, so an
  old copy is not mixed in; for a tenant that holds only an old copy, the
  table answers `409 connector_legacy_tenant_copy`, as the drawer's review
  read does. The counts, the suggestions and the check value of a group
  all come from these rows. Per group: the imported operations, how many are switched
  on, and what "as suggested" stores, in counts: read, change, delete,
  credential, address from the caller. Groups with a delete, a credential
  or an address from the caller come first. A group with an operation
  whose suggestion has no delete answer, or with an imported operation of
  a connector package that is not installed, has no tick box: its row has
  a short badge ("needs a new import" or "from a missing package"), with the
  full reason as its tooltip, and one banner above the table says how many
  such groups there are and what each badge means. With no row to tick,
  the table shows no confirm button. An Admin
  ticks the other groups (or "select all"); the button names the totals
  (`static/src/app/review-bulk-confirm.js`). The click
  (`POST .../review/confirm-groups`) needs a web session, the CSRF token
  and a fresh sign-in. `ReviewService.confirm_groups_as_suggested` refuses
  an agent, service or runner login and checks the role like a single
  confirmation. It locks every group of the connector in the order of the
  group id, then every imported operation of the ticked groups in the
  order of the row id. The locks hold until the commit: an edit of one of
  these operations (for example `meho connector edit-op --enable`) that
  comes in during the step waits, and then sees the confirmed group. Then,
  for each ticked group, it refuses by name a group with an
  operation that has no delete answer or with an imported operation of a
  connector package that is not installed, and checks the group against the
  check value the page showed: a hash of the group's id, the scope of its
  copy of the connector, its mark, and of each imported operation: its op
  id, whether it is switched on, and what "as suggested" stores. A group
  that changed since the page was built refuses the whole step with "the
  groups changed since this page was built; load it again": the click
  resolves to another copy of the connector, the group is gone, an
  operation joined or left the group, an operation was switched on or off
  or its suggestion changed, or the group has a new mark.
  Then it runs
  `confirm_group` once per group, in one transaction, and writes one
  `meho_connector_confirm_group_attributes` audit row per group with
  `"bulk": true`. It stores exactly what the single "as suggested" button
  stores: the seven facts and the group's mark, for exactly the operations
  the row counted. The stored risk level of an operation is not touched.
  After a single group is confirmed, the table loads again (the event
  `meho:review-group-confirmed`); after a bulk confirmation, the group
  details that are open load again (`meho:review-groups-confirmed`), and a
  group loads again each time it opens. There is no REST route, no CLI
  command and no MCP tool for this step.
- **Confirm the imported operations in no group (console only).** The same
  table has one more line at its end, "Operations in no group", while one
  imported operation of the connector that is in no group has an empty
  stored fact (`waiting_ungrouped` in `ingest/ungrouped_confirm.py`). The
  line has the counts of a group line and its own check value: a hash of
  the scope of the copy of the connector and, per operation, its op id,
  whether it is switched on, its parameter schema, its seven stored facts,
  and what "as suggested" stores. So a new import that adds a parameter
  changes the check value, also when the facts stay empty. "As suggested"
  stores only for the operations with an empty stored fact; an operation
  whose facts are stored keeps them. The line says how many operations it
  stores and how many it leaves as they are, and its counts of what "as
  suggested" stores cover only the ones it stores. It reads the rows the
  list read selects. Opening the line loads its operations
  (`GET .../review/ungrouped`, `ungrouped_operations`) with no prompt: the
  form keeps its save prompt to itself (`hx-disinherit="hx-confirm"`). Its
  tick box sends the check value as `ungrouped` with the same click; an
  operation to store whose delete answer MEHO does not know takes the tick
  box away, as for a group. When only this line is ticked, the save finds
  the connector by its rows, as the table does (`scope_has_rows`), so a
  connector with no group row is confirmed too. When the id has more than
  one copy and the request names no copy, the table "Groups not confirmed"
  and the opened line answer `409` with the dialog "Pick a copy"; the
  drawer sends the picked copy (see "Pick a copy"). The opened line shows
  what "as suggested" stores for an operation with empty facts, and the
  stored facts for an operation whose facts are kept.
  Each opened operation has a switch:
  `PATCH .../review/ungrouped/operation`, with the op id in the form
  field `op_id`, calls the per-op edit
  (`apply_op_edit`, `is_enabled` only, with `in_no_group_only`) on the
  picked copy. The edit takes the lock of a console write, which an
  import takes too. In the same transaction it checks that the operation
  is a row of this list at that moment (`require_row_as_shown` in
  `operations/ingest/shown_rows.py`): in no group, imported, and of a
  connector package that is installed. If not, nothing is stored. The
  answer of a stored switch is the whole "not confirmed" table again,
  with the list open. The list and the check value of the line come from
  one read of the rows (`ungrouped_line_and_operations`), the tick box of
  the line is not ticked, and the row of the operation shows the warnings
  of the edit. So a person ticks the line after they saw the list it
  covers, and a confirm with an old check value is refused. The switch
  shows only to a person who may write: an Admin of the tenant, and for
  an install-wide import also a platform admin. Switching on asks first.
  When no operation in no group waits, the table has no such line, and a
  link below it opens the list.
  `confirm_ungrouped_as_suggested` runs in the same transaction as the
  ticked groups, after the same person and role checks: it locks every
  group of the connector, then these rows in the order of the row id,
  refuses by op id an operation to store with no delete answer, refuses
  "the operations in no group changed since this page was built" when the
  check value differs, and then stores the suggestion of each operation
  with an empty stored fact (the seven facts; the stored risk level is not
  touched). The panel that asks for a new sign-in and the refusal of an
  agent, service or runner login name the operations in no group when
  only that line is ticked. There is no
  group, so there is no mark: one
  `meho_connector_confirm_ungrouped_attributes` audit row says who
  confirmed, for which connector and scope, and how many operations
  (`"bulk": true`). A later import that changes the method, the path or the
  parameter schema of such an operation empties its facts
  (`_apply_attributes` in `ingest/_upsert.py` does this for every imported
  row, in a group or not), and the line comes back. So does an import
  that turns such an operation into a delete against a stored "does not
  delete" (see "An operation that becomes a delete" below).

**A pack's declared attributes (`attributes_overlay`).** A catalog row can
declare `attributes_overlay`: a list of entries, each with the exact
`method` and spec `path` of one imported operation and all nine
attributes (`AttributesOverlayEntry` in `ingest/declared_attributes.py`).
Each entry must be complete, and the list is unique on `(method, path)`;
otherwise the catalog is refused, like a bad `safety_overlay`. At import,
a row the overlay names gets these attributes (also on a new import). An
entry whose credential class or caller-address mark differs from the
floors stops the import with the op id. After the grouping step, a group
whose imported operations are all named counts as confirmed by
`pack:<product>/<version>` (`refresh_group_marks` in
`ingest/group_attributes.py`, called by the pipeline's grouping phase).

**An import of several files is one whole.** The pipeline parses every
file first. Then it writes the rows of all files in one transaction, which
commits once after the last file (the pipeline's register phase). So a
refusal of any file rolls back every file: no row, no cleared mark, and no
audit row of a cleared mark. The checksum row (provenance) of each file is
written in the same transaction. A refusal names its true cause: the
import checks that no other file owns the op id (`OpIdCollision`) before
it checks the overlay entry of the row (`attributes_not_confirmable`).

The import first collects, then acts once (`register_ingested_specs` in
`ingest/register_ingested.py`). While it writes the rows of all files,
nothing happens outside the transaction. It collects the changed answers
of all files, and right before the commit it clears each group's mark
once, with one audit row per group that names every changed operation of
the whole import. The checksum row of each file is written in the same
transaction, right after that file's rows. Only after the commit does it
register the connector class in memory, set up the login type, and start
the grouping step.

**A new import.** A row whose method, path and parameter schema did not
change keeps its stored attributes. Any other existing row gets empty
attributes (or the overlay's, when the overlay names it), and its group
loses its "confirmed" mark at once. After the grouping step, a group is
not confirmed when it holds an imported operation with empty attributes,
an operation that joined the group in this import (it had no group before
the grouping step, also when it is older than the confirmation or the
overlay declares it), or an operation added after the group was
confirmed. An overlay that names every imported row of the group confirms
it again.

**A person's answers stay theirs.** A group names a person only for
answers that this person gave. When a new import brings an overlay entry
that changes a stored answer of an unchanged row in a group a person
confirmed, the row gets the overlay's value, and the group loses the
person's mark in the same transaction. The group then waits for a new
confirmation, or counts as confirmed by the pack when the overlay names
every imported row of it. MEHO picks this over keeping the stricter of the
two answers: the overlay is the pack's declaration, and a mix of two
answers would be an answer that nobody gave. An overlay entry with the
same answers as the person leaves the mark as it is, and so does a change
in a group the same pack confirmed. An overlay that names every row of
the group gives the group the pack's mark in place of the person's.

This holds for all nine answers. The credential class and the
caller-address mark come from the connector's code, not from the stored
attributes. When a new import changes one of them for an operation of a
group a person confirmed, the group loses the person's mark too, also
when the overlay declares the new value. One comparison does this for
every import: `answer_changes` in `ingest/group_attributes.py` compares
the nine answers of the row before the import (`stored_answers`) with
the answers after it.

**An operation that becomes a delete.** A new import can turn an
operation into a delete without changing its method, path or parameter
schema, for example when only its `operationId` gets a delete name. When
the import's delete decision (`deletes_at_import`) goes from "no" to
"yes", and the stored answer of the operation says it does not delete,
the group loses the person's mark. `new_delete_decision` in
`ingest/group_attributes.py` reports this as one more change, so the same
step clears the mark and writes the audit row; the change names the
operation with `fact: "deletes_at_import"`, `value_before: false` and
`value_after: true`. Clearing the confirm keeps the stored answers of the
operations. The import itself can raise the stored risk level or turn
approval on, as every import does. Only this change counts: a decision that was "yes"
already, or that was empty (a row imported with an earlier release), keeps
the mark. So the answer "does not delete" that a person gives after the
import keeps the mark on each new import of the same file. For a group that is
not confirmed, the console review drawer lists each operation whose
import decision is "deletes" while its stored answer is "does not
delete". The list does not say which change cleared the confirm; the
audit row names it.

The same rule holds for an imported operation in no group. It has no
mark, so the import empties its seven stored facts instead
(`_new_delete_changes` in `ingest/_upsert.py`), and the line "Operations
in no group" of the console review shows it again. One audit row per
import names all such operations (`record_emptied_ungrouped_facts` in
`ingest/group_attributes.py`), in the form of the group row:
`meho_connector_import_changed_confirmed_answers`, with `group_id`,
`group_key` and `cleared_confirmed_by` set to `null`, `mark_cleared:
false`, `facts_emptied: true`, and the same changes. An operation in no
group that the pack's overlay names keeps the facts the pack declares.
An import with no operator that would empty such facts stops with
`ImportNeedsOperatorError` and is rolled back. The stored risk level and
the approval flag are not changed by this step. The import compares the
new delete decision with the stored answer from before it changed the
row, so an operation that also gets a new parameter in the same import
gets the audit row too.

Each import that clears a person's mark on a group, or replaces it with
the pack's mark, writes one audit row
`meho_connector_import_changed_confirmed_answers` for that group, class
`config_change`, under the operator who ran the import. Its payload names
the connector, the group, the person whose mark was cleared
(`cleared_confirmed_by`), `mark_cleared: true`, and the changes as
`{op_id, fact, value_before, value_after}`. Two steps write it:

- The step that writes the rows (`clear_marks_of_changed_answers`, called
  by `register_ingested_operations`) handles a changed answer from the
  overlay, a changed operation, or both in one import. It reads the marks
  of the connector's groups before it writes the first row
  (`person_marks`) and again after the last row, so a mark a person set
  while the import ran counts too. When a changed operation clears its
  group's mark, `unconfirm_group` returns who held it, and this step uses
  that name like a mark it read. A changed operation with no overlay
  entry lists its cleared answers with `value_after: null`. An import
  that would clear a person's mark with no operator stops with
  `ImportNeedsOperatorError` and writes nothing.
- The grouping step (`refresh_group_marks`, called after the grouping)
  handles an operation that joined the group, and a full overlay that
  gives the group the pack's mark. The operations that joined are the
  ones that had no group before the grouping; each is listed with its
  stored answers as `value_after` and `value_before: null`.

**An import and a confirmation at the same moment.** Both finish, and
neither ends with a database error. Every step that writes a group's mark
or the answers of its operations locks the group row first
(`lock_group` in `ingest/group_attributes.py`), and only then writes an
operation row of the group. So the two requests wait for each other in
one order, never in a circle. In detail:

- Before it writes its first row, an import locks every group of its
  connector in the order of the group id (`lock_connector_groups`). Every
  later group lock of the import is a lock it already holds, so two
  imports of one connector, for example one per spec file, also finish.
- `lock_connector_groups` first takes the lock of the connector that the
  import takes first (`lock_connector_op_classes`). It holds also when the
  connector has no group. So the console step that confirms the
  operations in no group (`confirm_ungrouped_as_suggested`) and an import
  of the same connector run one after the other, and the import reads
  the facts that step stored. The import reads each existing operation
  from the database, also when the caller's session already holds it, so
  a value the session loaded earlier never hides the stored facts.
- A confirmation locks the group, then writes the answers of its rows.
- The grouping step (`run_llm_grouping` in `ingest/llm_groups.py`) locks
  every group of the connector in the same order once, after its last
  model call, before it puts an operation into a group. So it waits for
  an import that runs at the same moment, the import never waits for it,
  and a confirmation never waits for the model.
- The import locks the group of an existing row before it writes the row
  (`upsert_one_operation` in `ingest/_upsert.py`), then reads the row
  again. So it sees the answers a confirmation stored while the import
  ran, and its audit row names the right value before.
- `unconfirm_group` reads who held the mark under the lock, so the read
  and the clearing are one step.
- `clear_marks_of_changed_answers` and `refresh_group_marks` lock the
  groups when they read the marks. A confirmation that lands just before
  is seen, and gets its audit row when the import clears or replaces it.

On SQLite the lock does nothing. The two-session tests run on PostgreSQL
(`tests/integration/test_import_and_confirm_overlap_pg.py`).

### What survives a start for a typed operation (#5321)

Typed and composite operations are registered from code at every start
(`operations/typed_register.py`). What happens to each field:

| Field | After a start |
|---|---|
| `summary`, `description`, `tags`, schemas, `handler_ref`, group | Written from code. A change in code reaches the database. |
| `safety_level`, `requires_approval` | Only move up on the row. An admin's choice is an override (see above). |
| `is_enabled` | Kept. |
| `custom_description`, `llm_instructions` | Kept when an admin edited them. Otherwise written from code. |

An admin edit (`ReviewService.edit_op`) of `custom_description` or
`llm_instructions` adds the field name to the row's
`endpoint_descriptor.admin_edited_fields` (migration `0165`, a JSON list;
NULL means no edit). At the next start the registration keeps the stored
value of each listed field and does not write the value from code. The
embedding text is built from the kept description, so search still finds
the operation by the admin's words. The edit itself also rebuilds the
search vector at once. So a start with unchanged code, which keeps the
saved vector, keeps a vector that matches the admin's words. Clearing
`custom_description` also counts as an edit: the field stays empty.
Ingested operations ignore the list: a new ingest writes them as before.

**Upgrade.** An edit made before migration `0165` has no mark. The next
start writes the value from code, so edit it once more to make it stick.

### Each tenant turns built-in operations on or off (#5029)

A built-in operation row (`endpoint_descriptor.tenant_id IS NULL`) is
shared by every tenant. Its `is_enabled` flag is the **install
default**. A tenant can now turn a built-in operation on or off for
itself only. Other tenants keep the install default.

- **Where it is stored.** The table `tenant_operation_setting`
  (migration `0120`, model `TenantOperationSetting`): one row per
  `(tenant_id, product, version, impl_id, op_id)` with `enabled`
  true or false. No row means "use the install default". The row is
  keyed on the operation's natural key, not on the descriptor id. A
  start (typed registration) and an update (spec ingest, or rows
  written again) only write `endpoint_descriptor`, so they never
  change a tenant setting.
- **How it is read.** `enabled_for_tenant_clause` in
  `operations/_lookup.py` is the one "is this op on for this tenant"
  predicate. For a built-in row it takes the tenant setting first,
  then `is_enabled`. A tenant's own row uses its own `is_enabled`.
  `lookup_descriptor` (dispatch, preview), `count_known_ops`,
  `find_connectors_with_op`, `search_operations` (the PostgreSQL SQL in
  `_search.py` carries the same rule as `_ENABLED_FOR_TENANT_SQL`,
  checked at import), `list_operation_groups` and its op counts, the
  operation contract, runbook verify steps and the console operations
  pages all use it.
- **Groups.** `group_visible_for_tenant_clause` decides which groups
  `list_operation_groups` and a group-scoped `search_operations` show.
  A group shows when it is fully enabled or holds an op that is on for
  the tenant. A fully enabled group is hidden when the tenant turned ops
  in it off and none of its ops is still on for the tenant. A group
  setting is the same per-op setting written for each op in the group,
  the way the install-default group enable cascades onto each op.
- **Who may change it.** REST
  (`api/v1/connector_tenant_settings.py`):
  `PUT /api/v1/connectors/{id}/tenant-settings/operations/{op_id}` and
  `PUT /api/v1/connectors/{id}/tenant-settings/groups/{group_key}` with
  body `{"enabled": true | false | null}` (`null` = back to the install
  default). Role `tenant_admin` for the caller's own tenant, and the
  caller must be a person: a service login gets 403
  `human_principal_required` (the same `require_admin_person` gate as
  enable and disable). The
  optional `?tenant_id=` names another tenant and needs
  `platform_admin` (403 `cross_tenant_requires_platform_admin`). The
  install default stays the `edit-op` / `enable` / `disable` paths,
  which need `platform_admin` for a built-in row (#3616).
- **Which connector an id names.** One function finds the connector of a
  tenant setting: `connector_of_a_call` in
  `operations/tenant_operation_settings.py`. The three REST routes and
  the console review drawer call it for every read and every write, and
  it reads the id with the function a call uses (`parse_connector_id` in
  `operations/_lookup.py`). So a setting is stored for the connector that
  a call of the same id runs, whoever wrote it. The function also counts
  the stored connectors the tenant can see that have exactly this id text
  (`<implementation>-<version>`). It compares the whole text; it splits no
  id.
  - None, or one that a call of the id does not reach: not found (REST
    404, a panel in the drawer). Example: a connector stored as
    implementation `acme-robot` with version `2026-04`. A call reads the
    id `acme-robot-2026-04` as `acme-robot-2026` with version `04`, so no
    call reaches that connector, and it takes no tenant setting.
  - One, and a call of the id reads it: that connector.
  - Two or more: refused, by the REST routes with 409
    `connector_id_ambiguous` and by the drawer with a panel. The message
    names each connector with its version, and nothing is read or stored.
    Example: `acme-2` with version `2026-04` and `acme-2-2026` with
    version `04` are both `acme-2-2026-04`.

  The drawer shows its tenant switches only when a tenant setting under
  the id is one for the connector it loaded (`tenant_setting_reaches`).
  So a row has no tenant switch where the write would find no connector.
  A drawer switch for an id that the drawer reads as another connector
  than a call does, or cannot read (an id with no version, such as
  `acme.2`), is refused, and nothing is stored. The panel says the
  drawer cannot show this connector and points to the REST route.
- **One writer at a time.** Every write of a tenant setting takes a row
  lock on the install-wide row of each operation it writes for, before it
  reads the tenant's stored setting: the two REST writes and the drawer
  (`_load_builtin_ops` with `lock`). So two writes for one operation run
  one after the other, and the second one reads what the first one
  stored. A drawer switch that waited for a REST write compares with the
  value that write stored, and is refused when its page showed another
  one.
- **Audit.** Every change writes one audit row with path
  `meho_connector_tenant_setting` and event class `config_change`
  (#5864) in the same transaction. The payload
  names the connector, the target tenant, the op or group, and the new
  value. A write that changes nothing writes no row.
- **Showing both values.** `GET /api/v1/connectors/{id}/tenant-settings`
  lists the ops the tenant has a setting for, each with
  `default_enabled`, `tenant_enabled` and the `enabled` value that
  applies. The review payload (`GET /{id}/review`) carries
  `tenant_enabled` on every op of a built-in connector. The CLI has
  `meho connector tenant-setting show | set | set-group`, and
  `meho connector review` prints a `ten` column next to `en`. The
  console review drawer shows "Install default: on. This tenant: off."
  on an op the tenant set.
- **Switches in the console.** In the review drawer of a built-in
  connector, an Admin of the tenant sees three switches on each operation
  row, at the top of each group, and on each row of the list "Operations
  in no group": on for this tenant, off for this tenant, use the install
  default. They call `set_operation_setting` and `set_group_setting` for
  the person's own tenant (`ui/routes/connectors/review_switches.py`), so
  they write the same audit row. Each click is one step
  (`ReviewService.set_shown_tenant_setting`): one transaction takes the
  lock of an import of the connector, finds the copy, checks the row, and
  stores the setting with its audit row. The copy is the one the person
  picked, else the only copy of the id; a request that names no copy of
  an id with more than one copy stores nothing and answers with the
  dialog "Pick a copy". The connector of the write is the one
  `connector_of_a_call` finds (see "Which connector an id names").
  The form of an operation says where the page showed the row
  (`group=<group key>` or `row=ungrouped`), and the write is refused when
  the operation is not there at that moment (`require_row_as_shown`): no
  setting and no audit row are stored. The switches do not show on the
  install-wide copy while the tenant holds its own copy of the connector,
  and such a request is refused. No address of the drawer holds an op
  id. Every control of one operation sends the op id as the form field
  `op_id`: the per-op edit (`PATCH .../review/operation`), the tenant
  switch (`PUT .../review/tenant-setting/operation`) and the switch of
  an operation in no group (`PATCH .../review/ungrouped/operation`). A
  browser and a proxy change signs like `./`, `//` and `%2F` in the path
  of an address, and the path of an imported API can hold any of them.
  In the form the op id reaches the server as the row has it, so a click
  on a row changes the operation of that row and no other one. `op_id` is
  a required form field: a request without it gets `422`, and the API
  file names it as required for the per-op edit. The path of such a
  request names no operation, so the audit row of the request holds two
  fields of its own: `review_connector_id` and `review_op_id`
  (`name_op_in_audit_row`, also on a refused request). The row or
  the group body renders again after the click. A switch that can turn
  an operation on asks first, like the "disabled" button of a row. The
  routes need the Admin role of the tenant, like the per-op edit. They
  are console routes, left out of the API schema; there is no new REST
  route or MCP tool.
- **The shown values are checked.** The page decides from the values it
  shows whether a click asks first. So the switch of one operation (a row
  in a group, or a row in no group) also sends those two values:
  `shown_default` (`on` / `off`, the install default) and `shown_setting`
  (`on` / `off` / `default`, the tenant setting). The write compares them
  with the stored values in the same locked transaction
  (`_require_state_as_shown`, after the row lock of "One writer at a
  time"). When they differ, nothing is stored and no audit
  row is written (`TenantSettingChangedError`). The answer is the row
  again, with the stored state and the line "The setting changed after
  you opened this page. Check the new state and click again." The
  switches of that new row ask first where a click turns the operation
  on. A request without the two values gets `422` and stores nothing.
  The group switches ask on "on" and "default" every time, so they send
  no shown values. A switch on a row of a group, the install switch or a
  tenant switch, keeps the "Suggested: ..." text of the row.
- **Tenant copies.** A connector the tenant imported for itself keeps
  its own rows, and the tenant turns those on or off. A tenant setting is
  refused there with 409 `tenant_owns_connector`. The REST routes ask the
  predicate of a call (`visible_scope_clause`) which rows a call of the
  tenant runs: the tenant's own operation rows when it has one, else the
  install-wide rows. So a tenant with a group of its own and no operation
  of its own, for which a call runs the install-wide operation, turns
  that operation off (or on) through the REST routes. The drawer has a
  wider rule for its own page: it shows no tenant switch while the tenant
  holds a group or an operation of the connector (`tenant_holds_copy` in
  `operations/ingest/connector_copies.py`), and its write
  (`ReviewService.set_shown_tenant_setting`) asks the same function, so
  the drawer's write refuses exactly where its page shows no switch.
- **Scope.** Only on and off. Risk levels and approval flags are not
  per tenant.

### Operator-selectable auth scheme on a non-catalog ingest (#2289)

Boot stamping (above) makes a *shipped* profile-backed catalog row
dispatchable. `#2289` is the **non-catalog on-ramp**: an operator ingesting an
arbitrary spec may *select* a named auth scheme at creation time, and the
register phase synthesises a minimal `ExecutionProfile` and stamps the same
`ProfiledRestConnector` under the triple — so a hand-authored spec becomes
dispatchable without a hand-coded connector class.

The selection is exposed on all three surfaces as two optional fields:

* REST — `IngestRequest.auth_scheme` (+ `auth_secret_fields`) in
  `ingest/api_schemas.py`.
* MCP — the `auth_scheme` / `auth_secret_fields` properties on the
  `meho_connector_ingest` tool schema (`mcp/tools/connector_ingest.py`).
* CLI — `meho connector ingest --auth-scheme <name> [--auth-secret-field
  <name> ...]` (`cli/internal/cmd/connector/ingest.go`).

`auth_scheme` is a member of the **closed** `AuthSchemeName` catalog
(`connectors/profile.py`): `basic`, `static_header`, `session_login`,
`session_login_basic`, `session_login_token`, `oauth2_mint`. The Pydantic
`Literal` rejects an unknown value **and every reserved typed-only shape**
(`github_app_jwt`, `kubeconfig`, `cookie_jar_session`, …) with a 422 closed-set
error naming the allowed members, at the API boundary.

**The boundary (Initiative #2271, grounded in #1177 / Goal #1964 Non-goals) is
selection only.** The operator picks *which* vetted scheme (and optionally the
NAMES of the secret-bundle keys it reads); there is **no** free-form auth
config — no login URL, body template, token JSONPath, or header name. The login
path, request body shape, and token extractor for each scheme are vetted Python
selected by the scheme name in `_shared/profile_auth.py::SESSION_SCHEME_SPECS`.
Adding a new auth shape is a scheme PR (a new `Literal` member + a reviewed
extractor + coverage-trace update), never a request knob. The secret *values*
are never carried in the ingest request — `auth_secret_fields` is field NAMES
only, resolved from the target's `secret_ref` by the broker at dispatch.

Wiring: `IngestionPipelineService.ingest(auth_scheme=…, auth_secret_fields=…)`
builds the profile via `ingest/ingest_profile.py::build_ingest_execution_profile`
(per-scheme secret-field defaults in `DEFAULT_SECRET_FIELDS`; conservative
fingerprint/`delegate`-probe/`none`-pagination defaults, since a non-catalog
ingest names no version endpoint). The register phase then skips the bare shim
(`register_ingested_operations(register_shim=False)`) so the triple is free, and
`_stamp_profiled_connector` stamps the synthesised class through
`record_ingested_login_setup`, which uses the same placement rules as the
`record_login_setup` seam boot stamping uses, in the ingest's scope. The
answer's `ingestion.login_setup` says what happened (see below). **Stamping never enables an
op** — the `review_status='staged'` gate (#1971) stays the interlock, so the
connector lands dispatchable-but-unreviewed (`kind="profiled-but-unreviewed"`)
and the operator clears the gate per-op via the normal review/enable flow.
Omitting `auth_scheme` keeps the historical bare-shim behaviour byte-identical.

**The choice is saved, so the connector survives a restart (#5016).** The
connector table in `connectors/registry.py` lives in memory. Before #5016 a
restart dropped the stamped class: the ops stayed enabled, but every call
failed with `no_connector` and the list showed `ingested-shim`. Now:

* `_stamp_profiled_connector` saves the choice through
  `ReviewService.record_ingested_login_setup` and
  `ingest/ingest_auth_store.py::save_ingest_auth_profile` into the
  `ingested_auth_profile` table (migration `0121`), in the same
  transaction as the audit row. One row per
  `(tenant_id, product, version, impl_id)`. It holds the scheme name and the
  secret field **names** only, never values. A re-ingest with a login type
  replaces the row.
* At start, `main.py` calls `restore_ingested_profiled_connectors()` right
  after the catalog stamp. It rebuilds the profile with
  `build_ingest_execution_profile` and stamps it through the same
  `record_login_setup` step (audit sub `system:ingested-profile-restore`),
  into the table of the row's own scope. A scope that already holds the
  row's login type is skipped. A shipped profile or a hand-written class
  keeps its key. A row that does not build a valid profile is logged
  (`ingested_profile_restore_skipped`) and skipped.
* A replica that was already running when another replica took the ingest
  catches up on the first call: before the dispatcher resolves the connector
  for an ingested op, it runs the same restore for the rows of the target's
  product (the built-in rows and the rows of the target's tenant) and
  builds any class it does not have yet. A scope whose saved login type
  differs from the class in memory gets the saved one, with an audit row. It does this before
  the resolver runs, not only on a miss, so a replica that already holds
  another connector for the same product also loads the new one when the
  target prefers it (`preferred_impl_id`). A row whose key already has a
  class is skipped, so the read is one small query per call. Until the
  first call that replica's `meho connector list` still shows the old kind.
* A connector delete removes the row, so the class does not come back.
  After the commit it also removes the scope's class from memory: a
  tenant's class from that tenant's table only.
  This also holds for a connector that has no operation rows (an API file
  with no paths, ingested with a login type): the delete removes the saved
  row and answers 204, instead of 404 for "nothing to delete".
* Restoring never enables an op, lowers a risk level, or removes an
  approval; the review gate stays the interlock.

A connector ingested with an older release has no saved row. Ingest it once
more with the same `--auth-scheme` to save it.

### Login setups are kept per tenant

A login setup is the `ProfiledRestConnector` class built from a login type.
`ingest/login_setup.py::place_login_setup` decides where it goes:

* **Built-in scope** (`tenant_id=None`): the shared v2 table
  (`connectors/registry.py`), so it applies to every tenant. A bare
  stand-in on the key is replaced by it.
* **Tenant scope**: the tenant's own table
  (`registry.set_tenant_connector`, keyed on `(tenant_id, product, version,
  impl_id)`), so it applies only to that tenant's calls. When the shared key
  is free, a bare stand-in goes there, so target checks still know the
  product and implementation; the stand-in cannot call the vendor.
* The resolver reads the table as the target's tenant sees it
  (`registry.connectors_for_tenant(target.tenant_id)`): the tenant's class
  takes a key that is free or holds only a bare stand-in. A hand-written
  class or a built-in login setup keeps its key for every tenant. Another
  tenant's class is never a candidate.
* A second login setup for the same scope and key replaces the first when
  it differs. The `meho_connector_profile_stamp` audit row then has
  `replaced: true` and names both login types (`previous_auth_scheme`,
  `previous_secret_fields`, `auth_scheme`, `secret_fields`; field names
  only). Every stamp row also names its scope (`tenant_scope`).
* An ingest decides `registered`, `replaced` or `unchanged` from the
  scope's saved login type, not from the memory of the replica that takes
  the ingest (`ReviewService.record_ingested_login_setup`). It locks the
  saved row, writes the new login type and the audit row with the old one
  in one transaction, and commits. Only then do the scope's calls use the
  new class. So a replica that holds an old class, or none, still reports
  and audits the change against the saved choice. When the saved row
  already holds the same login type but the replica's table does not
  hold that class (for example, the row was saved while a built-in login
  setup served the key, and that connector was deleted since), the answer
  is `registered` or `replaced` from the table, with an audit row. So a
  class never goes into the table without one.
* Every stamp commits its audit row before the class is put into the
  table. A failed audit write changes nothing in memory, and a retry does
  the whole step again.
* The ingest answer has `ingestion.login_setup` (`IngestionResultModel`):
  `registered`, `replaced`, `unchanged`, `served_by_connector_code` (a
  hand-written class serves the key) or `served_by_builtin_login_setup` (a
  shipped or built-in login setup serves it). With the last two the login
  type is saved but not used. `null` for an ingest without a login type.
  The CLI prints it as `login_setup:` with a short note.
* A connector delete in one tenant removes only that tenant's class. The
  list, review and enable-time probes (`resolve_authoring_kind`,
  `resolved_profiled_connector_class`, `resolved_auto_shim_class`) read the
  connector's own scope, so a tenant's connector with its own login setup
  shows as `profiled`.

### Authoring-mode `kind` on the list / review surfaces (G0.28-T6 #1979)

The enable-time advisory above surfaces the connector tier only at the
moment an op is enabled. The list and review **read** surfaces carry the
same classification as a standing field so an operator (or the operator
console / CLI) can tell a working profiled connector from a dead bare
shim without enabling anything.

`resolve_authoring_kind(*, product, version, enabled_operation_count)`
(`ingest/connector_registration.py`) replays the production resolver for
the row's `(product, version)` line — the same tie-break ladder dispatch
and the enable-time probes run — and projects the resolved class's
`shim_kind` tier, crossed with the review-gate state, onto a wire
vocabulary returned as `(kind, dispatchable)`:

| `shim_kind` | gate | `kind` | `dispatchable` |
|---|---|---|---|
| `"none"` | n/a | `typed` | `True` |
| `"bare"` (or resolver miss) | n/a | `ingested-shim` | `False` |
| `"profiled"` | cleared (`enabled_operation_count > 0`) | `profiled` | `True` |
| `"profiled"` | closed (zero enabled ops) | `profiled-but-unreviewed` | `False` |

The four values land on two surfaces as **additive** fields — the
existing dispatch-resolution `state` Literal (`ingested` / `registered`)
is left unchanged, because `state` answers "do descriptor rows exist"
while `kind` answers "what backs the connector and can it execute", and
the two move independently:

- `ConnectorListItem` (`ingest/api_schemas.py`), populated in
  `list_connectors.py`. DB-backed `state="ingested"` rows derive
  `kind` / `dispatchable` from the resolver replay; class-side
  `state="registered"` rows derive `kind` from the registered class but
  pin `dispatchable=False` (no descriptor rows ⇒ the dispatcher can't
  resolve a call yet).
- `ConnectorReviewPayload` (`ingest/payload.py`), populated in
  `ReviewService._render_payload`; `enabled_operation_count` is computed
  from the rendered ops.

The list route (`GET /api/v1/connectors`) is untyped (returns a bare
`dict` for per-row UUID serialisation), so the Go CLI's hand-maintained
`listEntry` struct (`cli/internal/cmd/connector/list.go`) mirrors the two
new keys; the review route is typed, so its CLI render reads the
oapi-codegen'd fields. Both surfaces flag a non-dispatchable connector
with a trailing `*` marker in the human table.

The per-scheme **auth** detail of the `ExecutionProfile` is deliberately
**not** surfaced on the review payload yet — deferred until #1969 freezes
that schema (secret-handling sensitivity).

### `check_version_covered_by_registered_class()` (`ingest/connector_registration.py`)

G0.9-T9 (#741) pre-flight that the operator's `version` label is
dispatchable against at least one already-registered class for
`(product, impl_id)`. Mirrors the
`resolver.resolve_connector` PEP 440 `SpecifierSet` check at ingest
time so orphan-at-ingest is caught at the operator's call site,
not at the first `call_operation` against the resulting orphan
rows. Three branches:

* **At least one class registered** for `(product, impl_id)` but
  none accepts the label → raise `UncoveredVersionLabel` (mapped
  to HTTP 422 in the REST router). The exception names every
  candidate class and its advertised range so the operator-facing
  detail tells them exactly what to fix.
* **No class registered** for `(product, impl_id)` but a
  hand-rolled class exists for the same `(product, version)`
  under a **different** `impl_id` → log
  `connector_ingest_near_miss_impl_id` at *warning* level naming
  the sibling `impl_id` and proceed (G0.25-T2 #1753). This is the
  one-token-off footgun (`nsx-rest-probe` ingested when `nsx-rest`
  already ships a hand-rolled class): the shim about to be
  scaffolded is non-dispatchable and may shadow the working
  sibling at resolve time (the resolver tie-break T1 #1750 fixes
  load-bearingly). The guard is defense-in-depth + messaging, so
  it warns rather than refuses — the ingest proceeds unchanged.
  The sibling lookup is `sibling_handrolled_impl_id()` (same
  module), reused by the dispatch-time `connector_unsupported`
  error so both surfaces name the same sibling. The warning log
  carries `sibling_impl_id` as a structured field.
* **No class registered** for `(product, impl_id)` and no sibling
  for `(product, version)` → log
  `connector_ingest_orphaned_class` at info level and proceed.
  This is the v0.4-staging path where ops land before the class
  exists; the dispatcher will surface the gap at the first
  `call_operation` and the ingest-time info log is the upstream
  signal. A genuinely novel `(product, version)` triple is
  unchanged by #1753.

**Several versions under one name (#4728).** Only classes written by hand
count in this check. A class made by an earlier ingest (the bare auto-shim,
or the profiled class made when `--auth-scheme` is set; both are made in
`connector_registration.py`) covers only the label it was made for, so
`_find_class_covering_version()` skips it. So `networker-rest` 19.14 followed
by `networker-rest` 19.12 works and makes `networker-rest-19.12`, the same
way `vmware-rest-8.0` and `vmware-rest-9.0` coexist. A label outside the
range of a hand-written class is still refused. The 422 `detail` is an
object with `kind` (`uncovered_version_label`) and `message`; the CLI
prints both.

**Names that end in digits (#4728).** `IngestionPipelineService.ingest`
refuses an `impl_id` that has a dash followed by a digit (for example
`networker-rest-1912`) with `ImplIdEndsInDigitsError` (REST 422, MCP
`-32602`, `kind` `impl_id_ends_in_digits`). The connector id
`<impl_id>-<version>` is split at the first dash followed by a digit, so
such a name would turn `1912-19.12` into the version.

Called from `register_ingested_specs`, which the real path and the
dry-run path both run, so an operator's `dry_run=True` validation
sees the same 422 the real path would.

### `IngestionPipelineService` (`ingest/pipeline.py`)

End-to-end orchestrator that bundles the parse → register_ingested →
run_llm_grouping pipeline for one connector. Constructed from an
`Operator` (so the service-level audit rows the helpers write carry
the originating operator's identity); the same instance is reused
across T5's CLI verbs, T6's REST routes, and T7's admin MCP tools.
Those rows also carry the request's change ticket: the audit
middleware binds the `Meho-Work-Ref` header onto `work_ref_var` for the
whole request, and `write_audit_row` in `ingest/_internals.py` reads it
into `audit_log.work_ref` (#3804). The async ingest job inherits the
binding because `asyncio.create_task` copies the request context.

The `LlmClient` Protocol is injected via a factory parameter so the
chassis can lazy-resolve it; the fail-closed default factory raises
`LlmClientUnavailable` and the REST layer maps it onto HTTP 503.
FastAPI lifespan startup installs the production factory
(`build_anthropic_ingest_llm_client`) via `set_llm_client_factory` (in
`api/v1/connectors_ingest.py`), reusing `settings.anthropic_api_key`
(#1386) — so a deploy with the key set groups for real, and a keyless
deploy keeps the 503. See
[LLM-client wiring](#llm-client-wiring)
for the operator-facing framing and the resolver-routing follow-up.

The `embedding_service` parameter is the test seam to inject
`AsyncMock` so unit tests don't pull the fastembed ONNX model from
huggingface.co.

`ingest(..., dry_run=True)` runs the register phase of the real
import and then rolls it back (`_run_dry_run`). It parses every spec
and calls `register_ingested_specs` in one database session that is
always rolled back. So the dry run runs the same checks in the same
order as the real import, stops with the same refusal (for example
`OpIdCollision` when another spec file owns an operation id), and gives
the same counts of inserted, updated, skipped and refused operations.
Its `safety_changes` list is empty, on REST and through the tool
`meho_connector_ingest`. It writes nothing: no operation, no group, no
stored spec record, no audit row of an import (a dry run into another
tenant writes one audit row with `dry_run: true` in its payload,
described in "Platform-admin ingest into another tenant"), and it
registers no connector class. It skips
the slow embedding step (a zero vector stands in, and the rows are
rolled back) and the LLM grouping, so it returns `grouping=None`.
Like the real import, the dry run reads the stored checksum rows and
passes each file's checksum and `replaces` to the register phase, so
the same file from a new address and a named earlier source give the
answer of the real import; the checksum rows it writes roll back with
the rest. The steps after the register phase (the login setup of
`auth_scheme`, the grouping) do not run.

Multi-spec merge: a single `ingest()` call processes a list of
`SpecSource` entries; each is parsed and upserted under the same
connector triple with the spec's URI as the `spec_source` tag, so
operators can distinguish "this op came from vcenter.yaml" vs "this
op came from vi-json.yaml" during review.

**Spec-vs-label cross-check (G0.9-T8).** Before parse/register/group
runs, `_validate_spec_versions` reads each spec's `info.version` via
the `read_spec_info_version` helper and compares it
against the operator-supplied `IngestRequest.version` label using the
same `packaging.version.Version` semantics the resolver uses at
dispatch time. The helper downloads and parses the whole spec, so
`ingest()` runs the check in a worker thread (`asyncio.to_thread`).
The event loop keeps serving other requests (health checks included)
on every path: background, blocking (`async=false`) and dry run. Three
outcomes:

* **Exact** (`spec=9.0.3`, `label=9.0.3` / `9.0` / `9`) — proceed.
* **Compatible** (same major, different minor, e.g. `spec=9.0.3`,
  `label=9.1`) — proceed and emit a structured
  `connector_ingest_version_drift` log event naming both values.
* **Incompatible** (different major) — raise `VersionMismatchError`,
  mapped to HTTP 422 with a structured detail naming both
  `spec_info_versions` and `requested_version` so the operator-
  facing error message tells them exactly what to fix.

Multi-spec ingests (vcenter.yaml + vi-json.yaml) are additionally
cross-checked for internal consistency: two specs disagreeing on
the major version surface as `VersionMismatchError` with
`kind="multi_spec_inconsistent"`. Specs missing `info.version`
entirely skip the check (older spec dialects keep ingesting).

**Catalog-driven opt-in: `spec_info_versions_compatible` (G0.16-T5
#1307).** Some catalog rows carry a `version` label that is
semantically distinct from the spec's `info.version` (the GitHub
REST catalog row's `version="3"` is the product-line label
github.com calls the API; the live OpenAPI spec's `info.version`
is `1.1.4`, regenerated daily on `rest-api-description/main`). For
these rows the catalog declares a compatibility range
(`spec_info_versions_compatible: ["1.x.x"]`); the catalog-entry
resolver in `api/v1/connectors_ingest.py` passes it through to
`IngestionPipelineService.ingest(spec_info_versions_compatible=...)`,
which forwards it to `_validate_spec_versions`. Per-spec
classification then skips the verbatim/major-band check for any
spec whose `info.version` matches a pattern in the range, emitting
`connector_ingest_version_label_decoupled` so the audit trail still
records the decision. See
[`docs/cross-repo/connector-catalog.md`](../cross-repo/connector-catalog.md#label-vs-spec-decoupling-spec_info_versions_compatible)
for the field definition and pattern syntax.

**Manual `--spec` opt-in: `IngestRequest.spec_info_versions_compatible`
(T1 #1646).** The explicit-quadruple shape carries the same opt-in as
an optional body field (`meho connector ingest
--spec-info-versions-compatible <band>`, repeatable or comma-separated)
so a self-versioning vendor spec ingests on the manual path too — no
catalog row required. The motivating case: a version-stable vendor
`/api/v2` surface reports `info.version="v2"` while the connector
label is `9.0`; ingesting under `--version 9.0
--spec-info-versions-compatible 2.x` decouples the cross-check (`v2`
normalizes to `2`, inside the `2.x` → `>=2,<3` band) while the
class-range pre-flight stays green (`9.0` ∈ `>=9.0,<10.0`). The route
folds the body field together with the catalog-resolved band into the
single value it hands `IngestionPipelineService.ingest` — the two are
mutually exclusive (`IngestRequest` rejects a body that sets both
`catalog_entry` and `spec_info_versions_compatible` with
`catalog_entry_conflict`). Each entry is a glob (`2.x` / `9.0.x`) or a
PEP 440 specifier set (`>=2,<3`); the field validator rejects any other
shape (a bare `v2`, a typo) at request-validation time, so the operator
gets the diagnostic before any spec is fetched. Omitting the field
keeps the historical strict check — the opt-in is explicit, never
default.

### Shared error-envelope builders (`ingest/error_envelopes.py`)

The REST route at `POST /api/v1/connectors/ingest` and the MCP
`meho_connector_ingest` tool both need to surface the typed
`SpecError` siblings as caller-input validation errors carrying
structured diagnostic detail (expected-vs-received versions, the
list of advertised `supported_version_range` strings, the detected
content type, the colliding `op_id`s, the failing grouping pass)
so the operator — or the agent acting on the operator's behalf —
can self-correct without re-prompting. Each builder returns a stable
snake-case `detail` classifier plus a `message` (`str(exc)`), and
the type-specific machine-resolvable fields on top.

The MCP inline path catches the full sibling set (the `except
SPEC_ERROR_TYPES` arm in
`meho_backplane.mcp.tools.connector_ingest`), and
`raise_invalid_params_for_spec_error` (in
`mcp/tools/_connector_shared.py`) dispatches each class to its
builder before raising `McpInvalidParamsError(str(exc),
data=detail)` — surfaced as JSON-RPC `-32602` with the detail on
`error.data` (spec §5.1). The REST sync route catches the five
parser-family siblings in one `except` arm and dispatches them
through `_spec_error_http_exception` (in
`api/v1/connectors_ingest.py`, #1610) onto an
`HTTPException(400, detail=<builder dict>)` — the same envelopes on
the `detail` key; the 422-mapped siblings (`VersionMismatchError`,
`UncoveredVersionLabel`, `UpstreamNotSpecError`) keep their earlier
per-class `except` arms. The nine siblings and their builders:

* `build_version_mismatch_detail(exc)` — `VersionMismatchError`.
  REST embeds the returned dict in the
  `HTTPException(status_code=422).detail` field; MCP embeds it in
  the JSON-RPC `error.data` member.
* `build_uncovered_version_label_detail(exc)` —
  `UncoveredVersionLabel`. MCP carries the structured detail; REST
  emits `str(exc)` for backward compatibility but can switch to the
  structured builder later without changing the wire shape in a
  non-additive way.
* `build_upstream_not_spec_detail(...)` — `UpstreamNotSpecError`
  (the #1211 builder, explicit-quadruple variant for the always-
  explicit MCP path). Names the upstream URL and the detected
  `content_type` that wasn't a spec (e.g. an HTML login page).
* `build_unsupported_spec_detail(exc)` — `UnsupportedSpecError`
  (wrong OpenAPI flavour / unsupported dialect, or a file whose paths
  look like Kubernetes paths without the usual start; see
  "Short Kubernetes paths" under `parse_openapi`).
* `build_invalid_spec_detail(exc)` — `InvalidSpecError`
  (structurally invalid root document).
* `build_invalid_schema_detail(exc)` — `InvalidSchemaError`
  (a broken `$ref` or invalid embedded JSON Schema — the narrower
  domain, dispatched before `InvalidSpecError`).
* `build_op_id_collision_detail(exc)` — `OpIdCollision`. Adds the
  machine-resolvable colliding `op_id`s plus `product` / `version`
  / `impl_id` and the existing-vs-incoming `spec_source`.
* `build_llm_output_invalid_detail(exc)` — `LlmOutputInvalid`.
  Surfaces `pass_name` (`propose_groups` / `assign_ops`) and
  deliberately omits the verbatim `raw_output` (debug-log material,
  not operator-facing).
* `build_product_impl_id_mismatch_detail(exc)` — `ProductImplIdMismatch`
  (the `product` does not match the first part of `impl_id`).

The first two are the G0.9.1-T5 (#777) originals; the remaining seven
complete the pattern in #1534. Pre-#1534 the MCP path caught only
`VersionMismatchError` / `UncoveredVersionLabel` — the other six
fell through to the dispatcher's generic `except Exception` arm in
`meho_backplane.mcp.server`, surfaced `-32603 "internal error:
<ClassName>"`, and discarded the (already-detailed) exception
message while REST had attached its detail all along. The shared
builders sit in `operations/ingest/error_envelopes.py` so the REST
4xx body and the MCP `-32602` `data` member stay one source of
truth, and the `SPEC_ERROR_TYPES` tuple co-located with
`raise_invalid_params_for_spec_error` keeps the `except` target and
the isinstance dispatch in lockstep — adding a sibling means
touching both, so the two surfaces can't drift.

### One connector: `GET /api/v1/connectors/{connector_id}` (`api/v1/connector_detail.py`)

Returns the `ConnectorListItem` of one id: the row the list above gives
for it, built by the same function, so the fields and counts are the same.
It sees what the list sees: the install's connectors and the caller's own
tenant's. A connector of another tenant, or an id with no connector, is a
404 with one text (`connector '<id>' not found`). When one id has more
than one copy, the answer is the copy a call reaches
(`_the_copy_calls_reach`): first one the tenant's own copy does not
shadow, then one stored under the product the id names, then one that can
be called. The list shows every copy. Role: Operator, like the list. The
router is mounted after every other `/api/v1/connectors` router in
`main.py`, so `/{connector_id}` never takes a fixed path such as
`/operation-overrides`; `tests/test_api_v1_connector_detail.py` checks
the order on the real app.

### `list_ingested_connectors()` (`ingest/list_connectors.py`)

Aggregate query for `GET /api/v1/connectors`. Returns one
`ConnectorListItem` per connector visible to the operator's tenant
(operator's-tenant rows + built-ins, i.e. `tenant_id IS NULL`). The
optional `status` filter narrows by aggregated review status:
`staged` (≥1 staged group), `enabled` / `disabled` (every group
uniform), or `all` (no filter). The implementation uses portable
`CASE WHEN ... THEN 1 ELSE 0 END SUM` expressions rather than PG-
only `FILTER` clauses so the same query runs against SQLite in
tests.

The op-count rollup counts every `source_kind` (`ingested`,
`typed`, `composite`) — the visibility driver is the paired groups
query, which has never filtered on `source_kind`. The earlier
filter that excluded typed/composite rows from the count (G0.7-era
artefact) was the cause of the fourth finding of the 2026-05-20 dogfood run:
typed connectors surfaced with `group_count > 0` but
`operation_count: 0`, the asymmetry between the two paired queries.
The renamer "list_*ingested*_connectors" is now misleading and is a
follow-up cleanup; the function lists every connector with at least
one visible :class:`OperationGroup` row.

Since G0.23-T5 (#1636) the op rollup also splits enabled-vs-total,
mirroring the group rollup's `CASE WHEN` technique:
`enabled_operation_count` counts the rows whose per-op `is_enabled`
flag is set (the dispatchable subset) while `operation_count` stays
the total over the same unfiltered `source_kind` universe. The two
`enabled_*` fields count different axes — `enabled_group_count`
buckets groups by `review_status`; `enabled_operation_count` reads
the per-op dispatchability bit — so an operator (or an LLM browsing
the catalog) can tell "~2,211 ops ingested" from "the fraction
actually callable" on a `vmware-rest-9.0` row without drilling into
`/review`.

Class-side registrations from the v2 connector registry that have
no DB-side state yet (T5 #733 — "State 0.5" connectors registered
via `register_connector_v2` but without any rows in
`operation_group` / `endpoint_descriptor`) are unioned into the
response with every count zeroed (`group_count: 0,
operation_count: 0, enabled_operation_count: 0`) and
`state: "registered"` so operators see `connector registered ⇒
visible in list` but the agent knows the dispatcher won't resolve
calls against them yet. Class-only rows are always built-in
(`tenant_id IS NULL`); under an explicit `status` narrowing they're
filtered out (no groups ⇒ nothing to review). v1-compat shim
entries (`(product, "", "")` rows the v1 `register_connector`
writes into the v2 table) are excluded — they double-list every v1
connector and aren't separately registered.

#### Listing-integrity contract (G0.9.1-T1 / #773)

Every `connector_id` the function emits is guaranteed to round-trip
through the dispatcher's resolve path: for every row with `state:
"ingested"`,
`connector_exists(*parse_connector_id(connector_id))` returns
`True`; for rows with `state: "registered"`, `connector_exists`
returns `False` honestly (no descriptor rows yet) and the agent
reads `state` to know it cannot dispatch. Rows whose emitted
`connector_id` would not round-trip at all are dropped before the
response is built and a structured
`dropped_unresolvable_connector_id` log line is emitted per drop —
two shapes:

* **Stale-rename DB rows.** `endpoint_descriptor` / `operation_group`
  rows survived an `impl_id` rename (G3.2 #320's
  `kubernetes-asyncio → k8s` rename) but no migration cleaned them
  up. `build_connector_id` emits e.g. `"kubernetes-asyncio-1.x"`,
  `parse_connector_id` derives `product="kubernetes"`, and
  `connector_exists` cannot find the row because the rows now live
  under `product="k8s"`. The listing drops the stale row and the
  log line names both the row's natural-key triple and the parsed
  triple so the operator can clean up with a single SQL `DELETE`.
* **v2-registry product disagreement.** A class-side-only entry
  registered with `product != impl_id.split("-")[0]` whose
  `connector_id` parses to a different `(version, impl_id)` than
  the registry advertises is dropped (impossible to recover from
  inside the listing). An entry whose `(version, impl_id)` survives
  the round trip is *not* dropped; the listing emits the
  parser-derived product, so the wire shape matches what the
  dispatcher will derive.

Regression test:
`tests/cross/test_api_v1_connectors_ingest.py::test_list_every_connector_id_round_trips_through_dispatcher`
asserts the contract over a seeded DB that includes a stale-rename
row and a class-side-only opless connector.

#### `next_step` workflow-completion hint (G0.13-T3 / #1133, G0.18-T8 / #1361)

`state="registered"` rows carry a `next_step: NextStep` object that
points at the verb that finishes the workflow. Without it, a
half-registered connector fails lookup with no hint about what to run
next.
`state="ingested"` rows set `next_step` to `null` because the
dispatcher already resolves operations against them — there is no
operator action remaining.

The hint comes from `_next_step_for_registered` in `list_connectors.py`.
It consults the connector-spec catalog (`ingest/catalog.py`, #743) and
branches on the catalog entry's declarative
`catalog_ingest: "supported" | "spec-only"` field (default
`"supported"`; a row whose spec MEHO cannot fetch opts into
`"spec-only"`). Three branches:

* **Catalog hit, `catalog_ingest="supported"`** — verb points at
  `meho connector ingest --catalog <product>/<version>`. Rationale
  says the spec is available in the catalog. The CLI's
  `meho connector ingest --catalog ...` form (G0.7-T5 / #405) drives
  the rest of the workflow.
* **Catalog hit, `catalog_ingest="spec-only"`** — verb points at the
  explicit-quadruple manual-mode form `meho connector ingest
  --product <p> --version <v> --impl <i> --spec <concrete-openapi-uri>`
  using the catalog's native `(product, version, impl_id)` triple.
  Rationale calls out that the catalog row exists but its upstream
  is HTML-portal or fqdn-templated, so a `--catalog` POST would
  422 on the route's `catalog_entry_upstream_not_spec` /
  `catalog_entry_templated_upstream` branches — the operator must
  fetch the raw OpenAPI spec from the appliance themselves. In this
  repository the meho-automation add-on row (`mehoauto/0.1.0`) rides
  this branch: MEHO ships no spec for it, so the operator gives the
  spec file with `--spec`. Rows that a connector package brings can
  use it too. The triple matches what
  the operator would have used after a successful `--catalog`
  resolve, so the verb still copies-and-runs once the operator
  sources the spec URI.
* **Catalog miss** — verb points at `meho connector ingest --product
  <p> --version <v> --impl <i> --spec <upstream-openapi-uri>` where
  `<p>` is the **registry** product (the spelling the connector class
  registers under). Rationale calls out the missing catalog
  entry so the operator knows they need to source the OpenAPI spec
  themselves. Manual mode is the same path G0.7-T5 already supports for
  one-off / not-yet-curated specs (see `ingest.go`'s mode dispatch). The
  registry product is the right spelling because the ingest write path
  keys two safety steps on the supplied `--product` —
  `check_version_covered_by_registered_class` (the version-coverage
  pre-flight) and `ensure_connector_class_registered` — so it must find
  the registered connector class. The registry product *equals* the
  parser-derived product, so the emitted `--product` round-trips its
  connector_id and the ingest is dispatchable directly. A divergent
  `--product` is refused with a `422`; see "Product identity at the
  ingest boundary" below.

The **catalog lookup** uses the **registry's** `(product, version)`.
That equals the parser-derived product for every connector, so
`--catalog <product>/<version>` resolves cleanly and the operator's
ingest matches the registered class and dispatches without any
reconciliation.

#### Product identity at the ingest boundary

The dispatch/query surface derives the product from the connector_id
(`parse_connector_id("sddc-rest-9.0") -> "sddc"`), so the only product
spelling that dispatches is the one the connector_id round-trips to.
Historically the VCF family registered under a *long* product
(`SddcManagerConnector.product = "sddc-manager"`) that diverged from
that derived spelling, so an ingest under the long product landed rows
the dispatcher never queried — the listing's round-trip integrity gate
dropped them and the catalog reported `registered, 0 ops` even though
the rows existed. The six historical splits were
`hetzner-robot/hetzner`, `sddc-manager/sddc`, `vcf-automation/vcfa`,
`vcf-fleet/fleet`, `vcf-operations/vrops`, and `vcf-logs/vrli`.

That divergence is now **closed at the source**, not bridged:

- #1798 realigned vRLI and #1814 (Initiative #1810) realigned the other
  five so every connector registers under its short, dispatch-canonical
  product directly.
- `register_connector_v2`'s product↔impl_id round-trip check is a
  hard-fail, so a connector cannot register under a divergent product.
- A round-trip check in the service layer,
  `IngestionPipelineService._assert_product_round_trips` in
  `operations/ingest/pipeline.py`, refuses a product that is not the
  product the connector_id parses to, before any spec is fetched or any
  row is written. Every ingest goes through it: REST, MCP and CLI. A
  sync ingest gets `422 product_impl_id_mismatch`; an async ingest ends
  as a failed job with this error. With divergent ingests rejected
  up front, the old register-time row reconciliation
  (`_reconciled_row_product` / `dispatch_product`) became dead and was
  retired: `register_ingested_operations` now persists rows under the
  supplied product verbatim, and the grouping pass keys on the same
  spelling.

So the supplied product is the dispatch-canonical product on every
accepted ingest — descriptors, groups, the auto-shim, and the
version-coverage pre-flight all key on one spelling. Regression
coverage:
`tests/test_operations_register_ingested.py::test_aligned_product_ingest_persists_supplied_product`,
`::test_divergent_product_ingest_trips_registration_hard_fail` (the
backstop), the boundary 422 in
`tests/cross/test_api_v1_connectors_ingest.py::test_ingest_divergent_product_rejected_with_422`,
and the verb round-trip in
`tests/cross/test_operations_ingest_catalog.py::test_registered_next_step_verb_round_trips_to_dispatchable_ingest`.

#### Version integrity at the ingest boundary — epoch rejection + reaper (#2977)

A connector `version` is a stable product-line label (`9.0` / `2.x` /
`2026-04`), never a per-run timestamp. A consumer-side probe-then-ingest
loop stamped each probe run's Unix epoch as the `version`, so every run
rendered a fresh `(product, version, impl_id)` triple. The ingest upsert
dedups on that exact triple (`_upsert.upsert_one_operation`), so a
changed `version` never matched an existing row — it INSERTed a new
connector each time, and no reaper exists for `endpoint_descriptor` /
`operation_group` rows, so the `fleet-rest-probe-<epoch>` catalog rows
grew without bound (one per probe run).

Two guards close it — the same prevention-plus-cleanup shape the product
divergence above took:

- **Prevention, at the source.** `IngestRequest._reject_epoch_version`
  (`ingest/api_schemas.py`) rejects a `version` that is a bare integer of
  ≥ 9 digits — the epoch shape — with a `422
  connector_version_epoch_rejected`. It is a field validator on the one
  `IngestRequest` both the REST route and the `meho_connector_ingest` MCP
  tool construct through, so every surface fails closed identically (the
  same all-surfaces posture #1817 took for the product round-trip). The
  catalog-driven shape (`version` resolved server-side from the
  packaged — and therefore never epoch — catalog) is unaffected. A
  9-digit floor catches any Unix epoch (10 digits since 2001) while never
  matching a real version, which always carries dots / letters / dashes.

- **Cleanup, one-time.** Migration
  `0075_reap_epoch_versioned_connector_registrations` deletes the
  epoch-versioned rows that landed before the guard, from
  `endpoint_descriptor` (guarded on `source_kind = 'ingested'`) and
  `operation_group`. Unlike the `0049` / `0052` twin-retire migrations it
  is **tenant-scope-inclusive** — the epoch debris is a consumer-side
  tenant ingest — and keys on the epoch-version shape (dialect-branched:
  PG POSIX regex, SQLite `length` + `NOT GLOB`), not a product/impl_id
  allowlist. `downgrade()` is a documented no-op.

##### The epoch can also sit in the impl_id

`0075` and `_reject_epoch_version` both key on the **`version`** column,
but the rows that kept growing on a test install carried the epoch in the
**`impl_id`** tail with a *legitimate* `version="9.0"`:
`impl_id="fleet-rest-probe-<epoch>"`, rendering
`connector_id="fleet-rest-probe-<epoch>-9.0"`. `"9.0"` is not an epoch, so
the version-keyed reap matched nothing and a v0.29.0 test install still
returned 9 such rows after `0075`. A second pair closes the sibling shape with the
same prevention-plus-cleanup pair, keyed on `impl_id` instead:

- **Prevention.** `IngestRequest._reject_probe_epoch_impl_id` rejects an
  `impl_id` ending in `-probe-<epoch>` (a `-probe-` segment then ≥ 9
  trailing digits) with a `422 connector_impl_id_probe_epoch_rejected`,
  on the same all-surfaces `IngestRequest` validator. The `-probe-` anchor
  and end-of-string digit run keep it off the stable probe impls
  (`net-probe` / `nsx-rest-probe` / `fleet-rest-probe` — bare `-probe`, no
  epoch) and every real impl_id (`fleet-rest` / `vmware-rest` / `vcd`).
- **Cleanup.** Migration `0088_reap_probe_epoch_impl_id_registrations`
  removes those rows, keyed on the `impl_id` tail (PG `impl_id ~
  '-probe-[0-9]{9,}$'`, SQLite `GLOB '*-probe-'` + nine digits + `'*'`
  and `NOT GLOB '*-probe-*[^0-9]*'`), same
  `source_kind='ingested'` guard, tenant-inclusive, no-op `downgrade()`.
  It complements `0075` — the two predicates target disjoint row sets.

The per-run epoch comes from probe code on the consumer side, not from
this backplane. The check at the ingest boundary is the backplane's
lasting guard. The consumer moves to a stable impl_id, as `net-probe`
does.

Regression coverage:
`tests/cross/test_api_v1_connectors_ingest.py::test_ingest_request_epoch_version_boundary`
and `::test_ingest_request_probe_epoch_impl_id_boundary`
(plus the REST 422 and schema cases, and
`::test_probe_epoch_guard_spares_every_registered_impl_id` — a live fence
over the whole registered catalog),
`tests/test_mcp_tools_connector_ingest.py::test_inline_epoch_version_rejected_before_service`,
`tests/migrations/test_migration_0075_reap_epoch_versioned_connector_registrations.py`,
`tests/migrations/test_migration_0088_reap_probe_epoch_impl_id_registrations.py`,
and the scope-isolation invariant the "counts bleed across duplicates"
symptom was mistaken for (documented semantics — `total` counts only
rendered-group ops) in
`tests/test_operations_ingest_review.py::test_review_counts_do_not_bleed_across_duplicate_scope_registrations`.

#### Dispatchability postcondition on async jobs

A background pipeline coroutine that returns without raising is **not**
sufficient evidence the ingest succeeded: it can persist rows under a
mis-keyed product (above), leaving nothing dispatchable. `run_ingest_job`
(`ingest/jobs.py`) therefore consults a `dispatchability_check` closure
(the route's `connector_exists` probe under the parser-derived natural
key, scoped to the originating tenant) before flipping the job to
`succeeded`. The job ends `degraded` carrying
`error_class="ingested_not_dispatchable"` and the counts that landed
when the run is genuinely non-dispatchable — either `inserted_count == 0`
on a connector the probe cannot resolve (an empty/first-run spec), or
`inserted_count > 0` yet the probe returns `False` (the mis-keyed-product
case). Crucially, the zero-insert branch is **not** unconditional: a
benign idempotent re-run skips every op (`_upsert.upsert_one_operation`
returns `"skipped"`, so `inserted_count == 0`) on an already-dispatchable
connector, and the probe keeps that `succeeded` rather than flipping a
no-op re-run into a non-zero CLI failure. A probe that *raises* fails
open to `succeeded` (a transient DB blip must not strand or degrade a
completed pipeline). Regression coverage:
`tests/test_operations_ingest_jobs.py`.

#### Second `degraded` cause: grouping failed after register committed (#3685)

`degraded` also covers a different partial success: the register phase
(T2) committed but the LLM grouping phase (T3) then raised. Register and
grouping run in **independent** transactions (register commits per-spec
before grouping opens its own session), so a grouping crash leaves the
connector registered and dispatchable — only its ingested operations went
ungrouped. Recording that as a bare `failed` (what a raised exception
otherwise lands) misleads operators into thinking the whole ingest failed.
`_dispatch_real_run` (`ingest/pipeline.py`) therefore wraps the grouping
call: an *unexpected* grouping exception is re-raised as
`GroupingPhaseFailedError` carrying the committed register `IngestionResult`,
and `run_ingest_job` reconciles it to `degraded` carrying
`error_class="grouping_failed_after_register"` (distinct from
`ingested_not_dispatchable` so operators/agents can tell "registered but
ungrouped" from "nothing dispatchable") plus the durable register counts.
The operator-facing grouping-error contract is preserved: `LlmClientUnavailable`
(→ 503) and `LlmOutputInvalid` (→ 400) pass through **unwrapped** rather
than degrading the job. The concrete trigger this closed was a re-ingest
of a connector carrying typed-op groups with hyphenated `group_key`s (e.g.
`vmware-host-usage`) crashing T3's persisted-group projection in the
partial-regrouping branch. Regression coverage:
`tests/test_operations_ingest_jobs.py` (consumer) and
`tests/test_operations_ingest_llm_groups.py` (the pipeline seam +
projection helper).

#### Watchdog: a job always reaches a terminal state (#2275)

The dispatchability postcondition and the `except BaseException`
boundary only guarantee terminality for a pipeline that *returns or
raises*. A pipeline that **never completes an await** — a starved
`asyncio.to_thread` executor, a DB connection that never acquires, or a
grouping LLM call pending on the Anthropic SDK's default 10-min-read ×
2-retry ceiling (~30 min wall-clock) — left the job at `running` until a
pod restart cleared the in-memory registry, while the identical *sync*
request returned a clean 4xx. `run_ingest_job` now time-boxes the whole
body — the pipeline call **and** the post-run dispatchability probe (a
real `connector_exists` DB read whose own hang would strand the job if
only the pipeline call were wrapped) — inside
`async with asyncio.timeout(_INGEST_JOB_TIMEOUT_SECONDS)`. At the
deadline the body is cancelled and `asyncio.timeout` re-raises
`TimeoutError`, which the existing `except` routes to `failed`
(`error_class="TimeoutError"`). The budget defaults to 30 min and is
env-overridable via `INGEST_JOB_TIMEOUT_SECONDS` — surfaced as the typed
Helm value `config.ingestJobTimeoutSeconds` (#2318), rendered onto the
backplane ConfigMap only when set so the default deploy inherits the
30-min default silently rather than an empty `float("")` that would warn
every boot. The value is parsed defensively: a malformed, non-finite
(`inf` / `nan`), or non-positive budget falls back to the default with a
warning rather than crashing the package at import. The non-finite guard
is load-bearing, not padding — `float("inf")` / `float("nan")` raise no
`ValueError` and slip past a bare `value <= 0` check (`inf <= 0` is
`False`; every `nan` comparison is `False`), and `asyncio.timeout(inf)`
schedules no deadline, so without the `math.isfinite` guard a
misconfigured budget would silently re-open this very wedge (#2318). The
guarantee is scoped precisely to
the *job leg*: cancellation cannot interrupt an already-running
`to_thread` OS thread (Python exposes no thread cancellation), so the
status flips but that thread may linger until it returns.

Two supporting bounds close the same wedge:

* **LLM client bounds.** `build_anthropic_ingest_llm_client`
  (`ingest/anthropic_client.py`) constructs the grouping
  `AsyncAnthropic` with an explicit `timeout` + `max_retries`
  (`_INGEST_LLM_TIMEOUT_SECONDS` = 120 s, `_INGEST_LLM_MAX_RETRIES` = 1)
  instead of the SDK defaults, so a hung grouping call fails the request
  fast rather than silently consuming the watchdog budget. The
  fail-closed 503 contract for a missing key (#1386) is unchanged.
* **Job-id log correlation.** `run_ingest_job` binds `ingest_job_id`
  into structlog *contextvars* (`bound_contextvars`), not just a local
  `_log.bind`. The pipeline binds its own `connector_id` logger and never
  sees the job id, so before this a job-id-filtered log grep was
  structurally blind to every pipeline event; the configured
  `merge_contextvars` processor (`logging.py`) now stamps `ingest_job_id`
  onto `ingestion_pipeline_start` &c. A future wedge is diagnosable from
  those events plus a `py-spy` dump against the named
  `ingest-job-<uuid>` task.

Regression coverage: `tests/test_operations_ingest_jobs.py`
(`test_wedged_pipeline_times_out_to_failed`,
`test_wedged_dispatchability_probe_times_out_to_failed`,
`test_pipeline_log_event_carries_ingest_job_id`) and
`tests/test_operations_ingest_anthropic_client.py`
(`test_factory_constructs_client_with_explicit_timeout_and_retries`).

If `load_catalog()` raises `CatalogError` at listing time (only
possible mid-test-monkeypatch or mid-reload — startup parse failures
crash the lifespan), the helper degrades to the manual-mode
rationale rather than 500ing the route. A `next_step_catalog_load_failed`
log line is emitted so the observability trail flags the degraded
path.

Regression tests:
`tests/cross/test_api_v1_connectors_ingest.py::test_list_registered_row_carries_catalog_next_step_hint`
(catalog-hit / `supported` branch, tested with the Harbor row),
`::test_list_registered_row_spec_only_catalog_entry_points_at_spec`
(catalog-hit / `spec-only` branch, tested with the meho-automation
add-on row: pins the explicit-quadruple `--spec` verb and its
rationale),
`::test_list_registered_row_without_catalog_entry_points_at_manual_mode`
(catalog-miss branch), and
`::test_list_ingested_row_omits_next_step_hint`
(ingested-row contract: field present, value `null`).

### API request / response models (`ingest/api_schemas.py`)

The shared Pydantic-v2 surface T5 (CLI), T6 (REST), and T7 (MCP) all
consume so the wire contract is defined once:

* `IngestRequest` / `IngestResponse` — body for `POST /ingest` and
  its return shape. `IngestResponse.grouping` is `None` for the dry-
  run path. `SpecSource` wraps one spec URI with room for future
  per-spec knobs (auth headers, dialect pinning).
* `ConnectorListItem` / `ConnectorListResponse` — one row per
  visible connector + the wrapper for the list endpoint. The wrapper
  keeps the JSON shape stable when future paging / cursor fields
  land. `ConnectorListItem.state` (G0.9.1-T1 / #773) is `"ingested"`
  for DB-backed rows the dispatcher can resolve and `"registered"`
  for class-side-only rows the dispatcher cannot resolve yet — see
  the listing-integrity contract section above. A third value,
  `"package_not_installed"` (#5560), marks a connector whose rows all
  come from a connector package that is not installed; see
  `connector-packages.md`, "When a package is removed". A fourth value,
  `"code_not_installed"` (#5585), marks a connector whose code is not in
  this MEHO; see the same section, "Rows with no package name".
  `ConnectorListItem.next_step` (G0.13-T3 / #1133) is the workflow-
  completion hint: a `NextStep` object (verb + rationale) on
  `state="registered"` rows, `null` on `state="ingested"` rows — see
  the next-step hint section above.
  `ConnectorListItem.enabled_operation_count` (G0.23-T5 / #1636)
  splits the op rollup enabled-vs-total next to the existing
  `operation_count` — naming mirrors the `*_group_count` family
  (unprefixed = total, `enabled_`-prefixed = subset), kept additive
  so existing `operation_count` consumers don't break.
* `NextStep` (G0.13-T3 / #1133) — `{verb, rationale}` pair surfaced
  on `state="registered"` rows. `verb` is a copy/pasteable
  `meho connector ingest ...` invocation; `rationale` is one
  sentence explaining why that verb is the right next step
  (catalog-hit vs catalog-miss).
* `EditGroupBody` / `EditOpBody` — PATCH bodies for the per-group
  and per-op edit verbs. Pydantic enforces the bounded enum for
  `safety_level` and the empty-body rejection lands as a service-
  layer `ValueError` mapped to 400.
* `IngestionResultModel` / `GroupingResultModel` — Pydantic
  projections of the underlying frozen dataclasses, with an
  added `connector_id` echo for round-trip clarity.

### REST routes (`api/v1/connectors_ingest.py`)

The `/api/v1/connectors*` routes that wire the service layer to the
operator-facing HTTP surface. RBAC: read paths (`GET /`, `GET
/catalog`, `GET /{id}/review`) require `operator` role minimum. All
other routes require `tenant_admin`: `POST /ingest`, `GET
/ingest/jobs/{job_id}`, `PATCH /groups`, `PATCH /operations`,
`DELETE /{id}/operation-overrides/{op_id}`, `POST /enable`, `POST
/enable-reads` (always refused), `POST /disable` and `DELETE /{id}`.
`POST /{id}/groups/{group_key}/confirm-attributes` requires `operator`;
the service then checks the Admin role of the tenant, or `platform_admin`
for the built-in row, on the copy it confirms. Tenant scoping
derives from the JWT — there is no body / query parameter that can
override the operator's tenant — with one deliberate exception:
`POST /ingest` accepts an optional body `tenant_id` that selects the
*write* scope. Omitted or null means the built-in scope, which needs
a person who is a `platform_admin`. The operator's own tenant UUID
means their tenant scope. Any other UUID gets a 403 from the
service-layer guard, unless the caller is a person who is a
`platform_admin` (see "Platform-admin ingest into another tenant"
below). The platform admin fact counts for a person only, so an agent,
service or runner login gets 403 for the built-in scope and for
another tenant.

`POST /ingest`, `PATCH /groups`, `PATCH /operations`, `POST /enable`,
`POST /disable` and `DELETE /{id}` are for people only (`require_admin_person`): after the
role check, a service login with `tenant_admin` gets 403
`human_principal_required` with the `CONNECTOR_SETUP_PERSON_ONLY` text,
also when its body is bad. A runner login gets `runner_scope_violation`
before that; an agent login gets `insufficient_role` (MEHO caps its role
at `operator`). The reads stay open to a service login.

Mutating an *existing* built-in (global, `tenant_id IS NULL`) row is
a stricter case: `PATCH /groups`, `PATCH /operations`, `POST
/enable`, `POST /disable` and `POST /groups/{group_key}/confirm-attributes` resolve the
connector tenant-preferring (the operator's own tenant row wins;
otherwise the built-in row, so a built-in-only connector is found
instead of a 404). Because a
built-in row is shared by every tenant, mutating it requires
`platform_admin`, mirroring the doc-collection global-row seat
(#3616): a `tenant_admin` without it gets a structured 403
`builtin_connector_write_forbidden` (MCP `-32602`) rather than the
historical 404 or a silent all-tenant write. When the id maps to
*both* a tenant row and a built-in row, `/enable` / `/disable` /
edit act on the tenant row. A confirm that names no copy answers
`409 connector_scope_ambiguous`, which names both; the query `prefer`
(`tenant` or `builtin`) names the copy to confirm.

**"Switch on all reads by verb" is refused (#7327).** MEHO no longer
decides by the HTTP verb. `POST /{id}/enable-reads` answers `410` with
the text "MEHO no longer decides by the HTTP verb. Confirm the
attributes of the group first (`meho connector confirm-group`)." The MCP
tool `meho_connector_enable_reads` answers `-32602` with
`data.error_code: reads_by_verb_retired` and the same text. Each of
these refusals writes one `meho_connector_enable_reads` audit row with
`outcome: refused` and status `410`; nothing is switched on. The CLI
verb `meho connector enable-reads` shows the same text and sends no
request, because an older backplane would still switch on the reads. `ReviewService.enable_reads()` is
the one place that refuses. Switching on a connector (`enable`), a group
or one operation (`edit-op --enable`) by hand stays.

**Cross-surface write-scope contract (#2085, superseding the #1699
divergence).** Both ingest surfaces resolve the write scope the same
way: `POST /ingest` (and the `meho connector ingest` CLI verb that
drives it) accepts an optional body `tenant_id` with the same
semantics as the MCP tool `meho_connector_ingest`'s argument —
omitted or `null` targets the built-in / global scope (`tenant_id IS
NULL`, platform_admin only: the rows are shared by every tenant, and a
second ingest of an existing built-in connector updates those rows in
place, so the write is a platform action like enable, disable, edit
and delete; a tenant_admin without `platform_admin` gets a 403 with
the message "built-in connector ingest requires platform_admin"), the
operator's own tenant UUID targets their tenant-curated namespace, and
any other UUID is rejected with
a synchronous 403 by `IngestionPipelineService.authorize_scope` —
run eagerly at the REST route on both the sync and async branches
(before the async job row is created, #2208), eagerly in the MCP
tool handler before its inline/async branch split (#2214, surfacing
as a structured JSON-RPC `-32602` carrying the same message — MCP
has no HTTP-403), and re-run inside `ingest()` as defence-in-depth. Under the previous #1699
contract the REST route hard-coded the caller's JWT tenant, so a
consumer following the MCP-documented "omit for global" body
silently minted a caller-tenant shadow copy of an existing global
row (the v0.14.0 cycle-10 dogfood hit this as a 136-op duplicate).
The dedup lookup in `operations/ingest/_upsert.py` still scopes its
natural-key match by `tenant_id`, so *explicitly* re-ingesting the
same spec under the other scope matches nothing and re-inserts every
operation as a shadow copy in the other namespace — by design (the
namespaces are isolated). All surfaces document the shared contract
(the route docstring, the `IngestRequest.tenant_id` schema
description, the MCP tool description, and the registered-row
`next_step` rationale); the cross-surface parity is pinned by
`test_omitted_tenant_id_resolves_global_on_both_surfaces`
in `tests/cross/test_api_v1_connectors_ingest.py`. The two human
on-ramps expose the scope affordance since #2209: the CLI verb's
`--tenant-id` flag (omit = global; parsed locally so a typo'd UUID
fails before the request) and the `/ui/connectors/registry` ingest
modal's Write-scope select (`global`/`tenant` discriminator; the BFF
derives the UUID from the authenticated operator, never from the
client).

**Platform-admin ingest into another tenant (#3800).** One exception
to the "any other UUID is rejected" rule. An operator whose token
carries `platform_admin` may name another tenant's UUID in
`tenant_id` (CLI: `--tenant-id`). This lets a platform operator seed
a tenant-scoped connector row for a new tenant that has no usable
admin seat yet. The rules:

- It only applies when the tenant id is given. An omitted or `null`
  `tenant_id` still means the built-in scope, for every operator.
- Without `platform_admin`, a foreign UUID is still rejected (REST
  403, MCP `-32602`), exactly as before. The route's `tenant_admin`
  floor still applies too.
- Before any row is written, `ingest()` commits one
  `meho_connector_ingest_cross_tenant` (`OP_CROSS_TENANT_INGEST`)
  audit row. The row is attributed to the acting operator
  (`operator_sub` and the operator's own `tenant_id`); the payload
  names the `connector_id` and the `target_tenant_id`. The row also
  carries the agent session (`agent_session_id`), read through
  `resolve_agent_session_id` like every row `write_audit_row` builds,
  so a session search finds it whether or not
  `AUDIT_WRAPPER_ROWS_RETIRED` is on. The async MCP path keeps the
  session too: the background task copies the tool call's context.
  If that write fails, the ingest stops with nothing written. A dry
  run into another tenant reads that tenant's stored operations, so it
  writes this audit row too, with `dry_run: true` in the payload, and
  nothing else.
- The `--auth-scheme` profile stamp follows the same allowance:
  `ReviewService.record_profile_stamp` passes
  `allow_platform_admin_cross_tenant=True` to `_resolve_scope`. No
  other `ReviewService` path sets it, so review, enable and delete
  stay strict.
- A `platform_admin` may poll an ingest job in another tenant
  (`IngestJobRegistry.get(..., is_platform_admin=...)`), and the REST
  async job's "is it dispatchable" check probes the target tenant.

**Shared scope resolution (`get_review_payload`,
G0.13-T5 #1135 / G0.26-T1 #1801).** The review path
applies the same "operator's-tenant rows + built-ins (`tenant_id IS
NULL`)" scope. The listing query does it inline via a single `WHERE
tenant_id IS NULL OR tenant_id = X` clause. The single-connector read
(`get_review_payload`) routes through `ReviewService._resolve_existing_scope`.
The resolver:

- parses + authorises via `_resolve_scope` (a cross-tenant `tenant_id`
  ≠ the operator's own is collapsed to a 404 `ConnectorNotFoundError`
  here, preserving the no-enumeration conflation);
- for an explicit built-in probe (`tenant_id=None`, the MCP admin
  path) does a single-pass existence check — no fallback, no
  ambiguity;
- for the operator's own tenant, probes **both** the tenant scope and
  the built-in scope with `scope_has_rows` (a group row **or** a
  descriptor row counts, so a connector whose grouping pass produced no
  groups is still found and reviewed with `groups=[]` and every op in
  `ungrouped_ops`, #3870) and then:
  - both exist → raises `AmbiguousConnectorScopeError` (the route maps
    it to a 409 `connector_scope_ambiguous` enumerating the candidate
    rows — neither a silent pick nor a bare 404);
  - only the tenant row → the tenant scope;
  - only the built-in row → the built-in scope (the **#1135 global
    fallback**);
  - neither → 404 `ConnectorNotFoundError`.

G0.13-T5 (#1135) landed the fallback on the *read* route after
the v0.6.0 dogfood flagged that every global connector returned
404 on review even though the listing surfaced them. G0.26-T1 (#1801)
added the disambiguation.

The PATCH editing routes (`/groups`, `/operations`) and the
connector-level `enable` / `disable` transitions resolve through
`ReviewService._resolve_writable_scope` instead. It prefers the
operator's own tenant row and falls back to the built-in row, which a
`tenant_admin` without `platform_admin` may not write (403
`BuiltinConnectorWriteForbiddenError`). It never raises the ambiguity
error: with both rows present it acts on the tenant row. The group
transitions and the group edit probe for group rows, because they have
nothing to act on without them. The per-op edit (`edit_op`) probes with
`scope_has_rows` (a group row **or** an operation row): an enabled op
on a group-less connector must be disable-able again through the same
tenant row (#3870).

The `op_id` path segment uses the `:path` converter so operations
whose natural key contains slashes (`"GET:/api/vcenter/cluster"`)
round-trip through URL routing intact. The route module's
`set_llm_client_factory(factory)` helper is the wire-up seam the
FastAPI lifespan startup calls to install the production
:class:`LlmClient` adapter (`build_anthropic_ingest_llm_client`,
#1386); tests call it too with a deterministic stub. The route reads
the active factory via the `get_llm_client_factory` dependency — see
[LLM-client wiring](#llm-client-wiring)
for the operator-facing framing.

### `parse_openapi(spec_path_or_uri, *, spec_source=None, content=None)` (`ingest/openapi.py`)

The only public entry point for the full walk. Gets the bytes from
uploaded `content` (the CLI uploads `file://` and `docs:` sources), or
fetches an `https://` URL with `httpx`. Sniffs YAML vs JSON via
`detect_spec_format`, decodes, validates the OpenAPI version
(3.0.x / 3.1.x), validates the document against the official OpenAPI
metaschema (`_validate_openapi_structure`), and walks `paths`. Returns a
list.

The function is synchronous because callers are CLI / one-shot
ingestion endpoints that have no in-flight event loop concern. It
also keeps the surface trivially testable.

**YAML scalar typing (#2272).** The YAML leg decodes with
`_SpecYamlLoader`, a `CSafeLoader` / `SafeLoader` subclass that overrides
the YAML 1.1 implicit `timestamp` resolver to hand back the scalar's raw
text. Without it an unquoted `example: 2000-01-23T04:56:07.000+00:00`
constructs a `datetime` (and a date-only `2024-01-15` a `date`) that
rides verbatim into the `parameter_schema` / `response_schema` JSON(B)
columns and crashes `session.flush()` with `Object of type datetime is
not JSON serializable` (the engine sets no `json_serializer`, so stdlib
`json.dumps` runs). OAS 3.1 limits YAML tags to the JSON Schema ruleset,
which excludes the timestamp tag, so the resolver was over-typing a value
the author meant as a string. `add_constructor` copies the constructor
table onto the subclass (PyYAML copy-on-write), leaving the
`yaml.safe_load` sites elsewhere (catalog / kubeconfig / topology import)
on the stock resolver. As defence-in-depth, `_build_proto` asserts each
schema is JSON-serializable at the proto-build boundary both the real and
`dry_run` legs share, so any non-encodable value (a `!!binary` example,
say) fails identically — a structured `invalid_schema` 400 at parse time
— instead of crashing the real INSERT while `dry_run=true` green-lights
the same spec.

**Structural (metaschema) gate (#2292).** Immediately after the version
gate, `_validate_openapi_structure` validates the decoded document
against the official OpenAPI metaschema — the 2020-12-based schema for a
`3.1.x` document, the draft-04-based schema for `3.0.x` — via
`openapi-spec-validator`'s pre-built schema validators
(`openapi_v30_schema_validator` / `openapi_v31_schema_validator`).
Validation is **metaschema-only**: the library's optional semantic
add-ons (duplicate-`operationId`, unresolvable-path-parameter,
extra-parameter) are *not* run, because they routinely flag
legal-but-untidy vendor specs and this gate judges structure, not style.
The first (most-relevant) violation is selected with
`jsonschema.exceptions.best_match` and surfaced as `InvalidSpecError`
naming the failing JSON path (e.g. `$.paths['/pets'].get.responses`) plus
the house remediation anchor, so it flows through the existing
`invalid_spec` envelope on every transport (REST 400, MCP `-32602`,
async-job `error`) with no new typed field. Because the gate lives at
parse, a metaschema-invalid document is refused identically on the
`dry_run` and effectful legs — it can never partially ingest into
catalog rows of unknown quality. The gate is deliberately narrower than
"validate everything": the metaschema does not resolve `$ref` targets
(so cross-document `$ref` rejection stays with the ref resolver
downstream) and it permits a `3.1` document with `webhooks`/`components`
but no `paths`, which meho's own `no 'paths' key` check — sitting behind
the gate — still rejects because meho ingests only path operations. The
parser's tolerant-skip of sub-document junk (a path item with no verbs,
a non-dict path item) is unaffected: those shapes are legal per the
metaschema and are handled in `_iter_operations`.

Boot-time impact: the same gated parser runs in
`validate_shipped_artifacts` (`catalog.py`, called at `main.py`
startup), so every shipped package-data spec and catalog `spec_resource`
must be metaschema-valid or the backplane crashes on start — the guard
that keeps a malformed shipped artifact from 500-ing the first ingest
that touches it (Initiative #1966 boot-validation precedent).

**Short Kubernetes paths.** Right after the server base is worked out,
`_project_spec_bytes_to_protos` runs every check registered with
`register_spec_path_refusal(check)`. A check gets each `paths` key that
has at least one operation, with the relative server base in front. On
the first refusal text the parser raises `UnsupportedSpecError` with that
text, so the whole file is refused and nothing is stored. The dry run,
the ingest and `validate_shipped_artifacts` all use this parser, so all
three refuse the same file. The hook is modelled on
`declare_credential_capable_match`.

Today the Kubernetes connector registers one check
(`connectors/kubernetes/short_paths.py`). It refuses a file when one of
its paths looks like a Kubernetes path without `/api/v1` or
`/apis/<group>/<version>`. MEHO reads a Kubernetes call by that start
([connectors-kubernetes.md](connectors-kubernetes.md)), so it could not
check these calls. A path with the start in front of the Kubernetes
part is fine. A start after that part, for example in the rest of a
pod's `proxy` path, does not count. The shapes, where `{x}` is one segment:

* From any `/` of the path: `/namespaces/{x}/secrets` (with or without
  `/{x}` after it, also with `/watch` in front), a pod's `exec`,
  `attach`, `portforward` or `proxy`, and a ServiceAccount `token`.
* Only at the start of the path, or after one leading `/v1`:
  `/namespaces/{x}/<core plural>` (pods, services, configmaps, secrets,
  serviceaccounts, persistentvolumeclaims, endpoints, events,
  limitranges, resourcequotas, replicationcontrollers, podtemplates,
  bindings), and `/<group>/<version>/namespaces/{x}/{x}` where the group
  is `apps`, `batch`, `autoscaling`, `policy` or a name that ends in
  `.k8s.io`.

Not matched on purpose, so the API file of another product loads:
cluster-wide paths such as `/nodes/{x}` (other APIs use them too), other
plurals under `/namespaces/{x}/`, custom API groups, and the second shape
when it does not start the path (for example
`/api/namespaces/{x}/services` after a relative server base `/api`). The
check reads only the path keys. The refusal text names up to three of the
matched paths and says what to do: use the standard API file that the
cluster serves, or write the start as a relative server address. There
is no setting that turns it off.
`tests/test_ingest_refuses_short_kubernetes_paths.py` also runs the check
over every API file this repo ships.

`read_spec_info_version(spec_path_or_uri)` is the companion helper
the G0.9-T8 cross-check uses. It runs the same load / decode /
version-gate steps but returns the spec's `info.version` string
(or `None` when absent) without walking `paths` — so the
pipeline can fail the spec-vs-label check in milliseconds rather
than after spending CPU on a 2,000-op spec walk.

### Spec provenance persistence (#2291)

`parse_openapi_with_provenance(spec_path_or_uri, *, spec_source=None,
content=None)` is the register phase's variant of `parse_openapi`: it
returns the same proto list **plus** a `ParsedSpecProvenance` (a frozen
dataclass with `uri`, `sha256`, `origin`). The bytes are loaded exactly
once — the `sha256` is taken over the **raw bytes** (fetched body or
uploaded content) at the `_load_spec_bytes` trust boundary, before any
YAML/JSON decode, so it reflects exactly what arrived rather than a
re-serialised dict. `classify_spec_origin(uri, content)` derives the
origin from what the ingest request already carries — no threading from
the REST/MCP/CLI entry points:

- `content is None` → `fetched` (the https GET path).
- `content` set **and** `uri` starts with `spec:` → `shipped` (the
  catalog on-ramp uploads MEHO-authored package data under
  `uri="spec:<resource>"`, #1975).
- `content` set under any other label → `inline` (an operator upload).

The register phase (`IngestionPipeline._run_register_phase`) stores one
`spec_provenance` row (the checksum row) per accepted spec in the import's
own transaction, under the connector lock, right after the spec's
descriptor rows (`record_source` in `ingest/source_replacement.py`). A
refused import rolls back its checksum rows with its operations, and the
next import reads the checksums the last one stored. The row is
keyed on `(tenant_id, product, version, impl_id, uri)` (two partial
unique indexes, `tenant_id IS NULL` = global, mirroring the descriptor
scope split), so re-ingesting the same spec updates the row in place
(new `sha256` + `ingested_at`, no duplicate) and different content under
the same label changes the stored digest. `load_spec_provenance` lives in
`ingest/spec_provenance.py`; the
`SpecProvenance` model is in `db/models/operations.py` (Alembic `0056`).

The review service reads the rows back via `load_spec_provenance` and
attaches them to `ConnectorReviewPayload.provenance` (a list of
`ConnectorReviewProvenance`), which `GET
/api/v1/connectors/{id}/review`, `meho connector review`, and the review
drawer surface. A connector ingested before the table landed has no
rows; the surfaces render that as "unknown (pre-provenance)" rather than
fabricating a record. This is a spec-level table by design: a single
spec fans out to hundreds of descriptor rows, so per-descriptor
provenance columns would be the wrong shape.

### The stored form of an import address

An address of an API file can hold a secret: a name and a password in
front of the host, or a token in the query string (a signed download
link). MEHO uses the typed source for the download only. Everywhere else
it uses the stored form. One function decides it, `stored_spec_address`
(`ingest/spec_address.py`); MEHO stores a typed source only when it
understands all of it.

- **A web address** has exactly this shape: `http` or `https` (any letter
  case), `://`, an optional name and password, a host (an ASCII name,
  IPv4, bracketed IPv6, or an internationalized name, which is turned into
  its ASCII form first; hosts are compared in that form everywhere; a name
  may hold `_` where the web library takes it), an optional port, path,
  query and fragment. Its stored form keeps the scheme, host, port and path
  as typed (an internationalized host in ASCII, an empty path empty)
  and leaves out the name and password, the query and the fragment. When
  one of `@`, `?`, `#` was typed, or the host was turned into ASCII,
  `;mark=` and a mark follow. The mark is a keyed one-way digest of the
  left-out parts and of which of `@`, `?`, `#` were present
  (`compute_address_mark` in `operations/_validate.py`, scrypt). So two
  different typed texts never share a stored form, also when they differ
  only in letter case, a default port or percent-encoding.
- **A label** (the name of an uploaded file, a pack's `spec:<resource>`
  label, a `file://` path or a `docs:` name the command line sends) is
  stored as typed, the plain space included. The label rule
  (`LABEL_RULE`): a label cannot start with `//` and cannot hold `?`, `#`,
  a control character or a line break; only a `file:///` path can hold
  `@`. Its refusal names the sign. No source holds any space but U+0020, a
  control character, or a line or paragraph separator, and an empty source
  is refused.
- Everything else that looks like a web address is refused with
  `InvalidSpecError` (HTTP 400) before anything is stored: `https:` with
  one slash or none, no host, a space or control character, a host that
  httpx reads in another way or refuses (a bad IP literal; `web_url` is the
  one place that builds the library's address object, for the stored form,
  the download and its redirects), a typed `uri`
  that ends with a mark (a mark names an earlier source, so it belongs in
  `replaces`). A `replaces` value that ends with a mark gets the same checks
  for characters and for a name and password, read as strictly as a typed
  web address. A stored form
  longer than `MAX_STORED_ADDRESS` is refused with a text that names both
  lengths.
- The key is the server key of the params hashes: it comes from
  `PARAMS_HASH_KEY` (one secret of the install, the same on every pod and
  after a restart), else from `DATABASE_URL`. The mark reads only these two
  variables, so a database upgrade needs no other setting. When that
  secret changes, the marks change: a new import of the same address is
  then another source by address, and the checksum still finds the same
  file. The pods and the step that runs migrations must use the same key:
  the Helm chart gives `PARAMS_HASH_KEY` from one Secret to the backplane
  container, the `migrate` init container and the migration Job. With your
  own PostgreSQL and a separate runtime database login, set
  `paramsHashKey.secretName`, so the pods and the step that runs
  migrations use the same key.
- The REST route and the MCP tool turn each spec into its stored form
  once per request (`stored_specs`, in a worker thread, so scrypt does not
  run on the event loop) and pass it on; the service and the job keep it.
  Only the download reads `SpecSource.download_address`, the source as
  typed (a private attribute: in no answer and no dump).
- So the tags of each operation, the stored file record, the clash error,
  the job status, the refusal texts and the log lines hold the stored
  form (`existing_stored_form` for a text already stored; it never
  refuses). A failed download gives the status code and its standard
  phrase, never the other server's reason text; a refused media type shows
  only a strict `type/subtype`, else `unknown`.
- Same source by address means equal stored forms. A fresh signed link
  for the same file is the same source by its checksum (an audit row
  `meho_connector_ingest_source_replaced`); two different files that
  differ only in the query string clash, or stay two sources. A changed
  file from a fresh link waits for a person to name the earlier source
  with `replaces`, which takes the stored form as shown: `replaces` takes
  up to `MAX_STORED_ADDRESS` characters (the address limit and a mark), in
  the model, the REST route and the console form. The audit row names only
  sources that lost an operation to this import; a `replaces` label that
  names no such source is in no audit row.
- Alembic `0204` writes the stored form into the rows of earlier imports:
  the two address tags of each ingested operation and each
  `spec_provenance.uri`. A text the import would refuse keeps what it
  shows (the scheme, host and path as stored without a name and password,
  query or fragment; or a label's part in front of the first `?` or `#`,
  after the last `@` in that part, and nothing when an `@` follows the `?`
  or `#`) and gets a mark of the whole text. Only a text with no host MEHO
  reads becomes `unreadable-address` and a mark. A record that would share
  a stored form with another of its scope gets a second mark, and so do the
  tags of its operations. It deletes no row and
  writes no log line; its downgrade changes nothing. Run no import, and
  let a running import end, before the upgrade starts.

### Import a file again from a new address

Each imported operation keeps the address of its file as its last tag
(`spec:<address>`). A second import that brings the same operation from
another address is refused with `OpIdCollision`, because two different
files of one connector must not write over each other's operations. An
address goes stale easily (a path on the machine that ran the CLI, a
temp folder), so `ingest/source_replacement.py` lets a spec take over
the operations of an earlier source in two cases:

1. **The same file.** `sources_replaced_by` reads the stored
   `spec_provenance` rows of the connector. The newest row of an earlier
   source with the same `sha256` as the new spec, under another address,
   marks an earlier source of the same file. This works for every
   caller, agents too.
2. **A person names it.** `SpecSource.replaces` holds the earlier
   address: `meho connector ingest --replaces <address>` (manual mode,
   one `--spec`), or the field "Replaces an earlier source" in the
   console's import form (explicit mode, one spec URL). It is for a
   changed file, or a connector imported before MEHO kept a checksum.
   `ensure_person_may_replace` refuses it for an agent, service or
   runner login (`PermissionError`, HTTP 403 at the REST route, before
   the async job starts). The MCP tool `meho_connector_ingest` has no
   such argument.

The decision belongs to one file. The register phase passes one
`SourceClaim` per spec (address, `sha256`, origin, `replaces`) to
`register_ingested_specs` (`claims`). Two specs of one import with the
same address and a different `replaces` are refused before any write
(`ensure_one_decision_per_source`, `ConflictingReplacesError`, HTTP 422
at the REST route).

The check and the write see the same state. `_register_in_session` takes
the connector lock first. Then, file by file, it reads the checksums
(`sources_replaced_by`), writes the file's operations, and stores the
file's checksum (`record_source`), all in the one transaction of the
import. So the next file of the same import, and an import that waits
for the lock, see the new checksum. A file that brings an operation an
earlier file of the same import wrote under another address is refused
as a clash (`_refuse_clash_within_import`), also when it names that
address in `replaces`. An operation counts as written by a file only
when the import took it: an operation the import refuses (one a typed
connector owns) is listed in `refused_ops`, and two files that both hold
it import their other operations. The refusal of a clash between two
files of one import names both files and says to remove the overlap or
to import only the file that is meant (`OpIdCollision.same_import`).

One source has one name: `a.yaml` and `spec:a.yaml` are the same source
(`source_identity`). `record_source` keeps one checksum row per source and
removes the rows of the other spelling. For rows stored earlier under
both spellings, `sources_replaced_by` reads the newest one.

`_check_cross_source_collision` lets the rows of a replaced source
through. The update then runs the code of every second import, from the
same address too: the group, the texts, the on/off state and the
confirmed answers stay, and the row stores the new address. When a row
comes from a replaced source, the stored risk level and approval flag
of the row only go up: the stricter of the stored value and the new
file's value is kept (`_takes_over` in `_keeps_stored_policy`). This
holds for every row of an import that replaces an earlier source, so a
repeat of the same replacement, which finds the rows under the new
address already, keeps the stricter values too. A risk
level or an approval that a person raised is an
`operation_policy_override` row; it is keyed on the operation's name,
so every import keeps it. A
third source that defines the same operation still clashes. Before the
commit, `forget_unused_sources` deletes the `spec_provenance` row of each
replaced source that no operation still uses (an operation that the new
file no longer has keeps the old address, and its row stays).

The refusal of a cross-source clash starts with a short lead (import
with `--replaces` and this earlier address), then the earlier address on
a line of its own, then the way out in words. It holds no command to
paste: the person adds `--replaces` with the earlier address to their
own import command, so its scope (`--tenant-id`) and other options stay.
For an inline upload (the file's content in the request), the caller
sends the same content once more with `replaces` set to that address.
For a catalog import (an address that starts with `spec:`), the words
say that `--replaces` works only in manual mode with one `--spec`. The
address shows a line break or other control character as an escape
(`\n`), so a stored label stays on its one line and cannot add a line
that looks like MEHO's own text. A background job keeps only the start
of a long message, so the lead and the address come first.

## Security: fetch address and local-file guard

`_load_spec_bytes` (the fetch sink shared by `parse_openapi` and
`read_spec_info_version`) applies these rules before any network
activity:

1. **Scheme allowlist.** Only `https://` is accepted on the
   network-facing ingest path. `http://`, `file://`, and bare filesystem
   paths are rejected with `InvalidSpecError`. The restriction covers both
   the REST `POST /api/v1/connectors/ingest` and the MCP
   `meho_connector_ingest` tool, both of which are `TENANT_ADMIN`-gated.

2. **Pre-connect destination guard (`_assert_fetchable_remote_url`).** Before
   opening any socket, the hostname is resolved with `socket.getaddrinfo`
   and every returned address must be public. MEHO refuses the fetch when
   any address is not globally routable (`_screen_fetch_host`). Examples
   are private, loopback, link-local (`169.254.0.0/16`, cloud metadata),
   ULA, carrier-grade NAT, multicast, reserved and unspecified addresses.
   A name that does not resolve is refused too. All of this happens
   before the transport opens a connection.

3. **Per-hop redirect re-validation.** `_fetch_spec_bytes` (invoked by
   `_load_spec_bytes` when no content is uploaded) uses
   `follow_redirects=False`, resolves each `Location` against the current
   URL (`urljoin`, so relative hops aren't wrongly rejected), and calls
   `_assert_fetchable_remote_url` on the resolved target before issuing the
   next request. A redirect from a public host to a private IP is rejected
   at the hop — the private-target socket is never opened.

4. **Socket-boundary address pinning (`_pin_fetch_addresses`).** Items 2
   and 3 check the *name*. httpx would resolve the name again when it
   connects, and the answer can change in between. So `_fetch_spec_bytes`
   runs its fetch over
   `build_pinned_sync_transport(_pin_fetch_addresses)`, so the socket
   `connect_tcp` re-screens the host via `_screen_fetch_host` (shared with
   the pre-fetch guard) and dials **only** a validated address from that
   same resolution — for the initial fetch and every redirect hop that
   opens a fresh connection. TLS SNI, certificate verification, and the
   `Host:` header still use the original hostname. Because the client is
   handed an explicit `transport=`, ambient `HTTP(S)_PROXY` mounts do not
   interpose on the pinned dial.

5. **Response size cap.** The response body is streamed and rejected if it
   exceeds 20 MiB (`_MAX_SPEC_BYTES`), preventing a redirect to a large
   internal endpoint from exhausting pod memory. A YAML spec is also
   refused when it expands to more than two nodes per byte of input
   (`_MAX_SPEC_NODES_PER_BYTE`, checked by `_assert_expanded_size`): YAML
   anchors and aliases let a small file stand for a document with many
   times more nodes, and the later full walks of the pipeline do not
   share them. The check runs on the composed node graph, before the
   nodes are turned into Python objects (`_load_yaml_spec`), because a
   `<<` merge key copies every merged entry during that step, and the
   duplicate keys then collapse in the result. The walk counts a node
   when it enters it and keeps only the current path, so the check
   itself never holds more than the cap. An alias that points back at
   a node it sits inside (a recursive alias) is refused at once, since
   such a document never finishes expanding. A document without
   aliases has at most one node per byte, so a real spec never hits
   this cap. The same walk also counts the text of every scalar it
   visits and refuses more than two characters per byte of input
   (`_MAX_SPEC_TEXT_CHARS_PER_BYTE`): one long anchored text that many
   aliases repeat is only a few nodes, but each use copies the whole text.

   The 20 MiB cap holds on both sides of decompression. A
   `_WireCappedSpecStream` counts the raw bytes on the wire before httpx
   decodes them, also bytes that decode to nothing, and the decoded total
   is capped as it streams in. An answer that names more than one
   `Content-Encoding` coding (`gzip, gzip`, or two headers) is refused
   before its body is read (`_reject_stacked_spec_codings`): httpx decodes
   all layers of a wire chunk in one step, so two layers would expand one
   64 KiB chunk far past the cap before the check runs. The connector
   answers follow the same rule (`connectors/adapters/http.py`).

   The schemas stored for all operations of one spec are capped too
   (`_StoredSchemaBudget`): at most 100 characters per byte of the spec
   (`_MAX_STORED_SCHEMA_CHARS_PER_BYTE`) and at most 1 GiB
   (`_MAX_STORED_SCHEMA_CHARS`). Each operation stores its own copy of
   every shared schema its `$ref` pointers reach, so many small
   operations that name one large shared schema store it many times. The
   largest public spec measured, Stripe's (612 operations, 8.3 MB), stores
   about 50 times its size; GitHub's stores 0.6 times and Kubernetes
   `apps/v1` about 13 times. The budget is spent as each operation is
   built, so the refusal comes at the first operation past the limit.
   Inside one operation, each parameter is checked as it is added, so
   many parameters that name one large shared schema are refused before
   the operation is walked or encoded whole. The text is measured in
   parts (`_json_chars`: one parameter or one shared schema at a time),
   so no JSON text longer than one part is built just to measure it.

   An answer whose `Content-Length` is over 20 MiB is refused before its
   body is read (`_reject_oversize_content_length`).

6. **Oracle-free error messages that name the inline remedy.** Error
   messages never echo the operator-supplied URI, the resolved IP /
   hostname, or OS-level error text — the rejection is path-free so it
   is not a network-topology oracle. The scheme + non-public rejections
   additionally name the inline on-ramp generically
   (`_INLINE_SPEC_ONRAMP_REMEDIATION`): a spec inside the operator's own
   network is ingestable by passing it as a `file:///` / `docs:` source,
   whose bytes the CLI uploads inline (no fetch, so this guard does not
   apply — see the shipped-spec on-ramp section) rather than publishing the
   spec to the public internet to satisfy the `https`-public-fetch
   constraint.

Pre-#95: `http`/`https` URIs were fetched with `follow_redirects=True` and
no IP check; `file://` URIs and bare paths were read via `Path(...).read_bytes()`;
OS errors were echoed verbatim. The fix removes the filesystem branch from this
network-facing function entirely.

## Control flow

```text
parse_openapi
├─ _load_spec_bytes        # CLI-uploaded content (capped) OR https:// fetch
│  ├─ content present       # docs:/file:// bytes uploaded by CLI; no fetch, no guard (#102)
│  ├─ docs:<...> + no content rejected with UnsupportedSpecError (#1535)
│  └─ _assert_fetchable_remote_url  # https-only address guard; DNS resolve, IP allowlist
├─ _decode_spec            # YAML via _SpecYamlLoader (timestamp→str, #2272), stdlib JSON
├─ _validate_openapi_version
├─ _validate_openapi_structure  # metaschema gate: refuse invalid 3.x w/ JSON-pointer (#2292)
└─ _iter_operations
   └─ _build_proto         # per (method, path) verb under paths
      ├─ _build_parameter_schema
      │  ├─ _resolve_shallow_ref      # $ref → #/components/schemas/X
      │  ├─ _build_param_property     # one property per path/query/header
      │  ├─ _build_body_property      # requestBody under "body" key
      │  └─ collect_component_schema_closure  # bundle nested-ref targets (#3095)
      ├─ _extract_response_schema     # picks 200 > 201 > 202 > ... > 2XX
      ├─ _assert_json_serializable    # fail-closed: param/response schema must JSON-encode (#2272)
      └─ _assert_parameter_schema_standalone  # fail-closed: every stored $ref must self-resolve (#3095)
```

`resolve_shallow_ref` (`refs.py`; `openapi.py` imports it as
`_resolve_shallow_ref`) is the load-bearing helper. It inlines exactly
one level of `$ref` into the parameter / response / body schema and
preserves any nested `$ref` strings verbatim. Since #3095,
`_build_parameter_schema` then bundles every component those nested
refs transitively reference into the stored schema's own
`components.schemas` key (`collect_component_schema_closure` in
`refs.py` — cycle-safe seen-set walk, sorted keys for deterministic
bytes, schemas with no nested refs gain no key and persist
byte-identically). The dispatcher's registry-free
`Draft202012Validator` resolves the nested refs as same-document JSON
Pointers, so a stored descriptor validates params **standalone**. The
pre-#3095 contract ("deeper dereferencing is the dispatcher's
concern") was a broken promise — the dispatcher never had the
components, so any op whose body schema carried a nested ref crashed
validation with an unhandled `PointerToNowhere` → HTTP 500 (the
observed content-library update-session file op). Two guards keep the
defect class out:

* ingest-time — a nested ref to a component the spec never defines
  raises `InvalidSchemaError` during the closure walk, and
  `_assert_parameter_schema_standalone` (same fail-closed posture and
  proto-build placement as `_assert_json_serializable`) re-walks the
  final stored document rejecting any `$ref` that does not resolve
  within it (absolute `#/$defs/...` pointers, `$anchor` fragments,
  cross-document residue). `response_schema` is deliberately **not**
  bundled or linted: its only dispatch-time consumer is the JSONFlux
  reducer, which never resolves refs, and bundling the large recursive
  vCenter/NSX response types would multiply per-op storage for no
  functional gain.
* dispatch-time — `validate_params` (`operations/_validate.py`) maps
  `referencing.exceptions.Unresolvable` to the typed
  `InvalidOpSchemaError`, which the dispatcher / request preview /
  gateway mint each convert to a structured `invalid_op_schema`
  refusal (extras carry `missing_ref` + re-ingest remediation) —
  covering rows persisted by pre-#3095 ingests until they are
  re-ingested.

Undeclared params fail closed too (#293 / security review S05).
`_build_parameter_schema` emits `additionalProperties: false` on every
built object, so `validate_params` rejects a param the op never declared
as `invalid_params` rather than letting it default onto the vendor query
string (`_split_ingested_params` routes an undeclared name to the `query`
bucket). For descriptors ingested before that clause existed, the
dispatcher applies the same strictness at the Step-3 validation seam —
`ingested_schema_for_validation` (`operations/_validate.py`), scoped to
`source_kind='ingested'` — so the fail-closed posture covers persisted
rows without a re-ingest and yields the same `additionalProperties`
error shape a freshly-ingested strict descriptor does. Typed/composite
ops already carry the clause; `response_schema` deliberately does not
(the JSONFlux reducer must tolerate vendor fields the spec
under-declares).

### Repairing pre-#3095 rows (#3102)

Both #3095 guards are ingest-time, so rows persisted by earlier ingests
keep their dangling-ref schemas after a deploy — the ops stay
undispatchable (live-hit: the governed content-library file-PULL on the
consumer's pre-fix vCenter ingest). A re-bundling migration is
impossible: the DB stores no spec document (`spec_provenance` records
only `uri` + `sha256`; probe-derived and URL-sourced specs live on the
network/appliance), so the component definitions the bundle needs are
not recoverable server-side. The shipped repair path is
**detect-and-flag + same-spec re-ingest**:

* **Detect** — migration `0076` adds
  `endpoint_descriptor.needs_reingest` (boolean, default false) and
  runs a one-time pass over every `source_kind='ingested'` row (any
  tenant scope), flagging those whose stored `parameter_schema` fails
  the same self-resolution walk `find_unresolvable_local_refs` models
  (the migration carries a frozen copy of the walk per the
  data-migration self-containment rule; a drift-guard test pins the
  copy against the live `refs` functions). `response_schema` is not
  scanned — it is neither bundled nor linted (see above), and its refs
  are inert at dispatch.
* **Surface** — the review payload carries the flag per op
  (`ConnectorReviewOp.needs_reingest`) plus a full-universe rollup
  (`ConnectorReviewPayload.needs_reingest_op_count`, counted like
  `total_op_count + ungrouped_op_count` so ungrouped ops are included).
  Dispatch keeps returning the structured `invalid_op_schema` error
  whose `extras.remediation` names the re-ingest remedy.
* **Repair** — re-ingesting the *same* spec under the *same* connector
  triple heals rows in place: the upsert's two existing-row branches
  (`_upsert.py`) overwrite `parameter_schema` with the freshly bundled
  document (the skip-re-embed branch included — a byte-identical spec
  hits it, and it still refreshes the schema) and clear
  `needs_reingest`, while leaving `is_enabled`, `group_id`, and the
  operator's `custom_*` / `llm_instructions` untouched. No re-review is
  needed; grouping is a zero-LLM-call no-op when every op is already
  assigned. There is deliberately **no** separate "repair" verb — the
  existing `meho connector ingest` / `POST /api/v1/connectors/ingest` /
  `meho_connector_ingest` surfaces are the repair path.

### Review report for stored deletes (#3827)

A corrected parser default or connector floor changes nothing for rows an
earlier ingest already stored; they keep their old `safety_level` and
`requires_approval` until the connector is ingested again (the
"Applying corrected floors to existing rows" rule above). A spec guard test
cannot show an operator which stored rows still run without approval. The
review payload therefore carries a report:

* `ConnectorReviewPayload.delete_ops_below_destructive` — one
  `ConnectorReviewDeleteOp` per stored `source_kind='ingested'` row that is
  delete-shaped (a `DELETE` verb, or a write the connector floor treats as
  a removal, such as the vCenter tag detach actions) and sits below
  `destructive`. Each row shows the stored `safety_level` /
  `requires_approval` next to the posture a fresh ingest of the same
  `(method, path)` would assign today — `default_safety_posture` (parser),
  then `apply_safety_floor` (connector floor + catalog overlay) — plus
  `needs_correction` and a plain-English `reason`.
* `ConnectorReviewPayload.delete_ops_needing_correction_count` — how many
  of those rows are weaker than the fresh-ingest posture.

`operations/ingest/delete_review.py` builds the report from
`load_ingested_writes_in_scope` (full descriptor universe, group or not).
`meho connector review` prints the count line and a WARNING table of the
rows that need correction, each with its `reason` under it; `--json` and
the MCP `meho_connector_review` tool carry the full list. The `reason`
says what to do: in most cases ingest the connector again, or correct
single rows with `edit-op`; for a row whose floor and mark give two
secret classes, make the two agree first.
`test_operations_ingest_review.py` seeds stored unsafe rows (the issue's
`caution` category delete, a `caution` detach, a `dangerous` delete without
approval) and checks the report and the count.

The four supported component buckets are: `#/components/schemas/*`,
`#/components/parameters/*` (vi-json.yaml's shared `moId`),
`#/components/responses/*` (the GitHub REST spec's 1.9k shared
response envelopes — `accepted`, `not_found`, `validation_failed`
etc), and `#/components/requestBodies/*` (parity bucket for future
vendor specs; not yet used in the v0.x catalogue). Each opts in via
a separate kwarg on `resolve_shallow_ref`; `parse_openapi` threads
all four dicts uniformly so the full pipeline never trips the
opt-out branch.

### Group text check on the review payload (#3671)

An LLM writes each group's `when_to_use` text at ingest. The operator
reads it before enabling the group. The review payload now checks that
text against the ops in the group, so the operator does not have to
trust it blindly.

Each `ConnectorReviewGroup` carries `advisory`
(`ConnectorReviewGroupAdvisory`):

* `distribution` (`GroupSafetyDistribution`) — counts of the **enabled**
  ops per `safety_level` (`safe` / `caution` / `dangerous` /
  `destructive`), how many of them need approval
  (`requires_approval_count`), and the enabled total
  (`enabled_op_count`). Disabled ops are not counted.
* `flags` — short, plain notes, at most five, without repeats:
  * the text makes a safety claim the ops break: "read-only" (or "no
    side effects", "does not modify") while an op is not `safe` or needs
    approval; "non-destructive" while an op is `destructive`;
  * an approval claim ("approval-required", "require(s) approval",
    "need(s) approval") or a level claim ("dangerous", "destructive")
    that the ops it is about break (#4971). Each sentence is checked on
    its own, and the subject of the sentence decides which ops it is
    about:
    * a sentence that names a read ("All read and write operations
      require approval.", "Reads and writes are dangerous."), or that has
      "all" or "every" and names no change ("All operations are
      approval-required.", "Every call is dangerous."), is about every op
      in the group. The approval claim is flagged while an op does not
      need approval. The level claim is flagged while an op is at another
      level, higher or lower;
    * any other sentence ("Write operations are approval-required.",
      "Every change requires approval.", "Delete operations are
      dangerous.") is about the changes: the ops that are not `safe`, or
      every op when all of them are `safe`. The approval claim is flagged
      while a change op does not need approval. The level claim is
      flagged while a change op is below the named level.

    So with one `safe` read without approval and one `caution` write
    that needs approval, "Every change requires approval." is true, and
    both "All operations are approval-required." and "All read and
    write operations require approval." are flagged. A change is named
    by a word such as "write", "change", "update", "create", "delete",
    "remove", "edit", "modify", or "mutate". A read is named by a word
    such as "read", "get", "list", "query", "fetch", "retrieve", "view",
    "inspect", or "search". A sentence that says one thing about reads
    and another about writes ("Reads run at once, writes need
    approval.") is checked against every op as a whole; two sentences
    say it better;
  * the text shares no word with the op ids and summaries.

A `staged` group has no enabled op until the operator enables it. Then
the flags check every op in the group (the ops enabling would turn on)
and each flag says so. The counts still cover enabled ops only.

`operations/ingest/group_truth.py` builds this from the ops the payload
already loaded, so it adds no database query. The check is a simple word
match, not a language parser.

This is advice only. It never blocks dispatch, ingest, or the move from
`staged` to `enabled`. Dispatch keeps using each op's own `safety_level`,
`requires_approval`, and policy. The group label and its text are never
part of that decision, and the agent-facing `list_operation_groups`
result does not carry these fields. `--json` on `meho connector review`,
`GET /api/v1/connectors/{id}/review`, and the MCP `meho_connector_review`
tool carry them.

**Re-ingest keeps operator edits.** A re-ingest of the same spec never
writes `custom_description`, `custom_notes`, `is_enabled`, the group's
`review_status`, or an edited `when_to_use` (the upsert's existing-row
branches in `_upsert.py` skip those fields, the grouping pass skips ops
that already have a group, and typed registration does not write its
`when_to_use` over an existing group row). A breaking change ships as a
new connector `version` with its own rows next to the old ones. The same
`(product, version, impl_id, op_id)` from a different spec raises
`OpIdCollision`. `test_operations_ingest_review.py` pins all of this
(`-k override_preserved_on_reingest`,
`-k breaking_change_new_version_identity`).

### Group text check at ingest (#4971)

Pass 1 sends the model only `op_id`, `summary`, and `tags` for each op.
It never sees a risk level, so it can write "Write operations are
approval-required." for a group whose writes run at once. An agent or an
operator who trusts that text expects a second person to check a change
that nobody checks.

So the grouping run checks each new text before it is stored:

1. The members of a group are known only after Pass 2. So the check runs
   in `_create_groups_and_assign` right after Pass 2, for every group
   this run created (full runs and extend runs).
2. `drop_unsupported_claims` in `group_truth.py` splits the text into
   sentences. It removes each sentence that makes a safety claim the
   group's ops break. It uses the same word match and the same claim
   subjects as the review advice above, with the real `safety_level` and
   `requires_approval` of the member ops. A true claim stays: a group
   whose every change needs approval may say "Every change requires
   approval.", even when it also holds reads that run at once. The same
   group may not say "All operations are approval-required.".
3. When no sentence is left, the group gets the plain text
   `Operations for <name>.` A group with no member ops keeps its text.
4. Each changed text logs `llm_grouping_unsupported_claims_dropped`.

Why remove sentences instead of asking the model to rewrite the text:
removing is the same on every run, adds no model call (so
`expected_llm_call_count` stays true), and cannot add a new wrong claim.
The cost is that a sentence with a broken claim is lost as a whole.

Groups that already exist are never checked or changed here, so a text
an operator edited with `meho connector edit-group` stays as it is.
`test_operations_ingest_group_text_check.py` pins this.

### T2 control flow

```text
register_ingested_specs        # register_ingested_operations = one spec
├─ _detect_op_id_collisions    # set scan; raise OpIdCollision (within-batch) before DB writes
├─ check_version_covered_by_registered_class    # G0.9-T9 (#741) pre-flight
│  ├─ all_connectors_v2()       # snapshot v2 registry
│  ├─ filter by (product, impl_id) # version label is the thing being checked
│  ├─ for each class: Version(label) in SpecifierSet(supported_version_range)?
│  ├─ no class for (product, impl_id) → log connector_ingest_orphaned_class, proceed
│  ├─ class(es) exist but none accepts label → raise UncoveredVersionLabel (→ HTTP 422)
│  └─ at least one accepts → return
├─ _register_in_session         # caller-owned or helper-owned session, every spec
│  ├─ upsert_one_operation      # per proto
│  │  ├─ build_embedding_text   # canonical text per typed-register parity
│  │  ├─ compute_embedding_text_hash
│  │  ├─ natural-key lookup     # (product, version, impl_id, op_id)
│  │  │                         # + partial tenant_id index match
│  │  ├─ cross-call collision   # existing row's spec:<src> tag != ctx.spec_source
│  │  │                         # → raise OpIdCollision (cross-call branch)
│  │  ├─ skip-re-embed path     # hash matches persisted row
│  │  ├─ re-embed path          # row exists, embedding text changed
│  │  └─ first-register path    # brand-new row, embedding computed
│  └─ clear_marks_of_changed_answers  # once, all specs, before the commit
└─ ensure_connector_class_registered  # after the commit (before it with a caller's session)
   ├─ all_connectors_v2()       # check v2 registry for (product, version, impl_id)
   ├─ type(cls_name, ...)       # synthesise GenericRestConnector subclass
   └─ register_connector_v2()   # G0.6-T2 entry point
```

The pre-flight runs **before** `ensure_connector_class_registered`
on purpose: the auto-shim's `supported_version_range` is derived
from the operator's own `version` label (via
`derive_supported_version_range`), so a post-shim check would
always pass vacuously. The dry-run path in `IngestionPipelineService`
runs the same `register_ingested_specs`, so an operator validating a
spec sees the 422 they would see on the real path.

The skip-re-embed path is the operationally critical branch on spec
re-ingest: an unchanged 3,000-op vCenter spec must not re-embed
3,000 operations. Hash comparison runs against the persisted row's
recomposed text (via `build_embedding_text`), so no `body_hash`
column is needed in v0.2 — the cost is one recompose-and-hash per
op, well under the ONNX inference budget.

The first ingest of a large spec embeds one text per operation (about
1,300 for vCenter). The embedding model runs in a worker thread, so the
event loop is free. But the ONNX runtime starts one thread per **host**
core by default, and it does not read the pod's CPU limit. With a limit
of one CPU on a large node, those threads use up the limit in a few
milliseconds of each scheduler period, and the kernel pauses the whole
process, the event loop too. `/healthz` and `/ready` then time out, on
and off, for minutes. So the model is built with one thread per CPU the
container may use (`retrieval/cpu_limit.py`, `embedding_thread_count`).
See `retrieval.md`.

`backend/scripts/ingest_health_benchmark.py` checks this. It runs the
real ingest pipeline (a dry run, then the store step with the real
embedding model) in a server process, and probes `/healthz`, `/ready`
and the job status from a second process with the chart's probe
timeouts. `--cpu-limit 1` runs the server in a `systemd-run` scope with
one CPU, like a pod with that limit; `--threads 32` forces the old thread
count to show the failure; `--spec` ingests a vendor file under its own
`info.version`. `tests/test_ingest_health_benchmark.py` pins
the harness; its two slow tests (`MEHO_RUN_SLOW_TESTS=1`) run the whole
benchmark with the real model, without a limit and under one CPU.

`OpIdCollision` fires from two distinct sites: the up-front within-
batch set scan (two ops in one call share `op_id`) and the per-row
cross-call check (this call's `spec_source` differs from the
persisted row's `spec:<src>` tag for the same natural key). Both
sites use the same exception type so callers can write one
`except OpIdCollision`; the cross-call site fills
`existing_spec_source` and `incoming_spec_source` so the operator-
facing message names both colliding specs. Same-`spec_source`
re-ingest of an unchanged spec stays on the skip-re-embed path —
the cross-call check only fires on a true `spec_source` mismatch.

### T3 control flow

```text
run_llm_grouping
├─ GroupingConfig.validate     # bounds check on min/max/batch_size
├─ load_unassigned_ops         # group_id IS NULL + scope match
│  └─ early return GroupingResult(...zeros...) if none
├─ _drive_two_pass_grouping
│  ├─ load_existing_groups + load_group_membership
│  ├─ candidates = groups with no typed member (composites allowed)
│  ├─ if no candidates → _create_groups_and_assign(all unassigned ops)
│  ├─ else
│  │  ├─ _project_persisted_groups(candidates)
│  │  └─ _assign_and_apply(unassigned ops, candidates)   # Pass 2
│  ├─ _extend_until_grouped        # extend rounds for leftovers, at most DEFAULT_MAX_EXTEND_ROUNDS (3)
│  └─ _summarise_groups            # per-group GroupSummary
│
│  _create_groups_and_assign:
│  ├─ render_propose_groups_prompt  # extend mode lists existing groups
│  ├─ llm_client.generate_json      # Pass 1 LLM call
│  ├─ parse_proposal_response       # GroupProposal schema validation
│  ├─ drop proposals with an existing key
│  ├─ _persist_proposed_groups      # session.add per row + flush
│  ├─ _assign_and_apply             # Pass 2
│  └─ _check_new_group_texts        # drop broken safety claims (#4971)
│
│  _assign_and_apply:
│  ├─ _assign_ops_in_batches        # one LLM call per `batch_size` ops
│  │  └─ parse_assignment_response  # filter unknown ops + coerce unknown keys
│  └─ _apply_assignments_to_rows    # mutate EndpointDescriptor.group_id
├─ _write_grouping_audit_row    # meho_connector_llm_grouping
└─ session.commit               # atomic: groups + assignments + audit
```

The two passes use distinct system prompts (`PROPOSE_GROUPS_SYSTEM_PROMPT`
/ `ASSIGN_OPS_SYSTEM_PROMPT`) so each pass's cacheable prefix on the
Anthropic Messages API stays stable across batches; per-call dynamism
lives in the user-prompt body rendered from the Jinja templates.

## Dependencies

* **PyYAML 6.0+** — already a transitive dep; we exercise
  `yaml.load(..., Loader=CSafeLoader | SafeLoader)`. The C loader is
  ~5-10× faster on multi-MB specs; the pure-Python fallback works
  identically on platforms without LibYAML.
* **httpx 0.27+** — fetch for `https://` URLs. The chassis already
  depends on httpx for Keycloak JWKS + connector adapters.
* **Pydantic v2** — `EndpointDescriptorProto` uses `ConfigDict(frozen=True)`.
* **Jinja2 3.1+** — renders the T3 prompt templates from `ingest/prompts/`.
  Used with `StrictUndefined` so any missing template variable raises
  immediately, and `autoescape` disabled because the rendered output
  goes to an LLM (not HTML).

* **openapi-spec-validator 0.9+** — provides the OpenAPI metaschema
  check (`_validate_openapi_structure`). Only the metaschema check runs;
  its extra semantic checks do not. The parser tolerates
  underspecified docs and relies on T4's review queue to surface
  ambiguities to a human before operations go live.

## Async ingest mode (G0.16-T1 / #1303; MCP carry G3.5-T2 / #1531)

`POST /api/v1/connectors/ingest` defaults to `async=true`: the route
fires the pipeline off the request thread via `asyncio.create_task`
and returns `202 Accepted` + a job handle:

```json
{
  "job_id": "0c4b7e8f-...",
  "status": "running",
  "poll_url": "/api/v1/connectors/ingest/jobs/0c4b7e8f-..."
}
```

Operators poll the handle for completion:

```text
GET /api/v1/connectors/ingest/jobs/{job_id}
→ 200 + IngestJobStatusResponse
```

The polling response carries the originating request descriptors,
lifecycle timestamps, and -- on completion -- one of:

* `status="succeeded"` + populated `ingestion` (+ optional `grouping`)
* `status="failed"` + `error_class` + capped `error` message
* `status="degraded"` + `error_class` (`ingested_not_dispatchable` or
  `grouping_failed_after_register`) + the counts that landed

`status="running"` leaves both clusters `None`. Clients branch on
`status` rather than checking presence.

**Which step runs now (#5786).** Every answer also carries `phase`
and `phase_started_at` (epoch seconds), so an operator can tell a slow
import from a stuck one. The steps, in order:

| `phase` | What runs |
|---|---|
| `parse` | Read each API file and check its version. A new job starts here, at `started_at`. |
| `register` | Parse each file and write its operations. |
| `grouping` | The language model sorts the operations into groups. On a large file this is the longest step. |

The pipeline reports each step when it starts
(`report_ingest_phase` in `operations/ingest/job_phase.py`).
`run_ingest_job` puts a reporter for its job in a context variable, so
the pipeline needs no job id, and the sync path (no job) reports to
nobody. A finished job keeps the step it ended in: a `failed` job
shows the step that failed. The other fields of a finished answer do
not change. `phase_started_at` is declared `format: double` in the
OpenAPI document, so the generated Go client keeps it as a 64-bit
float (a 32-bit float rounds an epoch time to about two minutes).

**Why async by default.** The OpenAPI ingest path is the escape
hatch per [api-shape-conventions.md §1](api-shape-conventions.md) --
operators reach for it when the curated daily-driver doesn't cover
what they need and they're willing to handle vendor-shape responses.
Real-world vendor specs are large: `vmware/9.0.0.0` is 7.55 MB / 1275
typed REST ops, and a synchronous ingest call blocks the event loop
for ~30 s in the register + LLM-grouping phases -- past the kubelet
liveness probe deadline (default 25 s). A consumer report caught
the pod restart in production; G0.16-T1 (#1303) replaced the
synchronous default with the 202 + job-handle shape so an operator
reaching for the escape hatch doesn't kill the pod.

**`dry_run=true` stays synchronous.** The dry run is the fast path:
it reads and writes the database in a session it rolls back, but it
computes no embedding and runs no LLM grouping. It
returns the legacy `IngestResponse` at 200 with `grouping=None`.

**`async=false` keeps the legacy blocking shape.** Small-spec
callers (CI tests with ≤ 100-op fixtures, ad-hoc shell scripts, the
v0.8.x clients that pre-date the async shape) opt into the
synchronous path by setting `async=false` in the request body. The
domain-error → HTTP-status mapping documented at the route
(`UpstreamNotSpecError` → 422, `VersionMismatchError` → 422,
`LlmClientUnavailable` → 503, etc.) is only available on this path;
the async path surfaces those failures via `error_class` on the
polling response instead. One deliberate exception: a foreign body
`tenant_id` is rejected with a synchronous 403 on **both** branches
(#2208) — the route runs the shared scope predicate
(`IngestionPipelineService.authorize_scope`) eagerly, before the
async branch creates its job row. Without the eager check the async
branch returned 202 + a `failed` job minted under the *foreign*
scope, which the caller's poll could never see (the job read gate
is tenant-scoped), making "authz denied" indistinguishable from
"pipeline crashed". The MCP tool has the same eager gate (#2214):
`_authorize_write_scope_or_invalid_params` in
`mcp/tools/connector_ingest.py` runs the same predicate before the
handler's inline/async branch split and maps the denial onto a
structured `-32602` carrying the identical message (before that,
the MCP sync path's `PermissionError` degraded to an opaque
`-32603 "internal error: PermissionError"` via the dispatcher's
generic catch-all, and the async path minted the unpollable
foreign-scoped job).

**Job storage is process-local.** The `IngestJobRegistry` keeps
in-memory rows in an `OrderedDict` behind an `asyncio.Lock`,
bounded at 256 terminal jobs (oldest evicted first; live jobs
exempt). A pod restart blows the registry away on purpose -- a job
whose pod died was never going to finish. Durable cross-restart
jobs are a v0.9 follow-up (the same migration that lands
operator-cancellable jobs).

**The Go CLI consumes the handle (G0.22-T4 / #1609).** `meho
connector ingest` (`cli/internal/cmd/connector/ingest.go`) treats
202 as a first-class success: by default it polls the job to a
terminal status every 2s and renders the same summary / `--json`
`IngestResponse` shape the sync 200 path renders, so script
consumers see one stable success document regardless of how the
backplane ran the pipeline; `--no-wait` exits 0 with the handle
instead. A failed job renders `error_class` + the capped `error`
as `unexpected_response` (exit 4); a 404 on the poll (pod restart /
eviction) tells the operator to check `meho connector list`
**before** re-running ingest. Pre-#1609 CLIs rendered the 202
itself as a fatal `unexpected_response`, which baited operators
into retrying and double-ingesting. `--dry-run` is unaffected
(always sync, see above), and `--no-wait --dry-run` is rejected
client-side.

**Re-attaching after `--no-wait` (#1621).** `meho connector
ingest-status <job-id> [--wait] [--json]`
(`cli/internal/cmd/connector/ingest_status.go`) closes the loop the
`--no-wait` exit deliberately left open: once an operator has
detached, or lost the waiting session, this verb re-reads the same
`GET /api/v1/connectors/ingest/jobs/{job_id}` route. Without `--wait`
it reads one snapshot -- a `running` job prints its identity +
lifecycle echo (job_id, status, the originating request descriptors,
`started_at`, and `phase: <step> (since <time>)`) and exits 0 (`--json` emits the raw
`IngestJobStatusResponse`); a terminal job renders exactly what the
waiting-ingest path renders. With `--wait` it re-attaches the same
2s poll loop until terminal. While the job runs, the shared poll loop
prints one `ingest job phase: <step> (since <time>)` line to stderr
each time the step changes (both verbs). Terminal rendering and the poll loop are
**shared** with `ingest` (the extracted `renderIngestTerminal` switch
+ `pollIngestJob`), not duplicated, so succeeded / failed / degraded /
undocumented-status / 401 / 403 / 404 all behave identically across
the two verbs. A non-UUID `<job-id>` fails fast client-side as
`unexpected_response`. The verb is the CLI twin of the MCP
`meho_connector_ingest_status` poll tool (#1531); the `--no-wait`
output and the poll-phase error guidance now name it instead of only
the raw poll URL.

**The MCP surface shares the offload (G3.5-T2 / #1531).** The
`meho_connector_ingest` admin MCP tool carries the same async shape:
`async=true` (with `dry_run=false`) creates a job in the **same**
`IngestJobRegistry` (via `get_job_registry()`), fires the pipeline off
the request with `asyncio.create_task`, and returns an `IngestJobHandle`
inside the agent's tool-call deadline; the agent polls
`meho_connector_ingest_status` (which reads the registry through the
same accessor) until the job is `succeeded`, `degraded` or `failed`. Because both
surfaces resolve the one process-wide registry, a job started over MCP
is poll-able over `GET /api/v1/connectors/ingest/jobs/{job_id}` and
vice versa. The MCP path defaults `async=false` (inline) so existing
small-spec / CI callers are unaffected; it is the agent-facing surface
that real vendor specs blocked past the tool-call timeout before this
carry. See the "T7 (admin MCP tools) at a glance" section above for
the per-tool wiring + the inline-vs-async error-surface split.

## LLM-client wiring

The grouping pass (T3, `run_llm_grouping` in
`operations/ingest/llm_groups.py`) needs an injected `LlmClient`
Protocol implementation. The chassis exposes the wire-up seam
(`set_llm_client_factory` in
[`api/v1/connectors_ingest.py`](../../backend/src/meho_backplane/api/v1/connectors_ingest.py))
and a fail-closed default (`default_llm_client_factory` in
[`operations/ingest/pipeline.py`](../../backend/src/meho_backplane/operations/ingest/pipeline.py)).
As of #1386, **FastAPI lifespan startup wires a production
`LlmClient`**: `build_anthropic_ingest_llm_client` (in
[`operations/ingest/anthropic_client.py`](../../backend/src/meho_backplane/operations/ingest/anthropic_client.py))
reuses `settings.anthropic_api_key` — the same key the agent runtime
reads — and the same `_split_model_id(settings.agent_default_model)`
prefix handling, talking to the Anthropic Messages API directly (the
one-shot `system + user -> raw JSON` shape the grouping pass wants,
rather than the pydantic-ai `Model` the agent loop uses).

Operationally this means non-dry-run ingest of an un-grouped
connector — whether via the CLI (`meho connector ingest --catalog
<product>/<version>`), the REST route
(`POST /api/v1/connectors/ingest`), or the admin MCP tool
(`meho_connector_ingest`) — **groups successfully on a deploy with
`ANTHROPIC_API_KEY` set**. All three surfaces read the same
lifespan-wired factory: the REST route via the
`get_llm_client_factory` dependency, the MCP tool by calling
`get_llm_client_factory()` directly (it does not pin the default), and
the CLI through the REST route. A deploy that configured **no key**
keeps the fail-closed posture: `build_anthropic_ingest_llm_client`
raises `LlmClientUnavailable`, which the route maps onto HTTP 503 and
the CLI / MCP surfaces render as their own operator-facing variant.
CI / unit tests inject a deterministic stub via
`IngestionPipelineService(..., llm_client_factory=...)` (or
`set_llm_client_factory(...)`) so the grouping pass stays hermetic.

**Out of scope (#1386).** The grouping pass talks to Anthropic
directly rather than routing through the G11.5 per-tenant model
resolver (Bedrock / vLLM / VCF PAIF, egress-aware). Ingest grouping is
a build-time operator action with no per-tenant tier or egress context
today, and the resolver returns pydantic-ai `Model`s shaped for the
agent tool-use loop, not the `generate_json` seam — so routing ingest
through it is a separate, larger change. A keyless air-gapped deploy
(agent runtime on an on-prem backend, no Anthropic key) therefore still
gets the 503 on `--catalog` grouping until that work lands.

## Connector deletion (G0.25-T2 #1700)

Some ingests leave junk behind: a spec that parses to zero operations
still registers its `GenericRestConnector` auto-shim after the commit,
so the catalog shows a permanent `state="registered"` stub with nothing
to dispatch. (A refused import registers no shim: the shim is
registered only after the commit.) The DELETE surface removes it:

* **REST** — `DELETE /api/v1/connectors/{connector_id}` → `204 No
  Content` (`409 connector_in_use` while something uses it). `tenant_admin` role. Always scoped to the calling
  operator's tenant (the #1699 contract: the route exposes no
  `tenant_id` parameter).
* **CLI** — `meho connector delete <connector_id> [--confirm] [--json]`
  (#4889) calls the REST route. It shares the flags, prompt and 204
  rendering of `enable` / `disable` (`cli/internal/cmd/connector/
  delete.go`, constructor only; the logic is in `enable.go`).
* **MCP** — `meho_connector_delete(connector_id, tenant_id=None)` →
  `{ok: true, deleted: {...}, warnings: [...]}`. `tenant_id` omitted
  targets the built-in / global scope (the only path that can remove
  `tenant_id IS NULL` rows), mirroring `meho_connector_ingest`. This
  needs `platform_admin`, because every tenant shares these rows. A
  tenant admin without it gets `builtin_connector_write_forbidden`.

All three delegate to `ReviewService.delete_connector`
(`operations/ingest/delete_connector.py` is the engine). Semantics:

* **Row removal, not a status flag.** The scoped
  `endpoint_descriptor` + `operation_group` rows are deleted in one
  transaction together with one `meho_connector_delete` audit row
  (group keys, op counts, enabled-op count, deregistration flag — the
  forensic trail). The task's original `review_status='deleted'`
  sketch would have required widening the
  `ck_operation_group_review_status` CHECK (an Alembic migration) and
  an "exclude deleted" filter on every reader; row removal needs
  neither, and the scoped-out undo path was already "re-ingest brings
  it back" (deviation recorded on #1700).
* **Auto-shims only, and only when nothing remains.** The v2-registry
  class is popped only when (a) it is a `GenericRestConnector`
  subclass and (b) no rows remain for the triple under *any* tenant
  scope after the delete (the registry is process-global; popping it
  while another tenant still has rows would break that tenant's
  dispatch). Hand-coded classes are never deregistered — they
  re-register at every boot, so the connector reverts to the truthful
  `state="registered"` listing row instead.
* **Zero-op stubs are registry-only deletes.** No rows anywhere + a
  matching auto-shim → pop + audit + 204. The registry match uses the
  parsed-natural-key round-trip; post-#1814 every connector (and its
  auto-shim) registers under the short, dispatch-canonical product, so
  the rows and the shim share one spelling (`sddc` rows ↔ `sddc` shim).
* **404 conflation.** Unknown id, cross-tenant probe, rows visible
  only under a scope the caller did not name, and repeat deletes all
  return the same 404 the other connector routes use.
* **A connector that is still used is not deleted (#5027).** Before
  any row goes, the delete looks for things that still use the
  connector. If it finds any, it deletes nothing, writes no audit row,
  and raises `ConnectorInUseError`. The things it looks for:
  * a **sensor** whose `connector_id` is the connector;
  * a **runbook template**, draft or published, with a step or a verify
    call whose `op_id` is one of the connector's operations
    (deprecated templates do not count);
  * a **hosted agent** whose `toolset.connectors` list names the
    connector, and an active or paused **schedule** that starts such
    an agent;
  * an **approval request** that waits, or that is approved and nobody
    has started it (`resumed_at IS NULL`). This is exactly the row that
    `claim_resume` in `operations/approval_queue.py` can claim
    and run. That claim has no time limit (the approval time limit
    expires waiting requests only), so an approved request that nobody
    ever started blocks the delete however old it is, until someone runs
    it;
  * an **operation run** that is queued (`pending`) or `running`.

  Which tenants count: for a tenant copy, that tenant. For the
  built-in copy, every tenant that has no copy of its own (a tenant's
  own rows replace the built-in ones completely, #3870). The search
  lives in `operations/ingest/connector_users.py`.

  The refusal lists each user: kind, id, name and operation. REST
  answers `409` with the detail `connector_in_use` (`connector_id`,
  `users[]`, `other_tenant_user_count`, `message`). MCP answers
  `-32602` with the same detail as `data`. The CLI prints one line per
  user. The console registry shows the list in its error panel. Users
  in another tenant are counted in `other_tenant_user_count` but not
  named, unless the caller is a platform admin. An old tenant copy
  under a former product name (#4889) skips the check, because nothing
  can call it. A zero-op stub skips it too: it has no rows to use.

  The check and the delete are one step. The delete takes a PostgreSQL
  advisory lock in exclusive mode as the first statement of its
  transaction (`db/connector_usage_lock.py`). The writers of sensors,
  runbook templates (create and edit), hosted agents (create and
  update) and schedules (create) take the same lock in shared mode as
  the first statement of their write. Shared locks do not wait for each
  other, so these writes only wait while a delete runs. A writer that
  was first is committed before the check, so the delete sees it and is
  refused. A sensor create that comes second reads the operation again
  after the lock and fails with `sensor_operation_not_found`, so no
  sensor is saved for a deleted connector. Approval requests and
  operation runs are made by the dispatch path, which does not take the
  lock; one made during a delete fails when it runs, because the
  operation is gone. On SQLite (tests) the lock does nothing.
  `tests/test_operations_ingest_delete_in_use.py` covers each kind;
  `tests/integration/test_connector_delete_in_use_pg.py` covers the two
  race orders on PostgreSQL.
* **Enabled ops warn, never block.** The delete completes; the
  advisory rides the MCP response body (`warnings[]`, the `edit_op`
  #1630 discipline), the `connector_delete_enabled_ops` log event,
  and the audit payload. The REST response stays a body-less 204.
* **Old tenant copy under a former product name (#4889).** When the
  tenant has rows for the id only under a former product (`vcf-logs`
  rows for `vrli-rest-9.0`), the tenant-scoped delete removes that
  copy. The built-in row is untouched; the audit payload's `product`
  says which copy went.
* **Re-ingest revives.** A later ingest of the same triple
  re-registers the shim (`connector_registered=True`) and re-lands
  rows from scratch.
* **Process-local deregistration.** The registry pop applies to the
  serving pod; sibling replicas keep the class until their next
  restart (no startup path re-registers bare ingest shims, so restarts
  converge every pod on the post-delete state). The DB rows are the
  durable truth and are gone everywhere immediately. The delete also
  removes the saved login type (`ingested_auth_profile`, #5016), so the
  start-up restore does not build a profiled class for a deleted
  connector. The audit payload's `auth_profile_deleted` says whether
  such a row went. A connector with no operation rows but a saved login
  type is deleted the same way (`registry_only=true`); only a connector
  with no rows, no saved login type and no bare shim answers 404.

## Known issues

* **`--catalog` ingest grouping requires `ANTHROPIC_API_KEY`.** The
  grouping pass reuses the agent runtime's Anthropic key (wired at
  lifespan startup, #1386 — see
  [LLM-client wiring](#llm-client-wiring) above). A deploy that set no
  key fails closed with 503 / `LlmClientUnavailable`. Air-gapped
  deploys that route the agent runtime to an on-prem backend (no
  Anthropic key) cannot group spec ingests until grouping is routed
  through the G11.5 resolver — tracked as the out-of-scope follow-up
  noted above.
* **Async-mode jobs don't survive pod restart.** The G0.16-T1
  `IngestJobRegistry` lives in process memory. A pod restart
  during a long-running ingest leaves the operator's client
  polling 404 on a job that won't resume. v0.9 follow-up: persist
  job rows in Postgres and resume on pod startup.
* **Parameter name + location collision.** When an op has two params
  with the same `name` in different `in` locations (e.g. `cluster` as
  path **and** as query), the flat object keeps one property. The path
  parameter always wins, so the path stays usable, and the twin is
  dropped without a log line. Two path parameters with the same key
  (`path` and `+path`) raise `InvalidSchemaError`.
* **Other-bucket `$ref` rejected.** `$ref:
  "#/components/headers/X"`, `$ref: "#/components/securitySchemes/X"`,
  `$ref: "#/components/links/X"`, `$ref:
  "#/components/callbacks/X"`, and `$ref: "#/components/examples/X"`
  raise `UnsupportedSpecError` when they appear in a parser-traversed
  slot. None of these buckets are used by a currently-targeted vendor
  spec in a parser-traversed position (most appear inside
  `responses.<code>.headers.<name>` or `content.<media>.examples`,
  which the parser doesn't walk); defer until a real spec needs them.
  G3.11-T7 #1241 landed the `#/components/responses/*` and
  `#/components/requestBodies/*` resolvers (unblocked the GitHub REST
  spec's live ingest); T11 #501 landed the
  `#/components/parameters/*` resolver — see
  `docs/architecture/spec-ingestion.md` §T1.
* **Cross-document `$ref` rejected.** External files
  (`other.yaml#/...`) raise `UnsupportedSpecError`. Same v0.2.next
  note.
* **Swagger 2.0 is converted by the CLI, not the backplane (#5028).**
  The backplane parser stays OpenAPI 3.x only (#1532, #2090). The CLI
  converts instead, on the operator's machine:
  - `meho connector ingest` reads a `file://` or `docs:` spec itself.
    When the file says `swagger: "2.0"`, the CLI converts it to
    OpenAPI 3.0 with the Go library `kin-openapi` (`openapi2conv`, MIT
    licence, pinned in `cli/go.mod`), prints a short summary (paths,
    operations, login schemes), and uploads only the converted JSON.
    Code: `cli/internal/cmd/connector/swagger2.go`.
  - The conversion fetches nothing. A `$ref` to another file or a URL
    is refused with the name and place of the reference, like the
    backplane's own cross-document `$ref` rule. A `$ref` key inside
    free data (`example`, `examples`, `default`, `enum`, or an `x-`
    extension) is data, not a reference, and is not checked. A
    property or response that is *named* `default` or `example` is
    still checked.
  - `--save-converted <file>` also writes the converted copy, so the
    operator can check it and keep it next to the original.
  - What changes in the conversion: `in: body` becomes `requestBody`,
    `in: formData` becomes a `multipart/form-data` or
    `application/x-www-form-urlencoded` body (a `file` field becomes
    `type: string, format: binary`), `definitions` become
    `components.schemas`, `securityDefinitions` become
    `components.securitySchemes`, and `host` + `basePath` + `schemes`
    become `servers`. A `description` written next to a `$ref` is
    dropped (OpenAPI 3.0 ignores it anyway). When the file declares no
    `consumes`, the body media type is `*/*`; the parser's media-type
    fallback still finds the schema. A root-level `produces` list is
    copied to every operation that has none, so the response media
    types stay as the file declared them (the library alone would
    fall back to `application/json`); an operation's own `produces`
    wins. A shared response (`#/responses/Name`) is built once with
    the root list; an operation whose `produces` differs gets its own
    copy of that response, so its media type is kept. A form body
    with a required field is a required `requestBody` (the library
    alone leaves the body optional). A shared body parameter
    (`#/parameters/Name` with `in: body`) is built once with the root
    `consumes` list; a path with an operation whose `consumes` differs
    gets its own copy, so the body media type is kept. A path that
    declares a body and has an operation with its own body also gets
    the copies, so the operation's body replaces the path's by name and
    place as Swagger 2.0 says (the library alone would count two bodies
    and refuse the file). A path item that is only a reference to
    another place in the same file (`$ref: "#/paths/~1widgets"`) is
    replaced by a copy of what it points to before the conversion; the
    library alone would write an empty path and drop its operations.
    When the referenced item is itself a reference, the whole chain is
    merged, so an operation declared on any link survives; the item
    nearer to the path wins a clash. A reference that points nowhere,
    or runs in a loop, is refused. An array query
    parameter with no `collectionFormat` keeps the Swagger 2.0 default,
    one comma-separated value (`ids=1,2`); the library alone would
    leave the OpenAPI 3 default, which repeats the name (`ids=1&ids=2`).
  - An `https://` spec is fetched by the backplane, which still rejects
    Swagger 2.0 with `UnsupportedSpecError`. Its message names the CLI
    path first (download the file, pass it as `file://`), then a local
    `swagger2openapi` run as the fallback. It names no hosted
    converter, because that would send the vendor's file to an outside
    service.
  The product-agnostic convert-then-ingest runbook lives at
  [`connector-ingestion.md` § "Product ships only Swagger 2.0"](../cross-repo/connector-ingestion.md#product-ships-only-swagger-20)
  (VCF Automation's vra-sdk-go fragments are the worked example);
  Harbor's ops are hand-written in MEHO, so Harbor needs no spec
  conversion (see [`harbor-onboarding.md`](../cross-repo/harbor-onboarding.md),
  "No spec ingest or curation needed"). `HarborConnector` still accepts
  ingested operations from a Harbor API file that an operator adds (see
  "Which connector class ingested operations run on" above).
* **`$ref` drill-down rejected.** Refs that walk into a component's
  sub-tree (`#/components/schemas/X/properties/y`,
  `#/components/parameters/X/schema`) raise `InvalidSchemaError`.
* **Non-crashing YAML 1.1 over-typings kept as-is.** The implicit
  `timestamp` resolver is normalised to text (#2272), but other YAML 1.1
  implicit resolutions in `example:` values — `on`/`off`/`yes`/`no` →
  bool, sexagesimal `1:30` → `90` — still resolve per YAML 1.1 because
  they stay JSON-serializable and so never break the descriptor INSERT.
  A silent-fidelity nit only; file separately if a real spec surfaces a
  wrong value.

## References

* Issue #401 — T1 task.
* Issue #403 — T2 task.
* Issue #404 — T3 task (LLM grouping).
* Issue #402 — T4 task (review-queue state machine).
* Issue #405 — T5 task (CLI verbs).
* Issue #406 — T6 task (REST routes; this module's HTTP surface).
* Issue #407 — T7 task (admin MCP tools).
* Issue #408 — T8 task (vSphere canary).
* Issue #409 — T9 task (this doc + the architecture / operator-runbook pair).
* Issue #740 — G0.9-T8 spec-vs-label cross-check + REST 422 envelope.
* Issue #741 — G0.9-T9 `UncoveredVersionLabel` pre-flight.
* Issue #777 — G0.9.1-T5 shared error-envelope builders + MCP `-32602`
  mapping for `VersionMismatchError` / `UncoveredVersionLabel`.
* Issue #1303 — G0.16-T1 async ingest mode (202 + job handle, in-memory
  `IngestJobRegistry`). The "Async ingest mode" section above is the
  authoritative shape; the issue body carries the consumer-side
  pod-restart repro.
* Initiative #389 — G0.7 spec-ingestion pipeline.
* Initiative #772 — G0.9.1 v0.3.2 dogfood hardening (the rollup that
  parents #777).
* Goal #221 — G0 foundational substrate.
* [docs/architecture/spec-ingestion.md](../architecture/spec-ingestion.md) —
  canonical architecture doc; companion to this codebase map.
* [docs/cross-repo/connector-ingestion.md](../cross-repo/connector-ingestion.md) —
  operator runbook for adding a new vendor surface end-to-end.
* `meho_backplane/db/models/operations.py::EndpointDescriptor` — the ORM target.
* `meho_backplane/operations/typed_register.py` — typed-connector
  parallel pathway; same body-hash skip-re-embed contract.
* `meho_backplane/connectors/registry.py` — v2 registry where T2
  auto-registers the `GenericRestConnector` shim.
* OpenAPI 3.0.3 spec: https://spec.openapis.org/oas/v3.0.3.html
* OpenAPI 3.1.1 spec: https://spec.openapis.org/oas/v3.1.1.html
