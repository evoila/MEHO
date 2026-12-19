# Operations substrate (G0.6)

> Read [CLAUDE.md](../../CLAUDE.md) first for the postulates that scope this substrate. This document covers the implementation that landed under [Initiative #388 G0.6](https://github.com/evoila/meho/issues/388).

How MEHO stores every operation an agent can dispatch as a database row, resolves the right connector implementation per target, and routes calls through one dispatcher that applies validation, policy, JSONFlux reduction, and audit. The dispatcher posts no broadcast event: the broadcast feed carries only agent announcements.

The substrate replaces the v0.2 transitional `_op_map`-per-connector shape documented in [connectors.md](connectors.md). Operations now live as rows in `endpoint_descriptor`; the dispatcher reads them at request time; the agent surface is a small fixed set of meta-tools (per [CLAUDE.md](../../CLAUDE.md) postulate 5) rather than one MCP tool per vendor verb.

## What this substrate does

One sentence: stores every operation an agent can dispatch as a database row, resolves the right connector implementation per target via a tie-break ladder, and routes calls through a single dispatcher that applies authn-bound operator context + JSON-Schema validation + policy gating + JSONFlux reduction + audit.

Three connector kinds share the substrate:

- **Generic (ingested)** — operations auto-derived from a vendor OpenAPI spec by G0.7 into `endpoint_descriptor` rows (`source_kind='ingested'`). Example: `harbor-rest-2.x`.
- **Typed** — operations hand-coded against a vendor SDK; registered into the same `endpoint_descriptor` table via [`register_typed_operation()`](../../backend/src/meho_backplane/operations/typed_register.py) at connector init (`source_kind='typed'`). Examples: `vault-1.x`, `k8s-1.x` (kubernetes_asyncio), `bind9-ssh-9.x`. The full list is the generated [connector reference](../../docs-site/reference/connectors.md); the VMware connectors ship in evoila's enterprise pack, not in this repository ([decision record](../decisions/2026-10-28-own-connectors-leave-the-public-tree.md)). The VMware names below are examples.
- **Composite** — hand-authored handlers that orchestrate other operations via the dispatcher's recursive sub-call (`source_kind='composite'`). Bounded recursion, audit-tree linkage; see [Composites + audit-tree linkage](#composites--audit-tree-linkage).

## The two tables

[Migration `0005_create_endpoint_descriptor`](../../backend/alembic/versions/0005_create_endpoint_descriptor.py) provisions both tables; [migration `0006_add_audit_log_parent_audit_id`](../../backend/alembic/versions/0006_add_audit_log_parent_audit_id.py) adds the audit-tree column the composite branch writes.

### `endpoint_descriptor`

One row per `(product, version, impl_id, op_id)` — covers every operation the dispatcher might route to, regardless of source kind. Source: [`db/models/operations.py::EndpointDescriptor`](../../backend/src/meho_backplane/db/models/operations.py).

| Column                | Type       | Notes                                                                                                                                |
|-----------------------|------------|--------------------------------------------------------------------------------------------------------------------------------------|
| `id`                  | UUID PK    |                                                                                                                                      |
| `tenant_id`           | UUID NULL  | `NULL` → built-in/global op. Non-null → tenant-curated. No FK by soft-FK discipline.                                                  |
| `product`             | Text       | Connector product slug — `"vmware"`, `"vault"`, `"k8s"`.                                                                              |
| `version`             | Text       | Connector version stripe — `"9.0"`, `"1.x"`. Empty string for v1-compat registrations.                                                |
| `impl_id`             | Text       | Implementation discriminator — `"vmware-rest"` vs `"vmware-pyvmomi"`. Empty string for v1-compat.                                     |
| `op_id`               | Text       | Connector-side natural key. Ingested: `"GET:/api/vcenter/cluster"`. Typed: `"vault.kv.read"`. Composite: `"vmware.composite.vm.create"`. |
| `source_kind`         | Text CHECK | `'ingested'` / `'typed'` / `'composite'`. Bounded by a DB CHECK constraint.                                                          |
| `method`, `path`      | Text NULL  | Populated for ingested rows only.                                                                                                    |
| `handler_ref`         | Text NULL  | Dotted Python path. Populated for typed + composite. Resolved at dispatch time via `importlib`.                                      |
| `summary`, `description` | Text NULL | Operator-facing prose. Feeds the embedding text + BM25 index.                                                                        |
| `group_id`            | UUID NULL  | `REFERENCES operation_group(id) ON DELETE SET NULL` — group-less descriptors stay dispatchable.                                       |
| `tags`                | JSON       | Short keyword tags. Part of the embedding text.                                                                                      |
| `parameter_schema`    | JSON       | JSON Schema 2020-12 (OpenAPI 3.1 compatible). Validated by the dispatcher before routing.                                            |
| `response_schema`     | JSON NULL  | Informational in v0.2; consumed by future reducers.                                                                                  |
| `llm_instructions`    | JSON NULL  | Per-op agent guidance (`"when_to_call"`, `"parameter_hints"`, `"output_format"`).                                                    |
| `safety_level`        | Text CHECK | `'safe'` / `'caution'` / `'dangerous'` / `'destructive'`. The policy gate consumes this.                                             |
| `requires_approval`   | Bool       | Forces `status='pending'` audit row + operator decision before dispatch. Orthogonal to `safety_level`.                               |
| `is_enabled`          | Bool       |                                                                                                                                      |
| `needs_reingest`      | Bool       | Set when an ingested row's `parameter_schema` does not resolve on its own; a same-spec re-ingest repairs it in place.               |
| `embedding`           | vector(384) | pgvector on PG, JSON-encoded Text on SQLite. Populated by the typed-op registrar; same dim as `documents.embedding` (G0.4).         |
| `custom_description`, `custom_notes` | Text NULL | Operator-authored overrides applied by G0.7 review without overwriting the upstream source-of-truth columns.               |
| `owner_package`       | Text NULL  | The connector package that wrote the row. When that package is not installed, discovery hides the row and dispatch refuses it with `connector_package_not_installed`. |
| `created_at`, `updated_at` | timestamptz | `updated_at` advanced on every upsert.                                                                                          |

**Indexes:**

- Two **partial unique indexes** on `(product, version, impl_id, op_id)` — one `WHERE tenant_id IS NULL`, one `WHERE tenant_id IS NOT NULL` including `tenant_id` in the key. SQL's `NULL != NULL` semantics make a single composite UNIQUE useless against duplicate built-in rows; the partial split is enforced by the same migration.
- `endpoint_descriptor_lookup_idx` — b-tree on `(product, version, impl_id, group_id, is_enabled)` — drives the dispatcher's lookup and `list_operation_groups` / `search_operations` paged queries.
- `endpoint_descriptor_bm25_idx` (PG only) — GIN over `to_tsvector('english', coalesce(summary, '') || ' ' || coalesce(description, ''))` — feeds the BM25 half of `search_operations`.
- `endpoint_descriptor_embedding_idx` (PG only) — IVFFlat over `embedding` with `vector_cosine_ops`, `lists=100`. The operation search does not use it (see below).

### `operation_group`

Named groupings within one connector implementation — `vmware-rest/9.0` → `vm-lifecycle` / `cluster` / `network`; `vault/1.x` → `kv` / `sys` / `auth`. Source: [`db/models/operations.py::OperationGroup`](../../backend/src/meho_backplane/db/models/operations.py).

Each row carries an LLM-summarised `when_to_use` blurb that `list_operation_groups` returns verbatim so the agent picks the right group before calling `search_operations` against it.

Key columns: `product`, `version`, `impl_id`, `group_key`, `name`, `when_to_use`, `review_status`. Review status is a DB-enforced enum: `'staged'` (freshly ingested, awaiting operator review), `'enabled'` (live for dispatch), `'disabled'` (hidden from retrieval). Typed registrations always land as `'enabled'` because the typed connector author already vouched for the group at code review time.

Same partial-unique-index pattern as `endpoint_descriptor`.

### Index strategy + retrieval algorithm reuse from G0.4

`search_operations` runs the same BM25 + cosine + Reciprocal Rank Fusion (RRF) algorithm [`retrieval/retriever.py`](../../backend/src/meho_backplane/retrieval/retriever.py) ships for the `documents` table. Both implementations are intentionally parallel — same RRF fusion math, same per-signal candidate-pull limit (`SEARCH_LIMIT_MAX = 50`), same `EmbeddingService` singleton — but the table schema is different so the SQL diverges. SQLite test fallback re-runs the candidate `SELECT` without the FTS / vector operators (ordered by `op_id` for determinism).

The meaning half is an exact search (#7642). Its candidates are the 50 operations of the searched connector (and group, when one is given) that are nearest to the question, or all of them when there are fewer. A row whose cosine score is not a number (an all-zero vector) is not a candidate. The query orders by `1 - distance DESC`, an expression, so PostgreSQL does not use the approximate IVFFlat index. That index reads 1 of its 100 lists by default, and the migration built it on an empty table. Through it, the search lost most of the nearest operations: on a test catalogue of 800 operations it found only a few of the 50 nearest. The exact search reads every row of one connector. It took about 1.5 ms for 1,600 rows and about 5 ms for 5,000 rows on PostgreSQL 16 with pgvector 0.6.2. `tests/integration/test_search_exact_meaning_pg.py` checks that the candidates equal an exact search.

### Tenant scoping rules

Every read query unions two row sets:

- Built-in / global rows (`tenant_id IS NULL`) — visible to every operator.
- Tenant-curated rows (`tenant_id == operator.tenant_id`) — visible only to that tenant's operators.

The dispatcher's [`lookup_descriptor`](../../backend/src/meho_backplane/operations/_lookup.py), [`list_operation_groups`](../../backend/src/meho_backplane/operations/meta_tools.py), and [`search_operations`](../../backend/src/meho_backplane/operations/meta_tools.py) all apply this filter shape. Cross-tenant reads collapse to "not found" (no existence-oracle).

## The connector registry v2

[`connectors/registry.py`](../../backend/src/meho_backplane/connectors/registry.py) keys connector classes on the three-tuple `(product, version, impl_id)` so multiple implementations per product can coexist (planned: `vmware-pyvmomi-7.0` and `vmware-rest-9.0`).

### Public surface

```python
register_connector_v2(
    product="vmware",
    version="9.0",
    impl_id="vmware-rest",
    cls=VmwareRestConnector,
)

list_connector_impls()   # → sorted [(product, version, impl_id), ...]
all_connectors_v2()      # → {(product, version, impl_id): cls, ...} snapshot
```

Keyword-only — three positional strings would invite ordering bugs. Duplicate keys raise `RuntimeError` at module-import time (deploy failure, never request-time confusion).

### Two registry layers

The pre-G0.6 single-key `dict[product, type[Connector]]` lives on as the **v1 layer** for `get_connector(product)` callers — the Kubernetes resolver tests, the `/api/v1/health` Vault federation probe shape, and a few startup checks. The chassis dispatch route it originally backed (`POST /api/v1/connectors/{product}/{op_id}`) was deprecated and removed by T11 (#412); v2-aware code resolves through the new layer.

The shipped v1 entry point `register_connector(product, cls)` dual-writes to **both** tables — v2 gets `(product, "", "")`. Existing v1 registrations participate in v2 resolution without code change. The `KubernetesConnector` still calls `register_connector("k8s", …)` for backward compatibility with the `get_connector("k8s")` callers above; the `VaultConnector` does **not** (its `(version="1.x", impl_id="vault")` v2 entry would race the v1 entry through the resolver tie-break ladder).

### `resolve_connector(target)` — the tie-break ladder

[`connectors/resolver.py`](../../backend/src/meho_backplane/connectors/resolver.py) walks the v2 table to pick the right class for a given target. Inputs: `target.product` (required), `target.fingerprint.version` (optional), `target.preferred_impl_id` (optional operator override).

The full ladder is documented in [connector-resolution.md](connector-resolution.md) with three worked examples; the short version:

0. **Versioned beats wildcard, and hand-coded beats profiled beats auto-shim.** A wildcard row `(product, "", "")` drops out when a versioned row also matches; then only the highest connector tier stays.
1. **Most-specific-version-match wins.** Bounded ranges (`>=X,<Y`) beat half-bounded (`>=X`) beat `None` (no range advertised).
2. **Operator/tenant preference.** When step 1 leaves ≥ 2 candidates and `target.preferred_impl_id` is set, the matching `impl_id` wins.
3. **Class `priority` attribute.** `Connector.priority: int = 0` — higher wins. Use this when two impls share a range and no operator override exists.

After all the steps, ≥ 2 candidates remaining → `AmbiguousConnectorResolution` (a `LookupError` subclass) with a sorted candidate list. Zero candidates → `NoMatchingConnector` (also a `LookupError`).

## The Connector ABC (G0.6 metadata)

[`connectors/base.py`](../../backend/src/meho_backplane/connectors/base.py) — the ABC every connector implementation inherits — grew four class attributes in T3 (#394):

```python
class Connector(ABC):
    product: str = ""                              # G0.2 — product slug.
    version: str = ""                              # G0.6-T3 — version stripe ("9.0", "1.x").
    impl_id: str = ""                              # G0.6-T3 — implementation discriminator.
    supported_version_range: str | None = None     # G0.6-T3 — PEP 440 spec or None.
    composite_supported_version_range: str | None = None  # target versions its composites work on.
    accepts_ingested_operations: bool = False      # may ingested ops run on this class?
    priority: int = 0                              # G0.6-T3 — tie-break tiebreaker.
```

Class-level (not instance-level): the resolver consults them on the class itself before the registry creates any instance. PEP 440 specifier grammar via `packaging.specifiers.SpecifierSet` backs the range comparison.

The role of `execute()` post-G0.6 — the original ABC method `Connector.execute(target, op_id, params) -> OperationResult` shipped in G0.2: the base class default **refuses** a direct call. The dispatcher never calls `execute()`; its typed branch (`dispatch_typed` in [`_branches.py`](../../backend/src/meho_backplane/operations/_branches.py)) calls the handler that `handler_ref` names. A new connector does not write `execute()`. `VaultConnector.execute()` and `KubernetesConnector.execute()` keep a thin shim for operator-less callers such as the Vault readiness probe. The original chassis route at `/api/v1/connectors/{product}/{op_id}` was deprecated and removed by T11 (#412); `POST /api/v1/operations/call` is the canonical dispatch surface.

## Operation registration paths

Three source-kinds, three registration paths, one `endpoint_descriptor` table.

### Typed connectors — `register_typed_op_registrar` + lifespan-driven runner

The canonical pattern, established by the Vault refactor (#390) and matched by Kubernetes (#391):

```python
# connectors/vault/__init__.py

from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.connectors.vault.connector import VaultConnector
from meho_backplane.connectors.vault.ops import register_vault_typed_operations
from meho_backplane.operations.typed_register import register_typed_op_registrar

register_connector_v2(
    product="vault",
    version="1.x",
    impl_id="vault",
    cls=VaultConnector,
)

# Queue the typed-op upsert onto the lifespan-driven registrar list.
register_typed_op_registrar(register_vault_typed_operations)
```

Two phases:

- **Synchronous (import time)** — `register_connector_v2(...)` lands the registry entry; `register_typed_op_registrar(...)` appends an `async def register_xxx_typed_operations` callable to a module-level list on `meho_backplane.operations.typed_register`.
- **Asynchronous (lifespan startup)** — the FastAPI `lifespan` hook calls [`_eager_import_connectors()`](../../backend/src/meho_backplane/connectors/registry.py) (so every subpackage self-registers) and then [`run_typed_op_registrars()`](../../backend/src/meho_backplane/operations/typed_register.py) (which iterates the registrar list sequentially, inside one database transaction; the lifespan holds that transaction open through `operation_catalog_write()` while it starts the background loops, and commits only when every registrar, the sweeps after them and every loop start passed — a failed start changes no row, #5019). Each registrar invokes [`register_typed_operation(...)`](../../backend/src/meho_backplane/operations/typed_register.py) for every op it ships — once per `(product, version, impl_id, op_id)` natural key.

The two-phase shape lets every `__init__.py` stay sync while the typed-op upserts await on the DB and the embedding pipeline.

`register_typed_operation()` is idempotent across restarts: it composes the embedding text from `summary + description + custom_description + tags`, SHA-256s it, and **skips re-embed** when the persisted row's text hash matches. A connector with 50 typed ops avoids 50 ONNX inferences on every pod restart when descriptions are unchanged.

**Forbidden handler shapes:** closures, lambdas, `functools.partial` wrappers, and non-coroutine functions are rejected at registration time with `HandlerRefError` — the dispatcher resolves `handler_ref` at dispatch time via `importlib.import_module` + chained `getattr`, which can only round-trip module-level functions and bound methods.

### Generic (ingested) connectors — G0.7 spec ingestion

G0.7 (#389, separate Initiative) populates `endpoint_descriptor` rows directly from an OpenAPI 3.0/3.1 spec. `source_kind='ingested'`; `method` + `path` populated; `handler_ref` NULL (the dispatcher's ingested branch uses the connector's HTTP transport, not a dotted handler). The G0.7 review queue gates ingested rows behind `review_status='staged'` until an operator approves them; the dispatcher only routes to `'enabled'` ops.

Architecture details for G0.7 are in [spec-ingestion.md](spec-ingestion.md).

### Composites — `register_typed_operation` with `source_kind='composite'`

Composite handlers are registered the same way as typed ops but with `source_kind='composite'`. The handler signature differs (it receives a `dispatch_child` callable — see [Composites + audit-tree linkage](#composites--audit-tree-linkage)); the registration shape is otherwise identical.

## The dispatcher

[`operations/dispatcher.py::dispatch`](../../backend/src/meho_backplane/operations/dispatcher.py) is the single entry point every operation flows through — every `call_operation` meta-tool, every CLI alias verb, every composite-handler-internal sub-call.

### Pipeline

```mermaid
flowchart TD
    A[dispatch&#40;operator, connector_id, op_id, target, params&#41;] --> B[1. parse connector_id]
    B --> C[2. lookup_descriptor]
    C -->|miss| Z1[result_unknown_op]
    C -->|hit| D[3. validate_params]
    D -->|invalid| Z2[result_invalid_params]
    D -->|valid| D2["3a. audit_row_problem&#10;(audit row can be stored?)"]
    D2 -->|cannot be stored| Z2a["result_audit_row_invalid&#10;(nothing sent)"]
    D2 -->|ok| E[4. policy_gate]
    E -->|denied| Z3["result_denied&#10;+ audit_safe"]
    E -->|allowed| F["5. resolve_connector_or_label"]
    F -->|no match| Z4[result_no_connector]
    F -->|ambiguous| Z4a[result_ambiguous_connector]
    F -->|cls| G["6. branch on source_kind&#10;ingested / typed / composite"]
    G --> H["7. reduce&#10;(JSONFlux)"]
    H -->|reducer raises| Z5["ok, delivery=unavailable&#10;+ audit_safe"]
    H -->|raw, handle| I["8. audit_safe&#10;(write row)"]
    I -->|row committed| J[9. return OperationResult]
    I -->|audit commit fails| Z8["audit_commit_failed&#10;(outcome uncertain, retry=false)"]
    G -->|handler raises| Z6["connector_error&#10;+ audit_safe"]
    G -->|handler raises NotImplementedError| Z6a["connector_unsupported&#10;+ audit_safe"]
    G -->|ImportError / TypeError| Z7["handler_unreachable&#10;+ audit_safe"]
```

The eight phases (steps 2–9) map directly to function calls in the dispatcher module:

1. **Parse `connector_id`** → `(product, version, impl_id)` via [`_lookup.parse_connector_id`](../../backend/src/meho_backplane/operations/_lookup.py). Convention: `connector_id` is `"<impl_id>-<version>"` (e.g. `"vmware-rest-9.0"`, `"vault-1.x"`, `"k8s-1.x"`); the parser splits on the last hyphen-major-version pattern. For single-impl connectors (Vault, K8s) the convention is `impl_id == product` so the form collapses to `"<product>-<version>"`; multi-impl connectors (vmware-rest) keep the discriminator in `impl_id`.
2. **Look up `EndpointDescriptor`** by the natural key `(tenant_id, product, version, impl_id, op_id)` with the tenant union (`tenant_id IS NULL OR tenant_id == operator.tenant_id`). Miss → structured `unknown_op` error with `known_op_count` in `extras` so the agent's "did you mean" path has a signal.
3. **Validate `params`** against `descriptor.parameter_schema` via `jsonschema.Draft202012Validator`. Invalid → structured `invalid_params` error carrying every validator path that failed.
   - **Check the audit row (before any rate limit, policy gate or call).** MEHO builds what the audit row already knows (caller, tenant, operation, ticket id, session and client fields, parameter hash) and checks it against the rules of the `audit_log` table: every text can be encoded, holds no NUL character, every indexed text fits its index, and no payload number is NaN or Infinity. If the check itself fails, the call is refused too. A row that can never be stored is refused with `audit_row_invalid` (names the field, not the value). Nothing is sent to the target and no approval request is made. The check is [`audit_row_precheck.audit_row_problem`](../../backend/src/meho_backplane/operations/audit_row_precheck.py), values only, no database round trip. Every path (direct, a step of a multi-step operation, a call resumed after approval, runbook, scheduler, agent) goes through it, because they all enter `dispatch`.
4. **Policy gate.** Allows the call, refuses it (`denied`), or makes it wait for a person to approve it (`awaiting_approval`, with a durable `ApprovalRequest` row); `requires_approval=True` leads to the wait. The gate writes an audit row before returning (so a refusal or a wait is visible in `audit_log` even though the op never executed).
5. **Resolve the connector class** via [`resolve_connector_or_label(target)`](../../backend/src/meho_backplane/connectors/resolver.py) — the shared wrapper around `resolve_connector(target)` — and instantiate it (cached at module level via [`_handler_resolve.get_or_create_connector_instance`](../../backend/src/meho_backplane/operations/_handler_resolve.py)). The helper translates resolver exceptions to labels: `NoMatchingConnector` → `no_connector` (structured error, message in `extras.exception_message`); `AmbiguousConnectorResolution` → `ambiguous_connector` (G0.14-T1 #1142 — message naming the candidates + the remediation step rides in `extras.exception_message`). Both source-kind branches (ingested AND typed/composite-with-target) share this helper; the `/api/v1/targets/{name}/probe` route consults the same helper so dispatch and probe agree on yes/no/ambiguous. A typed/composite op with `target=None` skips the resolver: a connector-bound (self-first) handler yields the `target_required` label (G0.20-T6 #1506 — keyed on handler shape, not just source-kind), while a module-level handler dispatches with `connector_instance=None`.
6. **Branch on `descriptor.source_kind`** — see [`operations/_branches.py`](../../backend/src/meho_backplane/operations/_branches.py).
7. **JSONFlux-wrap the response via the `Reducer`.** The default is [`JsonFluxReducer`](jsonflux.md) (G0.6.1, #750), which materializes large set-shaped responses as a `ResultHandle` and passes small ones through; the call is **wrapped in `try/except`** so a reducer exception after a completed handler lands as `status='ok'` with `delivery='unavailable'` and `extras.retry=false` (#3636; the audit row is still written).
8. **Write the audit row** via [`_audit.audit_safe`](../../backend/src/meho_backplane/operations/_audit.py). No broadcast event is posted. Audit-row failure on the success path **fails closed** for every op, read or write: the durable DISPATCH row is a hard precondition of a successful return (CLAUDE.md postulate 7 / v0.1-spec §6). The handler already ran, so the caller gets `audit_commit_failed` (`status='error'`, `extras.execution_outcome='uncertain'`, `extras.retry=false`, no `audit_id`), not `status='ok'` and not `connector_error` — the connector call itself worked. A completed handler whose reducer fails, with a committed row, stays `status='ok'` with `delivery='unavailable'` and `extras.retry=false`.
9. **Return the `OperationResult`.**

### Error contract — "always return, never raise"

The dispatcher never raises; it always returns an `OperationResult`. Every error-shaped exit carries a structured `error` string of the form `"<code>: <human-readable>"` so callers can both string-match (`error.startswith("unknown_op:")`) and parse the suffix for display. Detail payloads land in `extras`. Codes:

| Code                    | When                                                                                  |
|-------------------------|---------------------------------------------------------------------------------------|
| `unknown_op`            | Natural key didn't resolve a descriptor.                                              |
| `connector_package_not_installed` | The op's row was written by a connector package that is not installed in this MEHO. The row is hidden, not deleted. `extras.package` names the package. See [connector packages](../codebase/connector-packages.md). |
| `connector_code_not_installed` | The code of the op's connector is not in this MEHO: its rows have no package name, no handler imports and no connector class resolves. The rows are hidden, not deleted. `extras.connector_id` names the connector. See [connector packages](../codebase/connector-packages.md), "Rows with no package name". |
| `invalid_params`        | `params` failed JSON Schema validation.                                               |
| `unqualified_target_version` | The target's version does not fit the operation. Two checks give it, both before the params check and the policy gate, each with one audit row: an ingested op whose catalog checks the target (`enforces_catalog_target_compatibility`), and a composite op whose connector states `composite_supported_version_range` (see [Target version of a composite](#target-version-of-a-composite)). `extras` has `reason`, `target_product` and `target_version`. `preview_operation` gives the same answer without an audit row. |
| `ingested_ops_not_accepted` | An ingested op whose target resolves to a connector class with `accepts_ingested_operations = False` (the default for a hand-written class). Refused before the call waits for approval and again when an approved call runs, with one `denied` audit row; `preview_operation` gives the same answer. See [spec-ingestion.md](../codebase/spec-ingestion.md), "Which connector class ingested operations run on". |
| `imported_under_another_name` | An ingested op whose product and connector name are not one of the names its connector class registers, in the view of the target's tenant. The name check passes for every version label of the own name; the version label is checked by the class's version range, as before. Refused at the same places as `ingested_ops_not_accepted`, with one `denied` audit row; `preview_operation` gives the same answer. The message names the import name and the names the connector registers. See [spec-ingestion.md](../codebase/spec-ingestion.md), "Which connector class ingested operations run on". |
| `target_connector_mismatch` | A typed or composite op whose handler is a method of a connector class, called on a target whose connector does not have that method (for example a linux op on an rke2 target). `dispatch` refuses it right after the target check, before the catalog guard, the params check, the policy gate and any wait for approval, with one `policy_decision` audit row. The message names the kind of the target and the kind of the op. `extras` has `target_product`, `operation_product`, `target_connector_id` and `operation_connector_id`. `preview_operation` gives the same answer in the same place, without an audit row. A module-level handler is never refused. The `still unbound` error of `dispatch_typed` stays only for a fault inside MEHO. #5948. |
| `no_connector`          | Resolver couldn't pick a connector for the target. `extras.exception_message` carries the resolver's diagnostic text (G0.14-T1 #1142). |
| `ambiguous_connector`   | Resolver matched two or more connectors and the tie-break ladder couldn't pick. `extras.exception_message` carries the candidate list + remediation step ("set `target.preferred_impl_id` to one of them"). G0.14-T1 (#1142). |
| `target_required`       | An op that needs a target was invoked with `target=None`: every ingested op, and a typed/composite op whose handler is a connector-bound (self-first) method. The instance is reached *through* the target, so a `None` target is an omitted-argument usage error. `dispatch` checks it right after the descriptor lookup, before the catalog guard and the policy gate, so the call never waits for approval; `preview_dispatch` gives the same answer. The message is `target_required: this operation needs a target; call list_targets and pass a target name`. A module-level handler (no `self`) needs no target and dispatches unchanged. A target that exists but has no product still gets `no_connector`. G0.20-T6 (#1506), #4139. |
| `handler_unreachable`   | `importlib` couldn't resolve `handler_ref`, or the resolved symbol is not callable.   |
| `denied`                | Policy gate denied the call.                                                          |
| `awaiting_approval`     | Policy gate issued a `needs_approval` verdict; a durable `ApprovalRequest` row was created. `extras.approval_request_id` carries the UUID. |
| `connector_unsupported` | Connector / handler raised `NotImplementedError` — the deliberate "this connector doesn't do that" signal (an unsupported `target.auth_model`; an unreplaced ingest auto-shim). The raise-site message is promoted verbatim into the `error` string and `extras.detail`; `extras.cause` distinguishes `unsupported_feature` (fix the target config) from `unreplaced_auto_shim` (register the per-product subclass). G0.23-T1 (#1627). |
| `audit_row_invalid`     | The audit row of the call can never be stored (for example a NUL character in the ticket id, or a caller id too long for its index), so the call was refused before it was sent. `extras.field` names the value, `extras.execution_outcome='not_started'`. Nothing reached the target and no approval request was made. Fix the value and call again. |
| `audit_commit_failed`   | The handler finished, but its DISPATCH audit row did not commit. `extras.execution_outcome='uncertain'`, `extras.retry=false`, no `audit_id`. Do not run the op again; check the target's state. |
| `connector_error`       | Connector / handler raised any other exception; redaction raised any exception (the `connector_unsupported` classification applies only to the source-kind branch where connector code runs). Exception class + (length-capped) message in `extras`. |

Why always-return: two distinct surfaces consume `dispatch()`. HTTP routes via FastAPI — a raised exception turns into a 500 via the chassis handler, useful for genuine programming bugs (deleted module) but not for user-input errors. MCP tool handlers + CLI verbs + recursive composite calls — the caller wants a structured result it can render; a raised exception across the MCP JSON-RPC boundary turns into a generic 500 with no diagnostic surface. Returning a structured `OperationResult` for every operator-visible failure mode keeps the contract uniform across the three call sites.

### `OperationResult` shape

[`connectors/schemas.py::OperationResult`](../../backend/src/meho_backplane/connectors/schemas.py) — frozen Pydantic model with `MappingProxyType`-wrapped `extras`:

```python
class OperationResult(BaseModel):
    model_config = ConfigDict(frozen=True)
    status: str                              # "ok" | "pending" | "error" | "denied"
    op_id: str
    result: dict[str, Any] | list[Any] | None = None
    error: str | None = None
    duration_ms: float
    handle: ResultHandle | None = None       # Set by JsonFluxReducer for large set-shaped payloads; None otherwise
    audit_id: UUID | None = None             # set only after the dispatch audit row commits
    delivery: Literal["complete", "partial", "unavailable"] | None = None
    extras: Mapping[str, Any] = ...          # frozen via @model_validator(mode="after")
```

Treat `result + handle` as a tagged union: `result` carries either the raw payload (no reduction) or the reduced summary (reduction happened); `handle is not None` signals the **full** payload is addressable via the reducer's backing store. The default `JsonFluxReducer` leaves `handle=None` for small / scalar payloads and sets it for set-shaped payloads over threshold.

### Path-parameter substitution for ingested ops

[`_branches.py::_substitute_path`](../../backend/src/meho_backplane/operations/_branches.py) handles OpenAPI path-templating. `parameter_schema` properties carry an `x-meho-param-loc` extension (set by G0.7's ingester) — one of `"path"` / `"query"` / `"header"` / `"body"` (default `"query"`). The dispatcher splits incoming `params` into four buckets, substitutes the placeholders in `descriptor.path`, and routes idempotent verbs (GET / HEAD / OPTIONS) through `HttpConnector._request_json` (with retry) and non-idempotent verbs through `HttpConnector._post_json` (no retry).

Substitution honours the RFC6570 expression operator so the encoding matches the spec author's intent:

- **Simple expansion** `{var}` (RFC6570 §3.2.2) — the value is `urllib.parse.quote(safe="")`-encoded, so a reserved char like `/` becomes `%2F` (OpenAPI's default `style: simple` path parameter: a value cannot leak a path separator).
- **Reserved expansion** `{+var}` / `{#var}` (RFC6570 §3.2.3) — the value is quoted with the reserved/gen-delim safe set (`:/?#[]@!$&'()*+,;=`), so structural chars pass through literal. This is the form a template carrying a *sub-path* expression uses, e.g. vRLI's `/api/v2/events/{+constraints}` where the constraint is itself a slash-delimited chain (`text/CONTAINS error/...`); simple expansion would `%2F`-mangle it and the appliance 400s.

In both forms a genuinely-unsafe char (space, control chars) is still percent-encoded — only the reserved structural chars differ. The lookup keys on the bare variable name (operator stripped), so `{+constraints}` resolves the param named `constraints`.

### Audit contextvar binding pattern

Two contextvars participate in audit-row composition:

- `parent_audit_id_var` (in [`_audit.py`](../../backend/src/meho_backplane/operations/_audit.py)) — set by the composite branch (see below) so the child dispatch's audit row links back to its parent via the `audit_log.parent_audit_id` column (migration `0006`).
- `audit_target_id` (a structlog `contextvars` key, bound by [`meta_tools.py::call_operation`](../../backend/src/meho_backplane/operations/meta_tools.py)) — surfaces the resolved target's UUID to the chassis `AuditMiddleware` for non-dispatcher write paths. The dispatcher's own audit row takes the id from the resolved target (`_resolve_target_id` in `_audit.py`), not via this contextvar (`audit_log.target_id` is a real column added by [#351 G0.3-T1](https://github.com/evoila/meho/issues/351)).

## Composites + audit-tree linkage

[`operations/composite.py`](../../backend/src/meho_backplane/operations/composite.py) ships the runtime contract composite handlers receive when the dispatcher's `composite` branch fires.

### `DispatchChild` Protocol

```python
class DispatchChild(Protocol):
    async def __call__(
        self,
        *,
        connector_id: str,
        op_id: str,
        params: dict[str, Any],
        target: Any = ...,
    ) -> OperationResult: ...
```

Composite handlers receive `dispatch_child: DispatchChild` (NOT raw `dispatch`). Building the callable closes over the parent's `operator` / `target` / `audit_id` so the handler reads as plain business logic:

```python
async def vmware_vm_create_composite(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    dispatch_child: DispatchChild,
) -> dict[str, Any]:
    folder = await dispatch_child(
        connector_id="vmware-rest-9.0",
        op_id="GET:/api/vcenter/folder",
        params={"filter.names": [params["folder_name"]]},
    )
    ...
```

Spelling the contract as a `typing.Protocol` rather than a raw `Callable` alias gives mypy + Pyright the keyword-argument shape (`connector_id` / `op_id` / `params` / `target`) so handler call sites are structurally type-checked. The Protocol → factory split also keeps the import graph one-directional (composite handlers depend on the contract; the dispatcher depends on the handlers).

### Direct-session sub-calls (`connector` seam, #2251)

`dispatch_child` is not the only sub-call capability. A composite handler can instead (or additionally) declare a `connector` parameter; `dispatch_composite` then forwards the connector instance the dispatcher already resolved for the composite's `target` (via `_resolve_connector_instance`). A handler that opts in issues sub-calls through the connector's own session (`connector._get_json` / `connector._post_json` + `connector.mount_op_path`) with **no** `endpoint_descriptor` lookup — the "two-world" posture (Goal #2247) that keeps a code-shipped op's dispatch path off a mutable catalog row.

Both seams are forwarded **only when the handler declares the matching parameter**, so the `dispatch_child`-only handlers above are unchanged, and the registration guard (`validate_composite_handler_signature`) accepts a handler declaring either or both. Taking the direct path deliberately drops the per-sub-op audit row, param validation, recursion bound, and policy check that `dispatch_child` provides; those trade-offs — and why per-sub-op policy stays load-bearing for *write* composites — are documented on the "Why `dispatch_child` not direct httpx" note in `connectors/vmware_rest/composites/_read.py`. The vmware-rest write composites use the direct seam (for example `vmware.composite.vm.destroy`, through `_write_sub_op` in `connectors/vmware_rest/composites/_write.py`); the migrations of Initiatives #2248 and #2249 are done. These VMware files ship in evoila's enterprise pack, not in this repository.

### Preserving write-composite policy on the direct path (`enforce_subop_policy`, #2254)

The direct seam drops property 3 of `dispatch_child` — the per-sub-op policy-gate + approval-queue check. For a **read** composite that is fine (the top-level op is already gated). For a **write** composite it is load-bearing: a now-internal write sub-op may itself be `dangerous` / `requires_approval`, and executing it un-gated would regress the governance it had through `dispatch_child`.

[`enforce_subop_policy(...)`](../../backend/src/meho_backplane/operations/composite.py) is the reusable seam that closes the gap. A direct-session write handler calls it **before** each governed sub-call, passing the sub-op's declared policy facts:

```python
gate = await enforce_subop_policy(
    operator=operator,
    connector_id="vmware-rest-9.0",
    op_id="POST:/vcenter/vm",
    safety_level="dangerous",
    requires_approval=True,
    target=target,
    params=create_body,
)
if gate is not None:
    return gate  # awaiting_approval / denied — do NOT run the write
vm = await connector._post_json(target, "/vcenter/vm", operator=operator, json=create_body)
```

It re-runs the **same** `policy_gate` the dispatcher runs, against an in-memory `EndpointDescriptor` built from those facts (never persisted — that keeps the code-shipped op's dispatch path off a mutable catalog row). The verdict maps to:

- **auto-execute** → returns `None`; the handler proceeds with its direct session call.
- **needs-approval** → writes a durable `ApprovalRequest` for the sub-op via the public `create_pending_request` and returns an `awaiting_approval` `OperationResult`. The handler returns it verbatim. The dispatcher then writes the composite's own `operation_execution` row with `result_status="awaiting_approval"` under the composite's audit id (`_audit_returned_result`, #4275) and returns the result, plus that `audit_id`, to the caller, so the write **queues** instead of executing. The parked row carries a real `proposed_effect`: the seam builds it with the dispatcher's shared `_build_proposed_effect`, so the sub-op row stamps its `safety_level` + blast-radius/preview exactly like a dispatcher-parked write (#294, security review S06). Before #294 the seam supplied no `proposed_effect`, so `create_pending_request` fell back to the identifier-only envelope (`{op_id, connector_id, target_id}`) — which silently disabled the tier-keyed **no-self-approval-under-break-glass** carve-out (`_check_self_approval` reads `proposed_effect.safety_level`, #3290) and blanked the reviewer row's severity (#1855). A `destructive`-tier sub-op is routed through the dispatcher's `_destructive_binding_refusal` and **fails closed** (no row written) when it carries no `preview_hash` + blast-radius binding (#3197), so the seam never parks a weaker row than the dispatcher would.
- **deny** → writes a `denied` `policy_decision` row for the step (parent: the composite's audit id) and returns a `denied` `OperationResult`; the write never runs. When the handler returns it, the dispatcher writes the composite's own `operation_execution` row with `result_status="denied"` (#4275).

**The composite's own row when a step stops it (#4275).** A composite that returns a step's `awaiting_approval` or `denied` result used to leave no row under its own audit id, although the step rows, the step's `approval.request` row and the flight-recorder trace all point at that id. Now the dispatcher writes one `operation_execution` row for it, last, after the handler returns, in its own transaction, with `require_audit=True`: if the row cannot be saved the caller gets `audit_commit_failed` (for a wait, still with the `approval_request_id`), never `awaiting_approval` or `denied`. The step's own decision stays on the step's `policy_decision` row. `denied` on the composite's row does not mean that nothing changed: steps before the refused one may have written, and the rows under it show what ran. After approval the second run gets a new audit id whose `parent_audit_id` is the `approval.request` row, so the chain is second run → approval request → first run. The first run keeps `awaiting_approval`. The decision record is [`docs/decisions/composite-audit-when-a-step-waits.md`](../decisions/composite-audit-when-a-step-waits.md); the row and filter details are in [`docs/codebase/audit_query.md`](../codebase/audit_query.md).

**Approving a step that waited (#3351, #4217).** A sub-op that waits records its parent composite on the approval row (`resume_parent`). Approving it runs the parent composite again with that one sub-op cleared. Two optional arguments shape that re-run:

- `resume_state` — JSON the composite saves on the row (`resume_parent["state"]`). The re-run reads it with `composite_resume_state(op_id)` and uses it to repeat what the first run chose (for example the unique name a VM was deployed under) or to continue at the step that waited.
- `after_main_effect=True` — the step runs after the composite's main change already exists (the rename of a deployed VM, a cleanup delete). The re-run continues at this step instead of starting from the beginning.

**Steps that already ran are not sent again.** While a composite runs, MEHO keeps a record of its steps (`operations/composite_steps.py`): each `dispatch_child` call, each `run_governed_subop` call and each step `enforce_subop_policy` lets go ahead. A step that waits stores this record on its approval row (`resume_parent["steps"]`). The run after the approval replays it: a step that finished is not sent again and returns its stored result; a step with no stored end stops the run with `composite_resume_step_outcome_unknown`. `enforce_subop_policy` does not see the handler's own call, so its steps never have a stored end. A composite that must go on after an approval runs each change through `run_governed_subop(..., call=...)`, which runs the call itself. A second step that waits during the re-run waits again, with the record so far. Until the approved step is reached, a governed step that is not in the record and not `after_main_effect` is refused before it runs (`composite_resume_repeats_write`). A marked step without `resume_state` is refused (`composite_resume_state_missing`). Details and tests: `docs/codebase/approvals.md`, "How a multi-step run goes on after an approval".

**Chosen model vs the rejected one.** All 9 vmware write composites are already `dangerous` + `requires_approval` at the **top-level op**, so the composite's own gate — which `dispatch()` runs before the handler body — is the *primary* governing decision, matching the RFC's "curated composite is the reviewed unit" framing (Goal #2247). The **rejected** alternative was to rely on that top-level decision *alone* ("top-level sufficiency"): simpler, but it silently collapses per-sub-op approval granularity — a composite that is itself auto-execute yet fans out to one approval-gated write sub-op would execute that write with no approval. `enforce_subop_policy` is the dumb-substrate complement (a plain function with no DSL/config framework, reusing `policy_gate` + the approval queue verbatim) that **guarantees** no internal write sub-op executes below the governance it had under `dispatch_child`. It ships the mechanism only; the 8 write composites consume it during their migration (Initiative #2249, #2256).

### Target version of a composite

The catalog check for ingested ops (`_catalog_guard.py`) looks only at the op the caller names. A composite runs its steps itself: on the connector session of the target, or through `dispatch_child` with a composite op id. Its steps never pass that check. So **the composite author owns the version fit of every step**, and MEHO checks it once, at the top:

- A connector class may set `composite_supported_version_range`, a PEP 440 spec such as `">=8.0,<9.0"`. It covers every composite op of that connector's catalog (the class registered under the composite's `(product, version, impl_id)`).
- When it is set, `dispatch` refuses the composite with `unqualified_target_version` before it runs if the target's version (`resolve_target_version`: probed version first, then the version set on the target) is unknown, is not a version number, or is outside the range. One audit row records the refusal. The steps are not checked again.
- `preview_operation` gives the same answer (same shared choice, `choose_catalog_for_target`), and a resumed approval is checked again, so a target that changed version while the call waited is refused.
- When it is not set (the default), nothing changes: the composite runs as before. A composite called without a target is not checked.

The code is [`operations/_composite_version_guard.py`](../../backend/src/meho_backplane/operations/_composite_version_guard.py).

### `parent_audit_id` semantics

`dispatch_composite` binds the composite's own `audit_id` on `parent_audit_id_var` for the **whole handler body** (token-reset in `finally` before the dispatcher writes the composite's own DISPATCH row, so the composite never self-parents). Every sub-op the handler fans out therefore runs with the composite as its audit parent, on **both** sub-call seams:

- The recursive `dispatch_child` seam — [`get_dispatch_child(...)`](../../backend/src/meho_backplane/operations/composite.py) closes over the same `audit_id` and re-binds `parent_audit_id_var` per child dispatch; the child's audit row reads it via `parent_audit_id_var.get()` and writes the UUID to its `audit_log.parent_audit_id` column.
- The direct-session `enforce_subop_policy` seam (below) — a child that parks there has its `approval.request` audit row stamped with the same value (read off `parent_audit_id_var` in `approval_queue._write_audit_row`). The handler-body bind is what extends the linkage here; before #3348 only the recursive seam bound it, so a direct-seam park recorded `parent_audit_id = NULL` (an orphan approval the replay walk could not attribute to its composite).

`parent_audit_id` is a real column on `audit_log` (added by [migration `0006`](../../backend/alembic/versions/0006_add_audit_log_parent_audit_id.py) with a `b-tree` index for tree traversal queries) — not a contextvar-only linkage. The G8.2 audit-replay surface walks the parent_audit_id chain to reconstruct a composite's full sub-op history.

### Bounded recursion + cycle detection

A misbehaving handler that calls `dispatch_child(...)` recursively cannot exhaust the call stack. `composite_depth_var` (a `ContextVar[int]` initialised at `0` for top-level dispatches) is pre-incremented inside the `dispatch_child` callable; the next depth is compared against `Settings.composite_max_depth` (default `8`, configurable via the `COMPOSITE_MAX_DEPTH` env var per [`settings.py`](../../backend/src/meho_backplane/settings.py)). An over-depth call raises `CompositeRecursionLimitExceeded` **before** the recursive dispatch fires — no audit row is written for the rejected sub-op; the parent composite's generic exception branch surfaces it as `connector_error`.

The exception carries an `op_id_chain` tuple of every nesting level so operators see exactly which dispatch blew the cap when the parent re-raises.

Per the asyncio contextvar contract, the value is per-task: two concurrent dispatches see independent counters. `asyncio.gather`-fanned-out composites are v0.2.next; v0.2 sequential semantics carry the counter cleanly because each `await` boundary preserves contextvar values.

## JSONFlux integration

[`operations/reducer.py`](../../backend/src/meho_backplane/operations/reducer.py) ships the `Reducer` Protocol; `PassThroughReducer` lives here as the test utility. The production default — the real set-shaped-response reducer vendored from MEHO.X — is [`JsonFluxReducer`](../../backend/src/meho_backplane/operations/jsonflux_reducer.py); see [`jsonflux.md`](jsonflux.md) for its provenance, license chain, and upstream-sync runbook.

### `Reducer` Protocol contract

```python
@runtime_checkable
class Reducer(Protocol):
    async def reduce(
        self,
        payload: Any,
        schema: dict[str, Any] | None,
        context: dict[str, Any] | None = None,
    ) -> tuple[Any, ResultHandle | None]: ...
```

The dispatcher always invokes `reduce()` after the handler returns and before the audit phase fires. A real reducer returns a reduced payload + a `ResultHandle` for large set-shaped responses while leaving small/scalar payloads alone. v0.2 ships [`JsonFluxReducer`](../../backend/src/meho_backplane/operations/jsonflux_reducer.py) as the default — installed at app startup via `set_default_reducer(JsonFluxReducer())` in [`main.py`](../../backend/src/meho_backplane/main.py); `PassThroughReducer` remains a test utility (the module-level fallback the running app overwrites). See [`jsonflux.md`](jsonflux.md) for the vendored reducer's provenance, license chain, and constructor defaults.

The dispatcher's reducer call is wrapped in `try/except`: a reducer exception after a completed handler lands as `status='ok'` with `delivery='unavailable'` and `extras.retry=false`, and the audit row is still written (#3636). `PassThroughReducer` can't raise, but [`set_default_reducer(...)`](../../backend/src/meho_backplane/operations/dispatcher.py) is the seam through which the real `JsonFluxReducer` (in-memory DuckDB materialization) is swapped in.

### `PassThroughReducer` test utility

```python
class PassThroughReducer:
    async def reduce(self, payload, schema=None, context=None):
        return payload, None
```

Stateless and pure — the dispatcher instantiates one module-level instance as the import-time fallback before `main.py` swaps in `JsonFluxReducer`; tests reuse it as the no-op shim. Concurrent dispatches share it safely.

### `ResultHandle` shape (future-facing)

```python
class ResultHandle(BaseModel):
    model_config = ConfigDict(frozen=True)
    handle_id: UUID
    summary_md: str
    schema_: Mapping[str, Any]                                # frozen
    total_rows: int | None = None
    sample_rows: tuple[Mapping[str, Any], ...] | None = None  # frozen
    ttl_seconds: int
    fetch_more: FetchMore | None = None                       # G0.15-T8 (#1219)
```

Frozen Pydantic model with `MappingProxyType`-wrapped nested mappings (via `@model_validator(mode="after")` calling `object.__setattr__` to bypass `frozen=True`'s field guard). Pydantic v2's `frozen=True` is "faux immutability" — it blocks field reassignment but not nested-dict mutation; the wrapping closes that hole so callers can't tamper with a handle post-construction. Matches the sibling `FingerprintResult.extras` / `OperationResult.extras` pattern.

`schema_` carries a trailing underscore to avoid collision with Pydantic's deprecated `BaseModel.schema()` API; it serialises as `schema_` on the wire.

`fetch_more` is the G0.15-T8 (#1219) self-documenting drill-in / pagination envelope. Every handle the production reducer mints carries it (the two branches `drill_in` and `native_pagination` are always populated) so an agent reading the response can answer *"how do I get more rows"* from the envelope itself — no MCP-tool / resource-URI / REST-route discovery dance. The shape, the drill-in branch (`available=True` naming the `result_query` tool when the full set was spilled to the `ResultHandleStore`, `available=False` with the narrower-params workaround when it was skipped or the store was unreachable — G0.20-T7 #1507), and the `llm_instructions.pagination_hint` registration slot the reducer reads to build `native_pagination` are documented in [`jsonflux.md` § fetch_more envelope](jsonflux.md#fetch_more-envelope-g015-t8-1219). `None` only on legacy code paths that build a `ResultHandle` directly without going through the reducer (test fixtures); production reduce paths always populate it.

`JsonFluxReducer` populates `handle` for large set-shaped responses (G0.6.1, #750) and spills the full row set to the Valkey-backed `ResultHandleStore`; the `result_query` MCP meta-tool **and** the REST route `POST /api/v1/operations/result-query` read windows back from it through the shared `read_result_window` core (G0.20-T7 #1507; REST parity #3179). See [`jsonflux.md` § Read-back](jsonflux.md#read-back-the-resulthandlestore-g020-t7-1507).

## The operation meta-tools

[`operations/meta_tools.py`](../../backend/src/meho_backplane/operations/meta_tools.py) ships the agent-facing surface over the substrate. Four of the 26 working-surface meta-tools ([`docs/codebase/mcp.md`](../codebase/mcp.md)) live here: the three below and `preview_operation`, which answers what `call_operation` would do without running it.

### `list_operation_groups(connector_id)`

Returns the operation groups for a connector that are visible to the agent. Tenant scoping: union of built-in + tenant-curated rows. A group surfaces when it is `review_status='enabled'` **or** still staged/disabled at the group level yet holding ≥1 per-op-enabled descriptor (`edit_op is_enabled=true`); the latter is flagged `partial=true` with a non-zero `enabled_op_count` so groups-first discovery isn't blind to per-op enablement that `search_operations` + dispatch already honour. A group that is not enabled and holds zero enabled ops stays hidden. Operation counts per group are aggregated in a single DB pass (no N+1).

The agent uses this **first** when it doesn't know which group to search within.

### `search_operations(connector_id, query, group=None, limit=10)`

Hybrid BM25 + cosine + RRF retrieval over `endpoint_descriptor` rows scoped to a connector and (optionally) a group. Same RRF algorithm `meho_backplane.retrieval.retriever` ships for the `documents` table. Per-signal scores + ranks are surfaced so the agent (and operators debugging) can see whether a hit came from lexical match, semantic match, or both.

`limit` is clamped to `SEARCH_LIMIT_MAX = 50` — matches the per-signal candidate-pull; more than that returns a strict subset of the same fused list with no extra signal.

### `call_operation(connector_id, op_id, target=None, params={})`

Invokes `dispatch(...)` after resolving the optional `target` descriptor (a bare name like `"my-vcenter"` or a partial like `{"name": "my-vcenter"}`) into a full `Target` ORM row via `meho_backplane.targets.resolver.resolve_target`. Passing `target=None` is valid for typed operations whose handler doesn't consume a target.

Returns the full `OperationResult` serialised via `model_dump(mode="json")`. Errors surface inside the envelope (`status='error'` + `error='<code>: …'`), not as exceptions.

### Agent-facing surface aligned with CLAUDE.md

Per [CLAUDE.md](../../CLAUDE.md) postulate 5, the agent never sees per-op MCP tools (`vsphere.vm.list`); it sees a fixed set of meta-tools and picks operations through them. Vendor operations reach the agent through `search_operations` + `call_operation`. The operation meta-tools register as MCP tools in [`mcp/tools/operations.py`](../../backend/src/meho_backplane/mcp/tools/operations.py).

### REST route mirror

[`api/v1/operations.py`](../../backend/src/meho_backplane/api/v1/operations.py) mirrors the operation meta-tools as REST endpoints under `/api/v1/operations/*`:

- `GET /api/v1/operations/groups?connector_id=...` — `list_operation_groups`
- `GET /api/v1/operations/search?connector_id=...&query=...&group=...&limit=...` — `search_operations`
- `POST /api/v1/operations/call` (body: `CallOperationBody`) — `call_operation`
- `POST /api/v1/operations/result-query` (body: `ResultQueryBody`) — the REST twin of the MCP `result_query` tool; both wrap the shared `read_result_window` core so a REST consumer that received a reduced handle off `/call` can page it back (#3179)
- `POST /api/v1/operations/preview` — `preview_operation`
- `GET /api/v1/operations/governed-subops` — the governed sub-operations of multi-step operations
- `GET /api/v1/operations/{descriptor_id}` — inspect a single descriptor (gated on `tenant_admin` because `llm_instructions` is the per-op agent prompt and reading it amounts to a prompt leak). It also shows the nine stored facts the policy model reads (`facts`) and, for an imported operation, who confirmed its group and when (`facts_confirmation`)

The CLI `meho operation ...` verbs mirror the same surface. Wire identity across MCP + REST + CLI is the contract every CLI verb relies on.

## Worked example: end-to-end dispatch

A `call_operation(connector_id="vmware-rest-9.0", op_id="GET:/api/vcenter/cluster", target={"name": "my-vcenter"}, params={"filter.names": ["prod-cluster"]})` call from MCP wire arrival to `OperationResult` return:

1. **MCP wire arrival.** Claude.ai's MCP client sends a `tools/call` JSON-RPC envelope with `name="call_operation"` and `arguments={...}`. The chassis MCP transport (`/mcp` route) validates `MCP-Protocol-Version`, JWT `aud == MCP_RESOURCE_URI`, and the JSON-RPC envelope shape, then dispatches to the registered `call_operation` handler.

2. **`call_operation` handler.** Resolves the partial `target` descriptor: opens a DB session, calls `resolve_target(session, operator.tenant_id, "my-vcenter")`, gets back the `Target` ORM row. Binds `audit_target_id = str(target.id)` on `structlog.contextvars` so the audit row carries it. Invokes `await dispatch(operator=…, connector_id="vmware-rest-9.0", op_id="GET:/api/vcenter/cluster", target=resolved_target, params=…)`.

3. **Dispatcher step 1 — parse.** `parse_connector_id("vmware-rest-9.0")` → `("vmware", "9.0", "vmware-rest")`.

4. **Dispatcher step 2 — descriptor lookup.** `SELECT FROM endpoint_descriptor WHERE (tenant_id IS NULL OR tenant_id = $op_tenant) AND product='vmware' AND version='9.0' AND impl_id='vmware-rest' AND op_id='GET:/api/vcenter/cluster'`. Hit: `source_kind='ingested'`, `method='GET'`, `path='/api/vcenter/cluster'`, `parameter_schema={...}` carrying `filter.names: x-meho-param-loc=query`.

5. **Dispatcher step 3 — validate params.** `Draft202012Validator(parameter_schema).iter_errors(params)` → no errors.

6. **Dispatcher step 4 — policy gate.** `descriptor.safety_level='safe'`, `requires_approval=False` → allowed.

7. **Dispatcher step 5 — resolve connector.** `resolve_connector(target)` walks the v2 registry: `target.product='vmware'`, `target.fingerprint.version='9.0.2'`, `target.preferred_impl_id=None`. The `("vmware", "9.0", "vmware-rest")` entry advertises `supported_version_range=">=9.0,<10.0"`, matches `9.0.2`, wins step 1 (most specific). The class is instantiated (cached at module level via `get_or_create_connector_instance`).

8. **Dispatcher step 6 — branch on `source_kind`.** `dispatch_ingested(...)`: splits params into the four buckets (`filter.names` → query), substitutes `{}` placeholders in `path` (none here), calls `connector._request_json(target, "GET", "/api/vcenter/cluster", operator=operator, params={"filter.names": ["prod-cluster"]})`. The vSphere REST returns `[{"cluster": "domain-c1", "name": "prod-cluster", ...}]`.

9. **Dispatcher step 7 — reduce.** `JsonFluxReducer.reduce(raw, response_schema, context)` returns `(raw, None)` — the one-cluster list is under the row/byte threshold, so it passes through unreduced. A larger cluster list would return a `(summary, ResultHandle)` instead.

10. **Dispatcher step 8 — audit.** `audit_safe(...)`:
    - INSERT into `audit_log`: `id=audit_uuid`, `operator_sub`, `tenant_id`, `target_id=target.id`, `parent_audit_id=None` (no parent — top-level dispatch), `method='DISPATCH'`, `path='GET:/api/vcenter/cluster'`, `status_code=200`, `duration_ms=42.3`, `payload={"op_id": …, "params_hash": "<HMAC-SHA256 hex>", "source_kind": "ingested", "connector_product": "vmware", "connector_version": "9.0", "connector_impl_id": "vmware-rest", "result_status": "ok"}`.
    - No broadcast event is posted; the audit row is the record.

11. **Dispatcher step 9 — return.** `OperationResult(status="ok", op_id="GET:/api/vcenter/cluster", result=[…], handle=None, duration_ms=42.3, extras=MappingProxyType({}))`.

12. **`call_operation` returns** the `model_dump(mode="json")` shape to the MCP handler, which wraps it in a JSON-RPC `result` envelope and sends it back over the wire.

## Anti-patterns

The substrate replaces several v0.2-transitional shapes documented in [connectors.md](connectors.md). The patterns below are **NOT** acceptable in post-G0.6 code:

- **Hardcoded `_op_map` per connector.** The pre-G0.6 transitional pattern. Operations now live as `endpoint_descriptor` rows. Refactor reference: [#390 VaultConnector](https://github.com/evoila/meho/pull/390), [#391 KubernetesConnector](https://github.com/evoila/meho/pull/391).
- **Per-vendor MCP tools** (`vsphere.vm.list`, `vault.kv.read` registered as their own MCP tools). Violates [CLAUDE.md](../../CLAUDE.md) postulate 5. Vendor operations reach the agent through `call_operation`, not as their own meta-tools.
- **Closure handlers.** `handler_ref` MUST be a dotted path the dispatcher can resolve with `importlib` + `getattr`. Closures, lambdas, and `functools.partial` wrappers are rejected at registration time with `HandlerRefError` (a `ValueError` subclass — existing `except ValueError` in connector init paths catches it).
- **Direct `register_operations()` classmethod calls.** The canonical pattern is `register_typed_op_registrar(callable)` queued at module import + `run_typed_op_registrars()` driven by the lifespan. Vault and K8s converged on this; future connectors follow.
- **`Connector.execute(...)` as the dispatch entry point.** The ABC's default `execute()` refuses a direct call. New code calls `dispatch(...)` (via `call_operation` or a CLI verb).

## Migration from the v0.2 transitional shape

Two refactors shipped under G0.6 to validate the substrate's ergonomics on real typed connectors:

- **#390 — VaultConnector** moved to `register_typed_op_registrar(register_vault_typed_operations)`. Dropped the v1 `register_connector("vault", …)` entry to avoid resolver tie-break ambiguity with the new `(version="1.x", impl_id="vault")` v2 entry. `VaultConnector.execute()` became a dispatcher shim. The health-probe route at `/api/v1/health` falls back to direct `VaultConnector` instantiation when the v1 lookup returns `None`, so probes keep working through the refactor.
- **#391 — KubernetesConnector** mirrored the Vault pattern. Kept the v1 `register_connector("k8s", …)` entry for the chassis route deprecation window (removed when [#412 T11](https://github.com/evoila/meho/issues/412) lands the `/api/v1/operations/call` cutover).

### Pattern for future typed connectors

For a new typed connector under [G3](https://github.com/evoila/meho/issues/214):

1. **Create the package** at `backend/src/meho_backplane/connectors/<product>/`.
2. **Implement the subclass** in `connector.py`: set `product`, `version`, `impl_id`, `supported_version_range`, optionally `priority`; implement `fingerprint` and `probe`. Do not write `execute`: the dispatcher calls the registered handlers. (Connector packages built outside this repository use the connector kit; see [`2026-11-01-connector-kit.md`](../decisions/2026-11-01-connector-kit.md).)
3. **Author typed-op handlers** as `async def` module-level functions (or bound methods on the connector class).
4. **Write a registrar** in `ops.py` as `async def register_<product>_typed_operations(*, embedding_service=None) -> None:` that calls `register_typed_operation(...)` for every op. Pass the `embedding_service` test-seam through to each call so chassis tests can inject a stub.
5. **Register in `__init__.py`:**
   ```python
   register_connector_v2(product=…, version=…, impl_id=…, cls=...)
   register_typed_op_registrar(register_<product>_typed_operations)
   ```
6. **Restart.** The lifespan eager-imports the subpackage, then runs the registrar.

For a new generic (ingested) connector — file a G0.7 ingestion job; the spec ingester populates `endpoint_descriptor` rows directly. No Python code per op.

For a composite — author the handler as an `async def` with the `dispatch_child: DispatchChild` parameter, then register it via `register_typed_operation(..., source_kind="composite", handler=...)`. Recursion is bounded automatically.

## References

- Parent Initiative: [#388 G0.6 Operation registry + resolver + dispatcher + JSONFlux substrate](https://github.com/evoila/meho/issues/388).
- Prerequisite tasks (all merged on `main`): [#392 T1](https://github.com/evoila/meho/issues/392) tables + ORM; [#393 T2](https://github.com/evoila/meho/issues/393) registry v2 + resolver; [#394 T3](https://github.com/evoila/meho/issues/394) ABC metadata; [#395 T4](https://github.com/evoila/meho/issues/395) `register_typed_operation`; [#396 T5](https://github.com/evoila/meho/issues/396) dispatcher; [#397 T6](https://github.com/evoila/meho/issues/397) Reducer Protocol + ResultHandle; [#398 T7](https://github.com/evoila/meho/issues/398) composite recursion + audit-tree; [#399 T8](https://github.com/evoila/meho/issues/399) meta-tools + REST + MCP.
- Connector refactors: [#390 VaultConnector](https://github.com/evoila/meho/issues/390), [#391 KubernetesConnector](https://github.com/evoila/meho/issues/391).
- Related architecture docs: [connectors.md](connectors.md) (v0.2 transitional baseline this substrate replaces), [connector-resolution.md](connector-resolution.md) (the resolver's tie-break ladder with worked examples), [mcp.md](mcp.md) (the MCP wire path that surfaces `call_operation`).
- ADR: [locked-decisions.md](../decisions/locked-decisions.md) — locked architecture decisions; the substrate operationalises postulates 4–7.
- Spec source: v0.1-spec §"Operations" L289–313 (the canonical contract the substrate operationalises) and §"JSONFlux / result handles" L294–311.
