# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/api/v1/connectors*`` -- REST surface for spec-ingestion + review.

G0.7-T6 (#406) of Initiative #389. The routes mounted under
``/api/v1/connectors*`` drive the spec-ingestion pipeline (T1
parser + T2 register_ingested + T3 LLM grouping) and the
review-queue state machine (T4 :class:`ReviewService`).

Route inventory
---------------

* ``POST /api/v1/connectors/ingest`` — run the full pipeline. Body:
  :class:`IngestRequest`. Returns :class:`IngestResponse`. Role:
  ``tenant_admin``.
* ``GET /api/v1/connectors[?status=...]`` — list ingested connectors
  visible to the operator's tenant + built-ins. Returns
  :class:`ConnectorListResponse`. Role: ``operator``.
* ``GET /api/v1/connectors/{connector_id}/review`` — return the full
  review payload (groups + per-group ops + flags). Returns
  :class:`ConnectorReviewPayload`. Role: ``operator``.
* ``PATCH /api/v1/connectors/{connector_id}/groups/{group_key}`` —
  edit a group's ``when_to_use`` / ``name``. Body:
  :class:`EditGroupBody`. Returns 204. Role: ``tenant_admin``.
* ``PATCH /api/v1/connectors/{connector_id}/operations/{op_id}`` —
  edit a per-op override (``safety_level``, ``requires_approval``,
  ``custom_description``, ``is_enabled``, ``reason``). Body: :class:`EditOpBody`.
  Returns 200 with :class:`EditOpResponse` (enable-time advisories
  in ``warnings``, G0.23-T4 #1630). Role: ``tenant_admin``.
* ``POST /api/v1/connectors/{connector_id}/enable`` — transition all
  groups to ``enabled``; cascade. Returns 204. Idempotent. Role:
  ``tenant_admin``.
* ``POST /api/v1/connectors/{connector_id}/enable-reads`` — refused with
  ``410``: MEHO no longer switches on reads by the HTTP verb. Role:
  ``tenant_admin``.
* ``POST /api/v1/connectors/{connector_id}/disable`` — transition all
  groups to ``disabled``; cascade. Returns 204. Idempotent. Role:
  ``tenant_admin``.
* ``DELETE /api/v1/connectors/{connector_id}`` — delete the connector:
  remove its rows under the operator's tenant scope and, when no rows
  remain for the triple anywhere, deregister the auto-registered
  ingest shim (G0.25-T2 #1700). Returns 204. Role: ``tenant_admin``.

Tenant scoping
--------------

Every route derives ``tenant_id`` from the JWT-validated
:class:`Operator`, with one deliberate exception: ``POST /ingest``
accepts an optional ``tenant_id`` in the body (#2085) that selects
the *write* scope — omitted / ``null`` targets the built-in / global
scope (matching the MCP sibling's "omit = global"), the operator's
own tenant UUID targets their tenant namespace, and any other UUID
is rejected with a synchronous 403 on **both** the sync and async
branches: the route runs the shared scope predicate
(:meth:`IngestionPipelineService.authorize_scope`) eagerly, before
the async branch creates its job row (#2208), and the service layer
re-runs it as defence-in-depth, so cross-tenant writes remain
impossible. No read or edit surface accepts a tenant id from
the body or query string — cross-tenant probes are impossible by
construction. The one nuance: the ``operator`` role sees only their
own tenant's connectors **and** built-ins (``tenant_id IS NULL``);
writing the built-in scope — ingesting into it, or mutating an existing
built-in row (enable / disable / edit-group / edit-op /
delete) — is a platform action gated on ``platform_admin`` because the
rows are shared by every tenant (a tenant_admin without it gets a 403:
``builtin_connector_write_forbidden`` on the row routes, the plain
``PermissionError`` text on ``POST /ingest``, mirroring the
doc-collection global-row seat #3616). The service layer
(:class:`ReviewService`, :class:`IngestionPipelineService`) carries
matching tenant guards as defence-in-depth for sibling consumers
(CLI verbs T5, admin MCP tools T7) that hit the service layer
directly.

Cross-tenant probes for a connector that belongs to another tenant
surface as 404 :class:`ConnectorNotFoundError`, not 403. Same
conflation :class:`ReviewService` uses: an operator must not be
able to enumerate other tenants by inspecting status-code
differential.

Error mapping
-------------

The service-layer exceptions map to HTTP status codes uniformly:

* :class:`ConnectorNotFoundError` → 404.
* :class:`BuiltinConnectorWriteForbiddenError` → 403 Forbidden. A
  mutating route (``POST /{id}/enable``,
  ``/disable``; ``PATCH /{id}/groups/{key}``, ``/operations/{op_id}``)
  resolved to a built-in (``tenant_id IS NULL``) row but the caller is a
  ``tenant_admin`` without ``platform_admin``. The ``detail`` body is the
  structured ``builtin_connector_write_forbidden`` envelope
  (:attr:`BuiltinConnectorWriteForbiddenError.detail`). This is the
  single-built-in-row companion to the ambiguity 409 below: where the
  id maps to exactly one row and it is built-in, a platform_admin may
  mutate it and a plain tenant_admin is told *why* (403) instead of the
  historical 404.
* :class:`InvalidStateTransitionError` → 409 Conflict.
* :class:`AmbiguousConnectorScopeError` → 409 Conflict (G0.26-T1
  #1801). A ``connector_id`` that resolves to **both** a tenant-curated
  row and a built-in row on ``GET /{id}/review``. The ``detail`` body
  is the structured envelope from
  :func:`build_connector_scope_ambiguous_detail` (a stable
  ``connector_scope_ambiguous`` classifier + ``connector_id`` +
  ``candidates[]`` of ``{product, version, impl_id, tenant_id}`` + the
  rendered ``message``), raised by
  :meth:`ReviewService._resolve_existing_scope`.
* :class:`UncoveredVersionLabel` (G0.9-T9 #741 ingest pre-flight:
  the ``version`` label is outside every registered class's
  ``supported_version_range``) → 422 Unprocessable Entity. Caught
  before the generic ValueError-family below so the more-specific
  status code wins. The ``detail`` body is the structured envelope
  from :func:`build_uncovered_version_label_detail` (``product`` /
  ``version`` / ``impl_id`` / ``registered_classes[]`` of each
  class's ``supported_version_range`` + the rendered ``message``) —
  the same dict the MCP ingest tool ships on the JSON-RPC
  ``error.data`` member, so the two transports can't drift (#1624
  wired the REST half of the parity to the shared #777 builder; the
  MCP half has shipped it since #777/#1534).
* :class:`InvalidSpecError` / :class:`UnsupportedSpecError` /
  :class:`InvalidSchemaError` / :class:`OpIdCollision` /
  :class:`LlmOutputInvalid` → 400 Bad Request. The ``detail`` body
  is the structured envelope from the shared per-class builders in
  :mod:`~meho_backplane.operations.ingest.error_envelopes` — a
  stable snake_case ``detail`` classifier + the rendered ``message``
  + the class's machine-resolvable fields — the same dict the MCP
  ingest tool ships on the JSON-RPC ``error.data`` member (#1610
  closed the REST half of the parity; #1534 closed the MCP half).
* :class:`VersionMismatchError` → 422 Unprocessable Entity. The
  request is syntactically valid but the spec's ``info.version``
  disagrees with the operator-supplied ``version`` label, or two
  specs in the same bundle disagree on the major version. The
  structured detail names both versions so the operator's error
  message tells them exactly what to fix.
* :class:`ProductImplIdMismatch` → 422 Unprocessable Entity. The
  supplied ``product`` does not round-trip the ``connector_id``
  rendered from ``impl_id`` / ``version`` (G0.27 / T3 #1817). Raised
  at the service-layer chokepoint :meth:`IngestionPipelineService.ingest`
  (so the MCP tool and CLI fail closed too, not just this route);
  mapped here onto the ``product_impl_id_mismatch`` envelope via the
  shared builder so the REST 422 body and the MCP -32602 ``data``
  member can't drift.
* :class:`~meho_backplane.operations._ingested_owner.IngestedOperationsNotAccepted`
  → 422 Unprocessable Entity. The name belongs to a connector class
  that runs only its own hand-written operations, so MEHO ingests no
  API file under it. Same shared-builder parity as above.
* :class:`PermissionError` (raised by
  :meth:`IngestionPipelineService.authorize_scope` — eagerly at the
  route on both ingest branches (#2208), and again inside the
  service layer as defence-in-depth when a sibling caller bypasses
  the route gate) → 403.
* :class:`LlmClientUnavailable` → 503 Service Unavailable.
* :class:`ValueError` (the catch-all the edit verbs raise on
  empty-body / out-of-enum input) → 400.

Audit
-----

Every route writes the AuditMiddleware row tagged with the route
path; the service layer writes its own per-action row under
``meho.connector.*`` op_ids (see
:mod:`~meho_backplane.operations.ingest._internals`). The two-row
shape lets G8 dashboards split "operator called the route" from
"the state actually changed" — useful when an idempotent re-run
writes an HTTP row but no service-level row.

LLM-client injection
--------------------

The ingest route resolves the :class:`LlmClientFactory` for the
:class:`IngestionPipelineService` via the :func:`get_llm_client_factory`
dependency, which returns the active module-level factory. FastAPI
lifespan startup installs the production factory
(:func:`meho_backplane.operations.ingest.build_anthropic_ingest_llm_client`)
via :func:`set_llm_client_factory`, so a deploy with
``ANTHROPIC_API_KEY`` set runs ``--catalog`` ingest grouping for real
(the grouping pass reuses the agent runtime's Anthropic key). Tests
inject a deterministic stub via the same hook (or via
:class:`IngestionPipelineService`'s ``llm_client_factory`` constructor
argument). When no key is configured the production factory still
raises :class:`LlmClientUnavailable`, which the route maps to 503 — so
a misconfigured deploy fails closed rather than 401-ing mid-grouping.
See #1386 for the lifespan wire-up and G0.18-T7 (#1360) for the prior
build-time-only framing this replaces.
"""

from __future__ import annotations

import asyncio
from functools import partial
from json import JSONDecodeError
from typing import Annotated, Any, Literal, NoReturn
from uuid import UUID

import httpx
import structlog
import yaml
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi import status as http_status
from fastapi.responses import JSONResponse, Response

from meho_backplane.api.v1._errors import http_for, register_error
from meho_backplane.api.v1.operations import connector_not_ingested_404
from meho_backplane.api.v1.policy_classification import (
    CLASSIFICATION_PATCH_RESPONSES,
    ClassificationRequestResponse,
    classification_patch,
    classification_request_response,
)
from meho_backplane.api.v1.policy_op_edit import (
    OP_PATCH_RESPONSES,
    edit_waits,
    op_edit_params,
    policy_edit_answer,
    remove_override_params,
)
from meho_backplane.auth.fresh_sign_in import fresh_sign_in_challenge
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import require_role
from meho_backplane.connectors.policy.op_edit import (
    POLICY_OP_EDIT_OP_ID,
    POLICY_OP_REMOVE_OVERRIDE_OP_ID,
    PolicyEditAskRefused,
    request_policy_edit,
)
from meho_backplane.operations._ingested_owner import (
    IngestedOperationsNotAccepted,
    build_ingested_ops_not_accepted_detail,
)
from meho_backplane.operations._lookup import (
    connector_class_registered,
    connector_exists,
    parse_connector_id,
)
from meho_backplane.operations.ingest import (
    AmbiguousConnectorScopeError,
    BuiltinConnectorWriteForbiddenError,
    CatalogListResponse,
    ConnectorInUseError,
    ConnectorListResponse,
    ConnectorNotFoundError,
    ConnectorReviewPayload,
    ConnectorSpecEntry,
    EditGroupBody,
    EditOpBody,
    EditOpResponse,
    ImplIdEndsInDigitsError,
    IngestionPipelineResult,
    IngestionPipelineService,
    IngestJob,
    IngestJobHandle,
    IngestJobNotFoundError,
    IngestJobStatusResponse,
    IngestRequest,
    IngestResponse,
    InvalidSchemaError,
    InvalidSpecError,
    InvalidStateTransitionError,
    LegacyTenantConnectorCopyError,
    LlmClientFactory,
    LlmClientUnavailable,
    LlmOutputInvalid,
    OpIdCollision,
    ProductImplIdMismatch,
    ReviewService,
    SpecSource,
    UncoveredVersionLabel,
    UnsupportedSpecError,
    UpstreamNotSpecError,
    VersionMismatchError,
    build_catalog_entry_malformed_detail,
    build_catalog_entry_not_found_detail,
    build_catalog_entry_typed_connector_detail,
    build_catalog_entry_upstream_not_spec_detail,
    build_connector_legacy_tenant_copy_detail,
    build_connector_name_detail,
    build_connector_scope_ambiguous_detail,
    build_invalid_schema_detail,
    build_invalid_spec_detail,
    build_llm_output_invalid_detail,
    build_op_id_collision_detail,
    build_uncovered_version_label_detail,
    build_unsupported_spec_detail,
    build_upstream_not_spec_detail,
    build_version_mismatch_detail,
    default_llm_client_factory,
    get_job_registry,
    list_ingested_connectors,
    load_catalog,
    load_entry_spec,
    run_ingest_job,
)
from meho_backplane.operations.ingest.api_schemas import (
    ConnectorStatusFilter,
    GroupingResultModel,
    IngestionResultModel,
)
from meho_backplane.operations.ingest.error_envelopes import build_attributes_not_confirmable_detail
from meho_backplane.operations.ingest.exceptions import (
    READS_BY_VERB_REFUSAL,
    ReadsByVerbRetiredError,
)
from meho_backplane.operations.ingest.group_attributes import AttributesNotConfirmableError
from meho_backplane.operations.ingest.list_connectors import (
    next_step_for_registered_connector,
)
from meho_backplane.operations.ingest.setup_file import (
    InstallValueInTextError,
    NoImportedOperationsError,
    setup_file_name,
)
from meho_backplane.operations.ingest.source_replacement import (
    ConflictingReplacesError,
    ensure_one_decision_per_source,
    ensure_person_may_replace,
    stored_specs,
)
from meho_backplane.operations.meta_tools import ConnectorNotIngestedError
from meho_backplane.operations.op_policy import OpPolicyEditError, OverrideNotFoundError

__all__ = [
    "apply_op_edit",
    "get_llm_client_factory",
    "router",
    "set_llm_client_factory",
]

_log = structlog.get_logger(__name__)

router = APIRouter(prefix="/api/v1/connectors", tags=["connectors"])

#: Module-level Depends closures — required to satisfy ruff B008
#: (calls in default argument positions are disallowed). Same shape as
#: :mod:`meho_backplane.api.v1.retrieve` and
#: :mod:`meho_backplane.api.v1.operations`.
_require_operator = Depends(require_role(TenantRole.OPERATOR))
_require_admin = Depends(require_role(TenantRole.TENANT_ADMIN))

#: Closed-set scope selector for the ambiguous tenant-vs-built-in case
#: (G0.26-T? #2029). ``tenant`` resolves the operator's tenant-curated
#: row; ``builtin`` the ``tenant_id IS NULL`` built-in row. Omitted →
#: the #1801 fail-loud ambiguity 409. Used by ``GET /{id}/review``;
#: the resolver enforces the same
#: ``tenant_admin`` gate on the built-in scope it always has.
ConnectorScopePreference = Literal["tenant", "builtin", "legacy"]

#: Module-level :func:`Query` default — a call in a default-argument
#: position is disallowed under the project's ruff config, the same
#: reason ``_require_admin`` is hoisted above.
_PREFER_QUERY = Query(
    default=None,
    description=(
        "Disambiguate a connector_id that resolves to BOTH a "
        "tenant-curated row and a built-in (tenant_id IS NULL) row. "
        "'tenant' targets the operator's tenant row; 'builtin' the "
        "built-in scope (tenant_admin only); 'legacy' the tenant's old "
        "copy stored under a former product name (the copy a delete "
        "removes first). Omit for the default fail-loud 409 "
        "connector_scope_ambiguous response."
    ),
)


#: Mutable module-level holder for the LLM-client factory used by the
#: ingest pipeline. Default fails closed; tests + production app-
#: bootstrap mutate via :func:`set_llm_client_factory`. A module-level
#: holder beats a FastAPI dependency override here because the
#: factory must be reachable from any test that boots the app via
#: :class:`TestClient` without the test having to know the override
#: surface.
_llm_client_factory: LlmClientFactory = default_llm_client_factory


def set_llm_client_factory(factory: LlmClientFactory) -> LlmClientFactory:
    """Install a new LLM-client factory; return the previous one.

    The previous factory is returned so callers can restore it after
    a test or a feature-flagged deploy. FastAPI lifespan startup is the
    production caller (#1386): it installs
    :func:`meho_backplane.operations.ingest.build_anthropic_ingest_llm_client`,
    which reuses ``settings.anthropic_api_key`` (the same key the agent
    runtime reads) so ``--catalog`` ingest grouping works on deployed
    backplanes. Tests call this from their fixture setup with a
    deterministic stub; a deploy that never set a key keeps the
    fail-closed posture — the production factory raises
    :class:`LlmClientUnavailable` → HTTP 503 when invoked without a key,
    same observable behaviour as the chassis default
    (:func:`default_llm_client_factory`).

    The mutation is intentional rather than a FastAPI ``dependency_
    overrides`` entry: this factory needs to be reachable both from
    the route handler (HTTP path) and from the CLI / MCP siblings
    (which construct :class:`IngestionPipelineService` directly), so
    a module-level holder keeps the two consumers in sync.
    """
    global _llm_client_factory
    previous = _llm_client_factory
    _llm_client_factory = factory
    return previous


def get_llm_client_factory() -> LlmClientFactory:
    """Return the active LLM-client factory.

    Public read-side counterpart to :func:`set_llm_client_factory`.
    The HTTP route consumes it as a FastAPI dependency
    (``Depends(get_llm_client_factory)``) so tests can also override via
    :attr:`FastAPI.dependency_overrides` when convenient; the non-HTTP
    ingest siblings (the ``meho_connector_ingest`` admin MCP tool) call
    it directly so they share the same lifespan-wired factory the route
    sees, rather than pinning the fail-closed default.
    """
    return _llm_client_factory


@router.post(
    "/ingest",
    # Both response shapes declared explicitly so FastAPI's autogen
    # OpenAPI surfaces them and the regen'd Go CLI sees typed
    # ``api.IngestResponse`` (200, sync legacy) and
    # ``api.IngestJobHandle`` (202, async default). Without this map
    # the route returns a bare ``JSONResponse`` and the spec emits a
    # generic ``application/json`` body, which causes oapi-codegen to
    # drop ``IngestResponse`` entirely -- the failure mode that
    # surfaced as ``undefined: api.IngestResponse`` golangci-lint
    # errors in ``cli/internal/cmd/connector/{ingest.go,connector_test.go}``
    # after the async/job-handle shape landed. Mirrors the
    # ``DELETE /api/v1/targets/{name}`` 409 declaration in
    # ``api/v1/targets.py`` -- explicit ``responses`` map even when
    # the handler returns ``JSONResponse`` directly.
    responses={
        200: {
            "model": IngestResponse,
            "description": (
                "Sync legacy path (``async=false`` or ``dry_run=true``)"
                " -- pipeline ran inline; body is the full"
                " :class:`IngestResponse` (``ingestion`` + optional"
                " ``grouping``)."
            ),
        },
        202: {
            "model": IngestJobHandle,
            "description": (
                "Async default (``async=true``) -- pipeline running"
                " off the request thread; body is an"
                " :class:`IngestJobHandle` with the ``job_id`` to"
                " poll via ``GET /api/v1/connectors/ingest/jobs/{job_id}``."
            ),
        },
        # 403 foreign ``tenant_id`` -- declared explicitly so the spec
        # documents that BOTH branches reject a cross-tenant write scope
        # synchronously (#2208). The route checks
        # :meth:`IngestionPipelineService.authorize_scope` eagerly,
        # before the async branch mints its job row; without the eager
        # check the async path returned 202 + a failed job minted under
        # the *foreign* scope, which the caller's poll could never see
        # (the job read gate is tenant-scoped), so "authz denied" was
        # indistinguishable from "pipeline crashed". Plain-string
        # ``detail`` -- the same body shape the sync path has always
        # returned for the service-layer PermissionError mapping.
        403: {
            "description": (
                "The body's ``tenant_id`` is omitted/null (built-in / "
                "global scope, whose rows every tenant shares) or names "
                "another tenant, and the caller does not hold "
                "platform_admin. Rejected synchronously on both the sync "
                "and async branches; no job row is created."
            ),
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"detail": {"type": "string"}},
                    },
                },
            },
        },
    },
)
async def ingest_endpoint(
    body: IngestRequest,
    operator: Operator = _require_admin,
    llm_client_factory: Annotated[
        LlmClientFactory,
        Depends(get_llm_client_factory),
    ] = default_llm_client_factory,
) -> JSONResponse:
    """Run the full ingestion pipeline (T1 → T2 → T3) for one connector.

    Async (default; ``async=true``) fires the pipeline off the request
    thread via :func:`asyncio.create_task` and returns
    :class:`IngestJobHandle` at HTTP 202; the operator polls
    ``GET /api/v1/connectors/ingest/jobs/{job_id}`` for completion.
    This is the only mode that survives real-world vendor specs
    without tripping the kubelet liveness probe -- a vendor
    spec at 7.5 MB / 1275 ops blocks the event
    loop for ~30 s in the register + LLM-grouping phases, past
    the 25 s liveness deadline. The 202 + job-id shape is the
    "escape hatch must not crash the pod" answer G0.16-T1 closes.

    Sync (legacy; ``async=false``) runs the pipeline inline and
    returns :class:`IngestResponse` at HTTP 200. Kept for small-spec
    callers (CI tests with ≤ 100-op fixtures, ad-hoc shell scripts,
    the v0.8.x clients that pre-date the async shape). Will not
    survive real-world specs and is documented as such in
    ``docs/codebase/spec-ingestion.md`` and
    ``docs/codebase/api-shape-conventions.md`` §1.

    ``dry_run=true`` runs the register phase in a rolled-back session,
    writes nothing and is always synchronous (it computes no embedding
    and runs no LLM grouping, so it stays well clear of the probe
    deadline in practice). ``async`` is ignored on the dry-run
    path; the response carries the refusal or the counts the real
    import would give, and ``grouping=None``.

    The body accepts two mutually-exclusive request shapes (see
    :class:`IngestRequest`):

    * **Catalog-driven shape** (G0.14-T9 / #1150) — ``catalog_entry``
      is a ``"<product>/<version>"`` reference; this handler resolves
      it against the packaged catalog (:func:`load_catalog`) and
      dispatches through the same ingest path as if the caller had
      supplied the resolved quadruple.
    * **Explicit-quadruple shape** — ``product`` + ``version`` +
      ``impl_id`` + ``specs[]`` carry the resolved triple plus the
      spec sources. The MCP admin tool and historical clients use
      this shape.

    Tenant scoping (#2085, superseding the #1699 divergence): the
    body's optional ``tenant_id`` selects the write scope with the
    MCP sibling ``meho_connector_ingest``'s semantics — omitted /
    ``null`` → built-in / global (``tenant_id IS NULL``), own tenant
    UUID → tenant-curated, any other UUID → **synchronous 403 on
    both branches** (#2208) via the eager route-level
    :func:`_authorize_write_scope_or_403` gate (run before the async
    branch creates its job row; the service layer re-runs the same
    predicate as defence-in-depth). Both scopes sit behind the
    route's ``tenant_admin`` gate. The dedup is scope-aware: an
    explicit re-ingest under the *other* scope shadow-copies.
    """
    # Snapshot the original ``catalog_entry`` before resolution (which
    # nulls it) so the ``UpstreamNotSpecError`` 422 — raised deep in the
    # parser when an HTML developer-portal page comes back — can still
    # name the catalog reference.
    catalog_entry = body.catalog_entry
    resolved, catalog_compatible = _resolve_catalog_entry_if_set(body)
    # The round-trip product guard is no longer applied here: it moved to
    # the service-layer chokepoint :meth:`IngestionPipelineService.ingest`
    # (G0.27 / T3 #1817) so every entry point (REST / MCP / CLI) fails
    # closed identically. The service raises :class:`ProductImplIdMismatch`,
    # which :func:`_raise_ingest_http_error` maps onto the same 422
    # ``product_impl_id_mismatch`` envelope this route returned before.
    spec_info_versions_compatible = _fold_compat_band(resolved, catalog_compatible)
    service = IngestionPipelineService(
        operator=operator,
        llm_client_factory=llm_client_factory,
    )
    _authorize_write_scope_or_403(service, resolved.tenant_id)
    resolved = resolved.model_copy(update={"specs": await _stored_specs_or_400(resolved.specs)})
    _authorize_source_replacement_or_403(operator, resolved.specs)
    if body.dry_run or not body.async_:
        return await _run_sync_ingest(
            service=service,
            resolved=resolved,
            catalog_entry=catalog_entry,
            spec_info_versions_compatible=spec_info_versions_compatible,
        )
    return await _spawn_async_ingest(
        service=service,
        resolved=resolved,
        operator=operator,
        spec_info_versions_compatible=spec_info_versions_compatible,
    )


def _fold_compat_band(
    resolved: IngestRequest,
    catalog_compatible: tuple[str, ...] | None,
) -> tuple[str, ...] | None:
    """Fold the two compat-band sources into one pipeline argument.

    The catalog-driven shape resolves its opt-in
    ``spec_info_versions_compatible`` band from the catalog row
    (*catalog_compatible*); the explicit-quadruple shape carries the
    operator-supplied band on the body itself (T1 #1646). The two
    shapes are mutually exclusive (the :class:`IngestRequest`
    validator rejects a body that sets both), so at most one source
    is ever non-None — fold them into the single value the pipeline
    cross-check honours.
    """
    return catalog_compatible or (
        tuple(resolved.spec_info_versions_compatible)
        if resolved.spec_info_versions_compatible is not None
        else None
    )


def _authorize_write_scope_or_403(
    service: IngestionPipelineService,
    tenant_id: UUID | None,
) -> None:
    """Eager route-level tenant-scope gate for both ingest branches (#2208).

    The async branch mints the job row and detaches the pipeline
    before the service layer's
    :meth:`IngestionPipelineService.authorize_scope` would run, so
    without this check a foreign ``tenant_id`` got a 202 + a failed
    job scoped to the *foreign* tenant — unpollable by the caller
    (the job read gate is tenant-scoped), indistinguishable from a
    pipeline crash. Checking at the route makes both branches fail
    the same request the same way: a synchronous 403 with the same
    plain-string detail the sync path's PermissionError mapping has
    always returned. The service-layer re-check inside ``ingest()``
    stays as defence-in-depth for the CLI / MCP siblings.
    """
    try:
        service.authorize_scope(tenant_id)
    except PermissionError as exc:
        raise HTTPException(http_status.HTTP_403_FORBIDDEN, str(exc)) from exc


def _authorize_source_replacement_or_403(operator: Operator, specs: list[SpecSource]) -> None:
    """Check ``replaces`` before either branch: 403 for a login that is not a person.

    Two specs with the same address and different ``replaces`` get 422.
    Like :func:`_authorize_write_scope_or_403`: the async branch would
    otherwise answer 202 and fail the job. The service re-checks both.
    """
    try:
        ensure_person_may_replace(operator, specs)
        ensure_one_decision_per_source(specs)
    except PermissionError as exc:
        raise HTTPException(http_status.HTTP_403_FORBIDDEN, str(exc)) from exc
    except ConflictingReplacesError as exc:
        raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc


async def _stored_specs_or_400(specs: list[SpecSource]) -> list[SpecSource]:
    """The specs with their stored forms, worked out once and off the event loop.

    An address MEHO does not read fully is refused with HTTP 400 before
    either branch, so a background import starts only with stored forms.
    """
    try:
        return await asyncio.to_thread(stored_specs, specs)
    except InvalidSpecError as exc:
        raise _spec_error_http_exception(exc) from exc


async def _run_sync_ingest(
    *,
    service: IngestionPipelineService,
    resolved: IngestRequest,
    catalog_entry: str | None,
    spec_info_versions_compatible: tuple[str, ...] | None,
) -> JSONResponse:
    """Run the pipeline inline and return the legacy 200 + IngestResponse.

    Used for ``dry_run=true`` (the rolled-back fast path) and for explicit
    ``async=false`` requests (small-spec callers that want the
    blocking shape). The dry-run + sync paths share the inline
    response: the route maps domain errors onto HTTPException at
    the request boundary so the v0.8.x error contract carries
    forward to clients that haven't migrated to the async polling
    shape. ``dry_run`` ignores ``async`` because the dry-run leg
    is the fast path that never trips the liveness deadline;
    honouring async there would force a polling round-trip on
    operators who just want a quick spec validation.
    """
    result = await _run_ingest_with_http_mapping(
        service=service,
        body=resolved,
        catalog_entry=catalog_entry,
        spec_info_versions_compatible=spec_info_versions_compatible,
    )
    ingestion_model, grouping_model = result.to_api_models()
    response_body = IngestResponse(ingestion=ingestion_model, grouping=grouping_model)
    return JSONResponse(
        content=response_body.model_dump(mode="json"),
        status_code=http_status.HTTP_200_OK,
    )


async def _spawn_async_ingest(
    *,
    service: IngestionPipelineService,
    resolved: IngestRequest,
    operator: Operator,
    spec_info_versions_compatible: tuple[str, ...] | None,
) -> JSONResponse:
    """Create a job row, kick the pipeline off the request thread, return 202.

    Extracted from :func:`ingest_endpoint` so the body of the route
    stays focused on the dry-run vs sync vs async dispatch. The
    helper is also load-bearing for tests that want to drive the
    async path without re-implementing the 202 envelope.

    The closure passed to :func:`run_ingest_job` re-asserts the
    post-resolution invariants the synchronous path's
    ``_run_ingest_with_http_mapping`` asserts -- the resolved body
    is already in explicit-quadruple shape, but the asserts inside
    the closure guard against a future refactor that bypasses
    :func:`_resolve_catalog_entry_if_set`.

    The job row and the pipeline both carry the body-resolved write
    scope (``resolved.tenant_id``; ``None`` = built-in / global,
    #2085), mirroring the MCP async path — a global ingest's job is
    a built-in job, pollable by tenant_admins.

    Pre-condition (#2208): the route has already run
    :meth:`IngestionPipelineService.authorize_scope` against
    ``resolved.tenant_id``, so the job row minted below is always in
    a scope the caller may poll. Callers must not reach this helper
    with an unauthorised foreign scope — the job read gate is
    tenant-scoped, and a foreign-scoped job row is invisible to the
    caller (the 202-then-unpollable-failure this task fixed).
    """
    assert resolved.product is not None, "post-resolution invariant: product must be set"
    assert resolved.version is not None, "post-resolution invariant: version must be set"
    assert resolved.impl_id is not None, "post-resolution invariant: impl_id must be set"
    registry = get_job_registry()
    job = await registry.create(
        operator_sub=operator.sub,
        tenant_id=resolved.tenant_id,
        catalog_entry=None,  # resolved body always has catalog_entry=None
        product=resolved.product,
        version=resolved.version,
        impl_id=resolved.impl_id,
        spec_uris=[spec.uri for spec in resolved.specs],
    )

    async def _pipeline_call() -> IngestionPipelineResult:
        # Re-bind locals so the closure doesn't depend on the
        # enclosing scope's mutable references after Phase 10 of
        # /auto-implement-issue cleans up.
        return await service.ingest(
            product=resolved.product,  # type: ignore[arg-type]
            version=resolved.version,  # type: ignore[arg-type]
            impl_id=resolved.impl_id,  # type: ignore[arg-type]
            specs=resolved.specs,
            base_url=resolved.base_url,
            tenant_id=resolved.tenant_id,
            dry_run=False,
            spec_info_versions_compatible=spec_info_versions_compatible,
            auth_scheme=resolved.auth_scheme,
            auth_secret_fields=(
                tuple(resolved.auth_secret_fields)
                if resolved.auth_secret_fields is not None
                else None
            ),
        )

    # ``asyncio.create_task`` (not ``BackgroundTasks``) so the work
    # survives the response close -- the FastAPI ``BackgroundTasks``
    # path runs *after* response send but still inside the request
    # lifecycle, which would mean operators with slow clients pay
    # for the long-running pass on the upstream HTTP connection.
    # The bare task is intentional and parallels every other
    # background-worker spawn in the backplane (memory expiry,
    # agent reaper, scheduler loop -- see
    # ``meho_backplane.main._BackgroundTasks``).
    task = asyncio.create_task(
        run_ingest_job(
            job.job_id,
            pipeline_call=_pipeline_call,
            dispatchability_check=partial(
                _ingest_result_dispatchable, tenant_id=resolved.tenant_id or operator.tenant_id
            ),
        ),
        name=f"ingest-job-{job.job_id}",
    )
    # Stash a strong reference inside the registry so a future
    # cancel-this-job verb can find the task. Eviction frees the
    # reference along with the IngestJob row.
    _track_background_task(job.job_id, task)

    handle = IngestJobHandle(
        job_id=job.job_id,
        status=job.status,
        poll_url=f"/api/v1/connectors/ingest/jobs/{job.job_id}",
    )
    return JSONResponse(
        content=handle.model_dump(mode="json"),
        status_code=http_status.HTTP_202_ACCEPTED,
    )


async def _ingest_result_dispatchable(
    result: IngestionPipelineResult,
    *,
    tenant_id: UUID,
) -> bool:
    """Post-run honesty gate for the async ingest job.

    Resolve the connector exactly the way the dispatch/query
    meta-tools do — parse the ``connector_id`` into its natural-key
    triple and probe :func:`connector_exists` under *tenant_id*. A
    pipeline run that returned without raising but leaves this
    ``False`` persisted nothing the dispatcher can route, so the job
    ends ``degraded`` rather than lying with ``succeeded``.

    ``tenant_id`` is the body-resolved write scope when one was named,
    else the calling operator's JWT tenant: ``connector_exists`` unions
    built-ins (``tenant_id IS NULL``) with that tenant's rows, so the
    built-in scope, the operator's own tenant, and a ``platform_admin``
    write into another tenant (#3800) are all inside the probed set.
    Bound via :func:`functools.partial` at the :func:`run_ingest_job`
    call.
    """
    probe_product, probe_version, probe_impl_id = parse_connector_id(result.connector_id)
    return await connector_exists(
        tenant_id=tenant_id,
        product=probe_product,
        version=probe_version,
        impl_id=probe_impl_id,
    )


#: Strong references to in-flight background tasks. Python's
#: :func:`asyncio.create_task` does not retain its tasks; without an
#: external reference the garbage collector can drop the task
#: mid-execution. Indexed by job id so callers can locate the task
#: for cancellation. Cleared by :func:`_track_background_task`'s
#: completion callback so a steady stream of ingests doesn't grow
#: the map unbounded.
_background_tasks: dict[UUID, asyncio.Task[None]] = {}


def _track_background_task(job_id: UUID, task: asyncio.Task[None]) -> None:
    """Hold a strong reference to *task* until it completes.

    See :data:`_background_tasks` for the rationale -- bare
    :func:`asyncio.create_task` tasks can be GC'd mid-execution if no
    code retains a reference. The completion callback runs on the
    same loop the task ran on and removes the reference; missing
    keys (eviction race, double-completion) are tolerated.
    """
    _background_tasks[job_id] = task
    task.add_done_callback(lambda _t: _background_tasks.pop(job_id, None))


@router.get(
    "/ingest/jobs/{job_id}",
    response_model=IngestJobStatusResponse,
)
async def get_ingest_job_endpoint(
    job_id: UUID,
    operator: Operator = _require_admin,
) -> IngestJobStatusResponse:
    """Poll the durable status of an async ingest job.

    Companion to the async path of :func:`ingest_endpoint`. Reads
    the in-memory :class:`~meho_backplane.operations.ingest.IngestJob`
    row by id, projects it into :class:`IngestJobStatusResponse`,
    and returns it.

    Tenant-isolation gate: a non-admin operator probing a built-in
    (``tenant_id is None``) job, or an operator probing another
    tenant's job, sees the same 404 a missing id returns. The
    ``tenant_admin`` role lifts the built-in gate (so admins can
    inspect global ingests they kicked off).

    Process-local storage: jobs evaporate on pod restart, and a
    polling client that hits a freshly-restarted pod will see 404
    for a job_id the prior pod was running. The operator-facing
    workflow accepts that trade -- a job whose pod died had its
    pipeline interrupted and would not have completed regardless.
    Durable cross-restart jobs are tracked under v0.9.
    """
    registry = get_job_registry()
    try:
        job = await registry.get(
            job_id,
            tenant_id=operator.tenant_id,
            is_tenant_admin=operator.effective_tenant_role is TenantRole.TENANT_ADMIN,
            is_platform_admin=operator.platform_admin,
        )
    except IngestJobNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="ingest_job_not_found",
        ) from exc
    return _job_to_response(job)


def _job_to_response(job: IngestJob) -> IngestJobStatusResponse:
    """Project an :class:`IngestJob` into its Pydantic response shape.

    Extracted so the route handler stays narrow and the projection
    can be unit-tested without spinning up an HTTP client. The
    branches mirror the lifecycle of the dataclass: a terminal
    success populates ``ingestion`` (+ optional ``grouping``);
    a ``degraded`` terminal populates both the ``ingestion`` counts
    *and* ``error`` / ``error_class`` (the pipeline returned but its
    output was non-dispatchable); a terminal failure populates
    ``error`` + ``error_class`` only (the pipeline raised, no result);
    ``running`` leaves the result cluster ``None`` so clients branch
    on ``status`` instead of presence-checking.
    """
    ingestion_model: IngestionResultModel | None = None
    grouping_model: GroupingResultModel | None = None
    # ``degraded`` carries a populated ``result`` too (the counts that
    # landed before the dispatchability postcondition failed), so it
    # projects the ingestion/grouping cluster alongside its error.
    if job.status in ("succeeded", "degraded") and job.result is not None:
        ingestion_model, grouping_model = job.result.to_api_models()
    return IngestJobStatusResponse(
        job_id=job.job_id,
        status=job.status,
        catalog_entry=job.catalog_entry,
        product=job.product,
        version=job.version,
        impl_id=job.impl_id,
        spec_uris=list(job.spec_uris),
        started_at=job.started_at,
        ended_at=job.ended_at,
        phase=job.phase,
        phase_started_at=job.phase_started_at,
        ingestion=ingestion_model,
        grouping=grouping_model,
        error=job.error,
        error_class=job.error_class,
    )


def _resolve_catalog_entry_if_set(
    body: IngestRequest,
) -> tuple[IngestRequest, tuple[str, ...] | None]:
    """Resolve ``body.catalog_entry`` against the packaged catalog.

    Returns a tuple of (a) a new :class:`IngestRequest` in the
    explicit-quadruple shape so the rest of the ingest pipeline
    doesn't need to branch on which shape the caller used and (b) the
    catalog row's
    :attr:`~meho_backplane.operations.ingest.catalog.ConnectorSpecEntry.spec_info_versions_compatible`
    list, or ``None`` when the row has no opt-in / the caller used
    the explicit-quadruple shape. The catalog-driven shape is
    G0.14-T9 (#1150): REST-native clients ship
    ``{"catalog_entry": "vmware/9.0"}`` and the server resolves the
    triple + spec sources from the package-data catalog.

    The compatibility list flows back as a separate return rather
    than being inlined onto the body so the explicit-quadruple shape
    (which the validator on :class:`IngestRequest` rejects mixed
    bodies for) stays a pure ``(product, version, impl_id, specs)``
    object. The route hands it directly to the pipeline service.

    Raises :class:`HTTPException` (422) with structured detail bodies
    per the T11 error-shape convention
    (:doc:`docs/codebase/error-message-shape.md`) for the four
    catalog-side validation outcomes:

    * Malformed reference (no slash, blank halves) →
      ``catalog_entry_malformed``.
    * Reference well-formed but not in catalog →
      ``catalog_entry_not_found`` carrying ``available_entries[]``.
    * Reference resolves to a typed connector (``upstream is None``)
      with no ingestable spec → ``catalog_entry_typed_connector``.
    * Reference resolves to a fqdn-templated upstream
      (placeholder ``<...>`` in the URL — appliance-served NSX) →
      ``catalog_entry_templated_upstream``. The operator must supply
      the concrete spec via the explicit-quadruple shape.

    A body with ``catalog_entry=None`` is returned verbatim with a
    ``None`` compatibility list — the explicit-quadruple shape
    doesn't carry the catalog row.
    """
    if body.catalog_entry is None:
        return body, None
    catalog_entry = body.catalog_entry
    product, version = _parse_catalog_entry(catalog_entry)
    catalog = load_catalog()
    entry = catalog.get(product, version)
    if entry is None:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=build_catalog_entry_not_found_detail(
                catalog_entry=catalog_entry,
                available_entries=[f"{e.product}/{e.version}" for e in catalog.entries],
            ),
        )
    _reject_unusable_entry(catalog_entry=catalog_entry, entry=entry)
    # The catalog entry is good — round-trip through the explicit
    # shape so the downstream pipeline can stay unchanged. The
    # validator on IngestRequest still passes because catalog_entry
    # is unset in the round-tripped object.
    return (
        body.model_copy(
            update={
                "catalog_entry": None,
                "product": entry.product,
                "version": entry.version,
                "impl_id": entry.impl_id,
                "specs": _catalog_entry_specs(entry),
            },
        ),
        entry.spec_info_versions_compatible,
    )


def _catalog_entry_specs(entry: ConnectorSpecEntry) -> list[SpecSource]:
    """Build the ``SpecSource`` list a catalog row resolves to.

    Two on-ramps (#1964 T1):

    * **Shipped spec** — ``entry.spec_resource`` is set: load the
      shipped OpenAPI bytes from package data (MEHO's own, or the
      connector package that brought the row) and carry them
      inline as :attr:`SpecSource.content` (the ``uri`` is the audit
      label ``spec:<resource>``). The ingest pipeline uses the content
      verbatim — no fetch, no SSRF guard — bypassing an ``upstream`` the
      backend can't dereference (HTML portal / fqdn-templated appliance
      URL). This is why ``_reject_unusable_entry`` exempts shipped-spec
      rows from the typed-/templated-upstream 422s below.
    * **Upstream fetch** — no ``spec_resource``: the historical shape,
      one ``SpecSource(uri=...)`` per ``upstream`` URL for the backend
      to fetch under the https guard.
    """
    if entry.spec_resource is not None:
        content = load_entry_spec(entry)
        return [SpecSource(uri=f"spec:{entry.spec_resource}", content=content)]
    return [SpecSource(uri=uri) for uri in (entry.upstream or ())]


def _parse_catalog_entry(catalog_entry: str) -> tuple[str, str]:
    """Split a ``"<product>/<version>"`` reference; raise 422 on a
    malformed shape.

    Mirrors the CLI's ``parseCatalogRef`` validation contract but
    runs server-side so REST-native clients get the same diagnostic
    without round-tripping through the CLI. Per T11 convention.
    """
    if "/" not in catalog_entry:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=build_catalog_entry_malformed_detail(catalog_entry=catalog_entry),
        )
    product_raw, _, version_raw = catalog_entry.partition("/")
    product = product_raw.strip()
    version = version_raw.strip()
    if not product or not version or "/" in version:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=build_catalog_entry_malformed_detail(catalog_entry=catalog_entry),
        )
    return product, version


def _reject_unusable_entry(
    *,
    catalog_entry: str,
    entry: ConnectorSpecEntry,
) -> None:
    """Reject typed-connector and fqdn-templated entries with
    structured 422s per T11 convention.

    A typed connector (``upstream is None``) has no ingestable spec;
    a fqdn-templated upstream (placeholder ``<...>`` characters) is
    appliance-served (NSX manager URL, vCenter FQDN) and the catalog
    can't dereference it server-side. Both surfaces refuse the catalog-
    driven shape and point the operator at the explicit-quadruple
    fallback documented in ``docs/cross-repo/connector-catalog.md``.

    A row carrying ``spec_resource`` (#1964 T1) is exempt: the spec
    ships as package data and is loaded inline, so neither a null nor a
    templated ``upstream`` blocks ingest — the whole point of the
    shipped-spec on-ramp is to serve products whose upstream the
    backend can't dereference.
    """
    if entry.spec_resource is not None:
        return
    if entry.upstream is None:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=build_catalog_entry_typed_connector_detail(
                catalog_entry=catalog_entry,
                product=entry.product,
                version=entry.version,
                impl_id=entry.impl_id,
            ),
        )
    templated = [url for url in entry.upstream if "<" in url or ">" in url]
    if templated:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "detail": "catalog_entry_templated_upstream",
                "catalog_entry": catalog_entry,
                "product": entry.product,
                "version": entry.version,
                "impl_id": entry.impl_id,
                "templated_upstream": templated,
                "message": (
                    f"catalog_entry_templated_upstream: {catalog_entry!r} "
                    f"upstream {templated!r} is fqdn-templated and cannot "
                    "be resolved server-side. Supply the concrete spec via "
                    "the explicit-quadruple shape "
                    "(product/version/impl_id/specs). "
                    "See docs/cross-repo/connector-catalog.md. "
                    "See docs/codebase/error-message-shape.md."
                ),
            },
        )


def _upstream_not_spec_http_exception(
    exc: UpstreamNotSpecError,
    *,
    catalog_entry: str | None,
) -> HTTPException:
    """Map :exc:`UpstreamNotSpecError` onto the 422 envelope shape.

    G0.15-T2 (#1211). The HTTP fetch succeeded (2xx) but the upstream
    URL returned non-spec content -- typically the Broadcom Developer
    Portal landing page for ``vmware/9.0`` and ``sddc-manager/9.0``,
    which serves HTML rather than OpenAPI YAML/JSON. Before this
    branch, the bytes fell through to the YAML decoder and surfaced
    as an opaque ``could not decode spec: ... line 33`` 400. The
    structured 422 carries the catalog_entry (when the request
    started as catalog-driven), the upstream URL, and the
    Content-Type so an agent / operator can branch on the diagnostic
    and switch to the explicit-quadruple shape with a local spec
    file. Extracted from the mapping helper below so its body stays
    inside the code-quality function-size budget.
    """
    if catalog_entry is not None:
        detail: dict[str, object] = build_catalog_entry_upstream_not_spec_detail(
            catalog_entry=catalog_entry,
            upstream_url=exc.upstream_url,
            content_type=exc.content_type,
        )
    else:
        detail = build_upstream_not_spec_detail(
            upstream_url=exc.upstream_url,
            content_type=exc.content_type,
        )
    return HTTPException(
        status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail=detail,
    )


def _spec_error_http_exception(
    exc: InvalidSpecError
    | UnsupportedSpecError
    | InvalidSchemaError
    | OpIdCollision
    | LlmOutputInvalid,
) -> HTTPException:
    """Map a parser-family ``SpecError`` onto the structured 400 envelope.

    #1610 — REST half of the MCP parity #1534 established. Every
    sibling is a caller-input mistake (wrong OpenAPI flavour, a
    structurally invalid document, a broken ``$ref``, colliding
    op-ids, a bad grouping-LLM response), so the 400 ``detail`` body
    carries the shared structured envelope from
    :mod:`~meho_backplane.operations.ingest.error_envelopes` instead
    of the bare ``str(exc)`` the route shipped before — a stable
    snake_case ``detail`` classifier the caller branches on without
    re-parsing prose, the rendered ``message``, and the per-class
    machine-resolvable fields (``op_ids`` + spec sources for
    :class:`OpIdCollision`, ``pass_name`` for
    :class:`LlmOutputInvalid`). The builders are the single source of
    truth shared with the MCP dispatch table
    (``raise_invalid_params_for_spec_error`` in
    ``mcp/tools/_connector_shared.py``), so the REST 400 ``detail``
    and the MCP ``-32602`` ``error.data`` member can't drift; the
    per-surface dispatch stays local because each surface funnels a
    different exception subset (REST intercepts the 422-mapped
    siblings earlier in the ``except`` chain).
    """
    if isinstance(exc, InvalidSchemaError):
        # InvalidSchemaError before InvalidSpecError — a broken $ref is the
        # narrower domain than a structurally invalid root document (same
        # ordering as the MCP dispatch table).
        detail = build_invalid_schema_detail(exc)
    elif isinstance(exc, InvalidSpecError):
        detail = build_invalid_spec_detail(exc)
    elif isinstance(exc, UnsupportedSpecError):
        detail = build_unsupported_spec_detail(exc)
    elif isinstance(exc, OpIdCollision):
        detail = build_op_id_collision_detail(exc)
    else:
        detail = build_llm_output_invalid_detail(exc)
    return HTTPException(http_status.HTTP_400_BAD_REQUEST, detail)


async def _run_ingest_with_http_mapping(
    *,
    service: IngestionPipelineService,
    body: IngestRequest,
    catalog_entry: str | None = None,
    spec_info_versions_compatible: tuple[str, ...] | None = None,
) -> IngestionPipelineResult:
    """Drive :meth:`IngestionPipelineService.ingest` and map domain errors to HTTP.

    Pre-condition: ``body`` is in the explicit-quadruple shape
    (``product`` / ``version`` / ``impl_id`` / ``specs`` populated).
    The catalog-driven shape is resolved upstream by
    :func:`_resolve_catalog_entry_if_set`; the asserts below pin the
    invariant so a future refactor that bypasses that helper trips
    at the boundary rather than landing a half-populated ingest.

    ``catalog_entry`` carries the operator's original
    ``"<product>/<version>"`` reference when the request started as
    the catalog-driven shape; ``None`` for explicit-quadruple
    requests. Used only on the :exc:`UpstreamNotSpecError` path so
    the 422 envelope can include the catalog reference
    (G0.15-T2 / #1211). The full exception-to-status table is the
    load-bearing contract documented at the top of the module.

    ``spec_info_versions_compatible`` is the catalog row's opt-in
    label-vs-spec compatibility range (G0.16-T5 #1307); ``None`` when
    the row has no opt-in or the caller used the explicit-quadruple
    shape. Forwarded verbatim to
    :meth:`IngestionPipelineService.ingest` so the cross-check inside
    ``_validate_spec_versions`` can widen the verbatim/major-band
    comparison.
    """
    assert body.product is not None, "post-resolution invariant: product must be set"
    assert body.version is not None, "post-resolution invariant: version must be set"
    assert body.impl_id is not None, "post-resolution invariant: impl_id must be set"
    try:
        # Write scope is the body-resolved ``tenant_id`` (``None`` =
        # built-in / global, #2085), matching the MCP surface's
        # omit-equals-global semantics. The route already 403'd a
        # cross-tenant UUID eagerly (#2208); the service-layer
        # ``authorize_scope`` re-check still maps PermissionError →
        # 403 below as defence-in-depth.
        return await service.ingest(
            product=body.product,
            version=body.version,
            impl_id=body.impl_id,
            specs=body.specs,
            base_url=body.base_url,
            tenant_id=body.tenant_id,
            dry_run=body.dry_run,
            spec_info_versions_compatible=spec_info_versions_compatible,
            auth_scheme=body.auth_scheme,
            auth_secret_fields=(
                tuple(body.auth_secret_fields) if body.auth_secret_fields is not None else None
            ),
        )
    except IngestedOperationsNotAccepted as exc:
        raise HTTPException(
            http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            build_ingested_ops_not_accepted_detail(exc),
        ) from exc
    except Exception as exc:
        _raise_ingest_http_error(exc, catalog_entry=catalog_entry)


def _raise_ingest_http_error(
    exc: Exception,
    *,
    catalog_entry: str | None,
) -> NoReturn:
    """Map an ``IngestionPipelineService.ingest`` failure onto an HTTP error.

    The single grep-friendly home for the ingest route's domain-error →
    status-code table (the full contract is documented at the top of the
    module). Each arm re-raises an :class:`HTTPException`; an exception that
    matches no arm is re-raised unchanged so it surfaces as a 500 rather
    than being silently swallowed.

    ``catalog_entry`` carries the operator's original ``"<product>/<version>"``
    reference when the request started as the catalog-driven shape; ``None``
    for explicit-quadruple requests. Used only on the
    :exc:`UpstreamNotSpecError` path so the 422 envelope can include the
    catalog reference (G0.15-T2 / #1211).
    """
    if isinstance(exc, LlmClientUnavailable):
        raise HTTPException(http_status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    if isinstance(exc, PermissionError):
        # Defence-in-depth — the route's _require_admin + the eager
        # authorize_scope gate (#2208) already reject this, but the
        # service-level guard might catch a cross-tenant write that
        # slipped through a future refactor.
        raise HTTPException(http_status.HTTP_403_FORBIDDEN, str(exc)) from exc
    if isinstance(exc, VersionMismatchError):
        # G0.9-T8 (#740). 422 (not 400) because the request was syntactically
        # valid but semantically refuses the spec-vs-label cross-check.
        # Detail builder is shared with the MCP path
        # (operations/ingest/error_envelopes.py, G0.9.1-T5 #777) so the REST
        # 422 body and the MCP -32602 ``data`` member can't drift.
        raise HTTPException(
            http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            build_version_mismatch_detail(exc),
        ) from exc
    if isinstance(exc, ProductImplIdMismatch | ImplIdEndsInDigitsError):
        # G0.27 / T3 (#1817). The round-trip guard moved from this route
        # into IngestionPipelineService.ingest so every entry point fails
        # closed; here we map the service exception onto the same 422
        # ``product_impl_id_mismatch`` envelope this route returned before.
        # Shared builder with the MCP -32602 path so the two can't drift.
        raise HTTPException(
            http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            build_connector_name_detail(exc),
        ) from exc
    if isinstance(exc, UncoveredVersionLabel):
        # G0.9-T9 (#741). Checked BEFORE the generic ValueError-family arm
        # below so the more-specific exception wins. Shared builder (same
        # parity rationale as the VersionMismatchError sibling above; #1624
        # closed this last bare arm).
        raise HTTPException(
            http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            build_uncovered_version_label_detail(exc),
        ) from exc
    if isinstance(exc, UpstreamNotSpecError):
        raise _upstream_not_spec_http_exception(exc, catalog_entry=catalog_entry) from exc
    if isinstance(exc, AttributesNotConfirmableError):
        # A pack's attributes overlay that differs from the floors. The
        # import wrote nothing; the body names the op id.
        raise HTTPException(
            http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            build_attributes_not_confirmable_detail(exc),
        ) from exc
    if isinstance(
        exc,
        (
            InvalidSpecError,
            UnsupportedSpecError,
            InvalidSchemaError,
            OpIdCollision,
            LlmOutputInvalid,
        ),
    ):
        # #1610 — structured envelope (shared builders), not bare str(exc);
        # see _spec_error_http_exception for the parity rationale.
        raise _spec_error_http_exception(exc) from exc
    if isinstance(exc, (yaml.YAMLError, JSONDecodeError)):
        # The parser passes malformed YAML / JSON bubble-up by design (per
        # parse_openapi's docstring) so the loader's structured error message
        # survives to the operator. Route maps to 400.
        raise HTTPException(
            http_status.HTTP_400_BAD_REQUEST,
            f"could not decode spec: {exc}",
        ) from exc
    if isinstance(exc, httpx.HTTPError):
        # HTTP(S) fetch failures for URL specs surface as ``httpx.HTTPError``
        # per :func:`parse_openapi`'s contract. 502 Bad Gateway is the closest
        # semantic fit: the operator's request is fine but an upstream the
        # route had to reach didn't respond cleanly.
        raise HTTPException(
            http_status.HTTP_502_BAD_GATEWAY,
            f"upstream spec fetch failed: {exc}",
        ) from exc
    # No arm matched — re-raise unchanged so an unexpected failure surfaces
    # as a 500 rather than being swallowed by the broad ``except`` above.
    raise exc


@router.get("", response_model=ConnectorListResponse)
async def list_endpoint(
    status: ConnectorStatusFilter | None = Query(default=None),
    operator: Operator = _require_operator,
) -> ConnectorListResponse:
    """List ingested connectors visible to the operator.

    Visibility scope (per
    :func:`list_ingested_connectors`): operator's-tenant rows +
    built-ins. The optional ``status`` filter narrows by aggregated
    review status; ``all`` (or omission) returns everything.

    Returns the unified ``{"items": [...], "next_cursor": null}`` list
    envelope per ``docs/codebase/api-shape-conventions.md`` §2 (#2338
    breaking pass — the response shape converged from the v0.8.0
    ``{"connectors": [...]}`` keyed shape onto the reference envelope;
    the ``?envelope=v2`` opt-in that bridged the migration was retired).
    Per-item ``tenant_id`` UUIDs render as JSON strings via FastAPI's
    ``response_model`` serialization. This listing is not
    cursor-paginated, so ``next_cursor`` is always ``null``.
    """
    items = await list_ingested_connectors(
        operator=operator,
        status=status,
    )
    return ConnectorListResponse(items=items, next_cursor=None)


@router.get("/catalog", response_model=CatalogListResponse)
async def catalog_endpoint(
    operator: Operator = _require_operator,
) -> CatalogListResponse:
    """Return the curated connector-spec catalog (Goal #214 on-ramp; #743).

    The catalog maps ``(product, version)`` to the recommended OpenAPI
    spec source(s) + the registered connector class that covers the
    version label. It is global, built-in reference data (not tenant-
    scoped), so operator role is the only gate; the read carries no
    tenant filter. The ``meho connector catalog list`` / ``ingest
    --catalog`` verbs (#915) consume this route — the CLI ships as a
    separate binary and cannot read the server's packaged catalog file.

    Declared before the ``/{connector_id}/...`` routes so the literal
    ``/catalog`` segment is matched ahead of the path-parameter
    patterns. Wrapped in ``{"catalog": [...]}`` for non-breaking paging
    room, mirroring the ``GET /`` list shape. Typed via
    ``response_model=CatalogListResponse`` so the OpenAPI contract for
    this public route declares the envelope + entry fields explicitly;
    unlike the ``GET /`` list route it has no per-row UUID-serialisation
    reason to stay an untyped object map.
    """
    return CatalogListResponse(catalog=load_catalog().entries)


def _legacy_tenant_copy_409(exc: LegacyTenantConnectorCopyError) -> HTTPException:
    """``409 connector_legacy_tenant_copy`` for an old tenant copy (#4889).

    Raised by the review / enable / disable / edit routes
    when the operator's tenant holds rows for the id only under a former
    product name. The copy can never be called, so the service refuses
    instead of falling back to the built-in row or answering the
    ``connector_not_ingested`` 404; the structured detail names the old
    copy and the ``prefer=legacy`` / ``DELETE`` way out. Same 409 class
    as the ambiguous-scope sibling: the id resolves, but not to a row the
    route may act on. The DELETE route needs no mapping — it removes the
    old copy.
    """
    return HTTPException(
        status_code=http_status.HTTP_409_CONFLICT,
        detail=build_connector_legacy_tenant_copy_detail(exc),
    )


def _not_ingested_404_if_registered(connector_id: str) -> HTTPException | None:
    """Structured ``connector_not_ingested`` 404 iff *connector_id* is a registered class (#137).

    Called when :meth:`ReviewService.get_review_payload` raises
    :class:`ConnectorNotFoundError` (no visible rows). Distinguishes a
    registered-but-not-ingested built-in — whose class *is* in the v2 registry
    but has zero descriptor rows — from a genuinely-unknown / cross-tenant id,
    mirroring ``/operations/groups``'s :func:`_require_dispatchable_connector`:

    * class registered → the same structured 404 ``/operations/groups`` emits
      (:func:`connector_not_ingested_404` with the shared
      :func:`next_step_for_registered_connector` hint) — returned here.
    * not registered (unknown, or a tenant-curated id whose class isn't in the
      registry) → ``None``, so the caller keeps the deliberate plain-string 404
      (the cross-tenant conflation is unchanged). Built-in class rows are global
      (``tenant_id IS NULL``, visible to every tenant), so "registered class +
      no visible rows" is genuinely not-ingested, never cross-tenant-hidden.

    A malformed / unrecognised ``connector_id`` parses to a triple no class
    is registered for → ``None`` → plain 404.
    """
    product, version, impl_id = parse_connector_id(connector_id)
    if not connector_class_registered(product=product, version=version, impl_id=impl_id):
        return None
    next_step = next_step_for_registered_connector(
        product=product, version=version, impl_id=impl_id
    )
    verb = next_step.verb if next_step is not None else "meho connector ingest …"
    return connector_not_ingested_404(
        ConnectorNotIngestedError(
            f"connector {connector_id!r} is registered but not yet ingested "
            f"(no operations to review). Run `{verb}` to populate its "
            f"operations, then retry.",
            connector_id=connector_id,
            next_step=next_step.model_dump(mode="json") if next_step is not None else None,
        )
    )


@router.get("/{connector_id}/review", response_model=ConnectorReviewPayload)
async def get_review_endpoint(
    connector_id: str,
    operator: Operator = _require_operator,
    prefer: ConnectorScopePreference | None = _PREFER_QUERY,
) -> ConnectorReviewPayload:
    """Return the full review payload for *connector_id*.

    Operator-level read: any operator can inspect a connector their
    tenant owns plus built-ins. Editing the payload requires
    ``tenant_admin`` via the PATCH routes. Cross-tenant /
    non-existent connector → 404 (the deliberate conflation). A label
    that resolves to a built-in-only row still returns 200 (the
    G0.13-T5 #1135 global fallback); a label that maps to **both** a
    tenant row and a built-in row → 409 ``connector_scope_ambiguous``
    with the candidate list (G0.26-T1 #1801).

    The optional ``prefer=tenant|builtin`` query param (G0.26-T? #2029)
    makes that 409 actionable: it resolves directly to the named scope
    and skips the ambiguity probe, so an operator who has both rows can
    target the tenant-curated one (``prefer=tenant``) or the built-in
    one (``prefer=builtin``). ``prefer=legacy`` shows the tenant's old
    copy stored under a former product name (#4889), the copy ``DELETE``
    removes first. Omitted → the fail-loud default.
    """
    service = ReviewService(operator)
    try:
        return await service.get_review_payload(
            connector_id,
            operator.tenant_id,
            prefer=prefer,
        )
    except (
        AmbiguousConnectorScopeError,
        LegacyTenantConnectorCopyError,
        ConnectorNotFoundError,
    ) as exc:
        raise _review_read_error(connector_id, exc) from exc


def _review_read_error(
    connector_id: str,
    exc: AmbiguousConnectorScopeError | LegacyTenantConnectorCopyError | ConnectorNotFoundError,
) -> HTTPException:
    """The HTTP error of a read that finds the connector like the review read."""
    if isinstance(exc, AmbiguousConnectorScopeError):
        # The label resolves to both a tenant row and a built-in row;
        # 409 (not 404) with a structured candidate list so the operator
        # disambiguates rather than getting a silent global pick (#1801).
        return HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=build_connector_scope_ambiguous_detail(exc),
        )
    if isinstance(exc, LegacyTenantConnectorCopyError):
        return _legacy_tenant_copy_409(exc)
    # #137: a registered-but-not-ingested built-in gets the structured
    # ``connector_not_ingested`` 404 (mirroring /operations/groups); a
    # genuinely-unknown / cross-tenant id keeps the plain-string 404.
    structured = _not_ingested_404_if_registered(connector_id)
    if structured is not None:
        return structured
    return HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail=str(exc))


#: The OpenAPI answer of the setup-file read: a JSON file, sent as a download.
#: Its ``422`` is FastAPI's one validation shape, also for a refused text.
_SETUP_FILE_RESPONSES: dict[int | str, dict[str, Any]] = {
    200: {
        "description": "The setup file (JSON). See docs/codebase/connector-setup-file.md.",
        "content": {"application/json": {"schema": {"type": "object"}}},
    },
}

#: A refused text answers ``422`` in the validation list shape: ``type``
#: ``setup_file_text_refused``, no ``loc``, and the sentence in ``msg``.
register_error(
    InstallValueInTextError,
    status=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
    type_tag="setup_file_text_refused",
    loc=(),
)


#: The role check of the operation detail read (``GET /api/v1/operations/{id}``),
#: the read that shows the agent instructions of an operation.
_AGENT_INSTRUCTIONS_CHECK = require_role(TenantRole.TENANT_ADMIN)


def _may_read_agent_instructions(operator: Operator) -> bool:
    """True when *operator* passes the role check of the operation detail read."""
    try:
        _AGENT_INSTRUCTIONS_CHECK(operator)
    except HTTPException:
        return False
    return True


@router.get(
    "/{connector_id}/setup-file",
    response_class=Response,
    responses=_SETUP_FILE_RESPONSES,
)
async def get_setup_file_endpoint(
    connector_id: str,
    operator: Operator = _require_operator,
    prefer: ConnectorScopePreference | None = _PREFER_QUERY,
) -> Response:
    """Return the setup file of the imported operations of *connector_id*.

    The file holds what people added after the import: groups and their
    texts, and per imported operation its group, texts, category, labels,
    a stricter risk level or approval, its on/off state and its nine
    attributes. It holds the SHA-256 of each API file, never the API file
    or its address, and no tenant id, login id, target or secret. The same
    stored state gives the same bytes. Typed operations are left out.

    The agent instructions of the operations are in the file only for a
    tenant Admin, as in the operation detail read. For an Operator the file
    leaves them out and its ``left_out`` field says so.

    The role and the way the connector is found are those of the review
    read, with the same ``409`` and ``404`` answers. A connector without
    imported operations answers ``404``. A text, a group key or an
    operation path that holds an API file address, the tenant id, a login
    id of one of the tenant's people or on the install rows of the
    connector, the name, id or secret path of one of the tenant's targets,
    or what looks like a credential answers ``422``. The answer is the
    validation list shape with ``type`` ``setup_file_text_refused`` and a
    ``msg`` that names the operation or group and the top-level field,
    never the value.
    """
    service = ReviewService(operator)
    try:
        content = await service.get_setup_file(
            connector_id,
            operator.tenant_id,
            prefer=prefer,
            with_agent_instructions=_may_read_agent_instructions(operator),
        )
    except (
        AmbiguousConnectorScopeError,
        LegacyTenantConnectorCopyError,
        ConnectorNotFoundError,
    ) as exc:
        raise _review_read_error(connector_id, exc) from exc
    except NoImportedOperationsError as exc:
        raise HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except InstallValueInTextError as exc:
        raise http_for(exc) from exc
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{setup_file_name(connector_id)}"'},
    )


@router.patch(
    "/{connector_id}/groups/{group_key}",
    status_code=http_status.HTTP_204_NO_CONTENT,
    response_class=Response,
    responses=CLASSIFICATION_PATCH_RESPONSES,
)
async def edit_group_endpoint(
    connector_id: str,
    group_key: str,
    body: EditGroupBody,
    operator: Operator = _require_admin,
) -> Response:
    """Edit a group's ``when_to_use`` / ``name`` overrides.

    At least one of the two body fields must be set; an empty body
    yields 400. Writes one ``meho_connector_edit_group`` audit row
    via the service layer. Returns 204 on success.

    ``category`` / ``labels`` (#6038) are a change of rights: sent alone,
    they ask for the change and answer ``202`` with the approval request
    id; a tenant admin must approve it in the web console. Sent with other fields: 400.
    """
    classification = classification_patch(
        {"connector": connector_id, "group": group_key},
        body,
        other_fields=("when_to_use", "name"),
    )
    if classification is not None:
        return await classification_request_response(operator, classification)
    service = ReviewService(operator)
    try:
        await service.edit_group(
            connector_id,
            group_key,
            tenant_id=operator.tenant_id,
            when_to_use=body.when_to_use,
            name=body.name,
        )
    except BuiltinConnectorWriteForbiddenError as exc:
        # A built-in (global) connector row is shared by every tenant, so
        # mutating it requires platform_admin, not tenant_admin alone
        # (#3616 parity). A plain tenant_admin hitting a built-in-only
        # label gets a typed 403 rather than the historical 404 conflation.
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=exc.detail,
        ) from exc
    except LegacyTenantConnectorCopyError as exc:
        raise _legacy_tenant_copy_409(exc) from exc
    except ConnectorNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)


@router.patch(
    "/{connector_id}/operations/{op_id:path}",
    response_model=EditOpResponse,
    responses=OP_PATCH_RESPONSES,
)
async def edit_op_endpoint(
    connector_id: str,
    op_id: str,
    body: EditOpBody,
    operator: Operator = _require_admin,
) -> EditOpResponse | JSONResponse:
    """Edit a per-op operator override.

    At least one of ``custom_description`` / ``safety_level`` /
    ``requires_approval`` / ``is_enabled`` must be set; an empty
    body yields 400. Writes one ``meho_connector_edit_op`` audit
    row. Returns 200 with an :class:`EditOpResponse` on success.

    G0.23-T4 (#1630) promoted the route from 204 No Content to 200
    so enable-time advisories have a structured wire home:
    ``is_enabled=true`` on an op whose resolved connector is the
    unconfigured ingest auto-shim returns
    ``warnings=[{code='unreplaced_auto_shim', ...}]`` — the edit
    still lands (warnings never block the write), but the operator
    learns about the guaranteed dispatch dead end here instead of
    one ``call_operation`` later. The sibling ``edit_group`` route
    stays at 204 — it has no advisory to carry.

    The ``op_id`` path parameter uses the ``:path`` converter so
    operations whose natural key contains slashes
    (``"GET:/repos/{owner}/{repo}/issues"``) round-trip without
    URL-encoding the colon-prefixed path segment.

    ``safety_level`` / ``requires_approval`` are stored as an operator
    override (#4711), after an admin approves the edit in the web console
    (see below). A tenant admin who asks to turn approval off gets ``403``;
    a level below the classification, a missing reason or a destructive
    operation gets ``400``.

    ``category`` / ``labels`` (#6038) are a change of rights: sent alone,
    they ask for the change and answer ``202`` with the approval request
    id; a tenant admin must approve it in the web console. Sent with other fields: 400.

    A PATCH that sets ``safety_level`` or
    ``requires_approval`` waits as a whole, also its ``custom_description``
    and ``is_enabled``: ``202`` with the approval request id, after the
    checks above. The ask needs no fresh sign-in: the click in the web
    console is the proof. A caller who is not a person gets ``403``.
    """
    classification = classification_patch(
        {"connector": connector_id, "op": op_id},
        body,
        other_fields=(
            "custom_description",
            "safety_level",
            "requires_approval",
            "is_enabled",
            "reason",
        ),
    )
    if classification is not None:
        return await classification_request_response(operator, classification)
    if edit_waits(body):
        params = op_edit_params(connector_id, op_id, body, operator)
        return await _ask_policy_edit(operator, POLICY_OP_EDIT_OP_ID, params)
    return await apply_op_edit(connector_id, op_id, body, operator)


async def _ask_policy_edit(operator: Operator, op_id: str, params: dict[str, Any]) -> JSONResponse:
    """Ask for a risk level / approval edit or removal that waits.

    The checks of the edit run first and map to the same HTTP errors as
    an edit that runs at once. A caller who is not a person gets ``403``.
    """
    try:
        result, card = await request_policy_edit(operator, op_id, params)
    except PolicyEditAskRefused as exc:
        raise HTTPException(status_code=http_status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except BuiltinConnectorWriteForbiddenError as exc:
        raise HTTPException(status_code=http_status.HTTP_403_FORBIDDEN, detail=exc.detail) from exc
    except LegacyTenantConnectorCopyError as exc:
        raise _legacy_tenant_copy_409(exc) from exc
    except (ConnectorNotFoundError, OverrideNotFoundError) as exc:
        raise HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except OpPolicyEditError as exc:
        raise _policy_edit_http_error(exc) from exc
    except ValueError as exc:
        raise HTTPException(status_code=http_status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return policy_edit_answer(result, card)


async def apply_op_edit(
    connector_id: str,
    op_id: str,
    body: EditOpBody,
    operator: Operator,
    *,
    prefer: ConnectorScopePreference | None = None,
    one_copy_only: bool = False,
    in_no_group_only: bool = False,
) -> EditOpResponse:
    """Run one per-op edit and map service errors to HTTP errors.

    Shared by the REST route and the console (which calls it in-process
    with the login of its session, #4711).
    The console names the copy the person picked with *prefer*, as on the
    review read, and sets *one_copy_only*: an edit that names no copy of an
    id stored in more than one copy is refused with ``409``. The switch of
    an operation in no group sets *in_no_group_only*: an operation that is
    in a group at the moment of the write is refused with ``400``.
    """
    service = ReviewService(operator)
    # Forward custom_description only when the operator supplied one. The
    # REST body cannot express a null-clear (EditOpBody.custom_description
    # is min_length=1, #2488 out-of-scope), so an absent value must fall
    # through to the service's _UNSET "leave unchanged" default rather
    # than a bare None — which the service now reads as an explicit
    # clear-to-NULL (the MCP tool's null-clear path).
    edit_op_overrides: dict[str, Any] = {
        "safety_level": body.safety_level,
        "requires_approval": body.requires_approval,
        "is_enabled": body.is_enabled,
        "reason": body.reason,
        "prefer": prefer,
        "one_copy_only": one_copy_only,
        "in_no_group_only": in_no_group_only,
    }
    if body.custom_description is not None:
        edit_op_overrides["custom_description"] = body.custom_description
    try:
        warnings = await service.edit_op(
            connector_id,
            op_id,
            tenant_id=operator.tenant_id,
            **edit_op_overrides,
        )
    except BuiltinConnectorWriteForbiddenError as exc:
        # A built-in (global) connector row is shared by every tenant, so
        # mutating it requires platform_admin, not tenant_admin alone
        # (#3616 parity). A plain tenant_admin hitting a built-in-only
        # label gets a typed 403 rather than the historical 404 conflation.
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=exc.detail,
        ) from exc
    except LegacyTenantConnectorCopyError as exc:
        raise _legacy_tenant_copy_409(exc) from exc
    except AmbiguousConnectorScopeError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=build_connector_scope_ambiguous_detail(exc),
        ) from exc
    except ConnectorNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except OpPolicyEditError as exc:
        raise _policy_edit_http_error(exc) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return EditOpResponse(warnings=warnings)


def _policy_edit_http_error(exc: OpPolicyEditError) -> HTTPException:
    """Map a refused risk level / approval edit to its HTTP error (#4711)."""
    detail = f"{exc.code}: {exc}"
    if exc.code == "needs_fresh_sign_in":
        return fresh_sign_in_challenge(detail)
    if exc.code == "approval_off_needs_platform_admin":
        return HTTPException(status_code=http_status.HTTP_403_FORBIDDEN, detail=detail)
    return HTTPException(status_code=http_status.HTTP_400_BAD_REQUEST, detail=detail)


_override_tenant_query = Query(
    default=None,
    description=(
        "The tenant whose override to remove. Leave it out for the install-wide "
        "override. Name only the tenant you act in."
    ),
)
_override_reason_query = Query(
    default=None,
    min_length=1,
    max_length=1024,
    description=(
        "Why you remove it; written to the audit row. Required when the removal ends approval."
    ),
)


@router.delete(
    "/{connector_id}/operation-overrides/{op_id:path}",
    status_code=http_status.HTTP_202_ACCEPTED,
    response_model=ClassificationRequestResponse,
)
async def remove_op_override_endpoint(
    connector_id: str,
    op_id: str,
    tenant_id: UUID | None = _override_tenant_query,
    reason: str | None = _override_reason_query,
    operator: Operator = _require_admin,
) -> JSONResponse:
    """Ask to remove one operator override of a risk level or approval flag.

    The override is the one ``GET /api/v1/connectors/operation-overrides``
    lists for ``connector_id``, ``op_id`` and ``tenant_id`` (none for the
    install-wide one). The caller names an override of the tenant they act
    in, or the install-wide one: an ask that names another tenant's
    override gets ``403``. The checks of the removal run before anything
    waits: a removal that ends approval in that scope needs
    ``platform_admin`` (``403``) and a ``reason`` (``400``), like turning
    approval off. ``404`` when there is no such override.

    The removal waits: ``202`` with the approval request id. An admin
    approves it in the web console; only a platform admin approves one that
    ends approval or removes the install-wide override. The ask needs no
    fresh sign-in: the click in the web console is the proof. The approved
    run writes one ``meho_connector_edit_op`` audit row.
    """
    params = remove_override_params(connector_id, op_id, tenant_id, reason)
    return await _ask_policy_edit(operator, POLICY_OP_REMOVE_OVERRIDE_OP_ID, params)


@router.post(
    "/{connector_id}/enable",
    status_code=http_status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def enable_endpoint(
    connector_id: str,
    operator: Operator = _require_admin,
) -> Response:
    """Transition every group in *connector_id* to ``enabled``.

    Idempotent: a re-call against a fully-enabled connector writes
    no audit row and returns 204. State-machine guards apply (see
    :meth:`ReviewService.enable_connector`); a forbidden source
    state yields 409.
    """
    service = ReviewService(operator)
    try:
        await service.enable_connector(
            connector_id,
            tenant_id=operator.tenant_id,
        )
    except BuiltinConnectorWriteForbiddenError as exc:
        # A built-in (global) connector row is shared by every tenant, so
        # mutating it requires platform_admin, not tenant_admin alone
        # (#3616 parity). A plain tenant_admin hitting a built-in-only
        # label gets a typed 403 rather than the historical 404 conflation.
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=exc.detail,
        ) from exc
    except LegacyTenantConnectorCopyError as exc:
        raise _legacy_tenant_copy_409(exc) from exc
    except ConnectorNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except InvalidStateTransitionError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except UncoveredVersionLabel as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=build_uncovered_version_label_detail(exc),
        ) from exc
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)


@router.post(
    "/{connector_id}/enable-reads",
    status_code=http_status.HTTP_410_GONE,
    response_class=Response,
    responses={410: {"description": READS_BY_VERB_REFUSAL}},
)
async def enable_reads_endpoint(
    connector_id: str,
    operator: Operator = _require_admin,
) -> Response:
    """Refuse "switch on all reads by verb" with ``410``.

    MEHO no longer decides by the HTTP verb. A person confirms the
    attributes of each group (``POST /{id}/groups/{group_key}/confirm-attributes``)
    and switches on a group or an operation by hand. The refusal writes one
    ``meho_connector_enable_reads`` audit row with ``outcome: refused``;
    nothing is switched on.
    """
    try:
        await ReviewService(operator).enable_reads(connector_id)
    except ReadsByVerbRetiredError as exc:
        raise HTTPException(status_code=http_status.HTTP_410_GONE, detail=str(exc)) from exc


@router.post(
    "/{connector_id}/disable",
    status_code=http_status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def disable_endpoint(
    connector_id: str,
    operator: Operator = _require_admin,
) -> Response:
    """Transition every group in *connector_id* to ``disabled``.

    Idempotent and state-machine-guarded — same shape as the enable
    handler.
    """
    service = ReviewService(operator)
    try:
        await service.disable_connector(
            connector_id,
            tenant_id=operator.tenant_id,
        )
    except BuiltinConnectorWriteForbiddenError as exc:
        # A built-in (global) connector row is shared by every tenant, so
        # mutating it requires platform_admin, not tenant_admin alone
        # (#3616 parity). A plain tenant_admin hitting a built-in-only
        # label gets a typed 403 rather than the historical 404 conflation.
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=exc.detail,
        ) from exc
    except LegacyTenantConnectorCopyError as exc:
        raise _legacy_tenant_copy_409(exc) from exc
    except ConnectorNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except InvalidStateTransitionError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)


@router.delete(
    "/{connector_id}",
    status_code=http_status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def delete_endpoint(
    connector_id: str,
    operator: Operator = _require_admin,
) -> Response:
    """Delete *connector_id* — rows under the operator's tenant + the ingest shim.

    G0.25-T2 (#1700): clean-up surface for the zero-op registry stubs
    aborted ingests leave behind, and for removing an unwanted
    ingested connector outright. Removes the connector's
    ``endpoint_descriptor`` + ``operation_group`` rows and writes one
    ``meho_connector_delete`` audit row in the same transaction; when
    no rows remain for the triple under any scope, the
    auto-registered ``GenericRestConnector`` shim is also popped from
    the v2 registry (hand-coded connector classes are never
    deregistered). A zero-op stub — registered class, no rows — is
    deletable here too: that delete is registry-only.

    Tenant scoping (#1699 contract): this route exposes **no**
    ``tenant_id`` parameter — the delete scope is always the calling
    operator's tenant from the JWT. Built-in / global connectors
    (``tenant_id IS NULL`` rows) are deleted via the MCP sibling
    ``meho_connector_delete`` with ``tenant_id`` omitted, which needs
    ``platform_admin`` because every tenant shares those rows. Unknown
    ids, cross-tenant probes, and rows
    visible only under a scope this route cannot name all collapse
    into the same 404 the other connector routes use; a repeat
    DELETE therefore returns 404 once the first one landed.

    A connector that something still uses is not deleted (#5027): the
    route answers ``409`` with the ``connector_in_use`` detail, which
    lists each sensor, runbook template, hosted agent, schedule, waiting
    approval or queued operation run (kind, id, name, operation).

    A connector that still has enabled operations is deleted anyway —
    the advisory is deliberate, not an error: it surfaces as the
    ``connector_delete_enabled_ops`` structured log event plus the
    audit payload's ``enabled_operations_deleted`` count. The wire
    response stays ``204 No Content`` per the task contract, so the
    structured warning body lives on the MCP sibling (the
    ``edit_op`` 200-promotion precedent from #1630 remains available
    if a REST wire home is ever needed). Re-ingesting the same triple
    afterwards re-registers the connector from scratch.
    """
    service = ReviewService(operator)
    try:
        await service.delete_connector(
            connector_id,
            tenant_id=operator.tenant_id,
        )
    except ConnectorInUseError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=dict(exc.detail),
        ) from exc
    except ConnectorNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)
