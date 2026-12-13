# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Ingest-pipeline MCP tools for the connector admin surface.

Two tools under the ``meho_connector_*`` namespace that drive the
spec-ingestion pipeline + its async job offload:

* ``meho_connector_ingest`` — run the ingest pipeline. **tenant_admin**.
* ``meho_connector_ingest_status`` — poll an async ingest job. **operator**.

The review / edit / state-machine tools (``list`` / ``review`` /
``edit_group`` / ``edit_op`` / ``enable`` / ``disable``) live in the
sibling :mod:`meho_backplane.mcp.tools.connector_admin` module; the two
files split the seven-plus-one admin tools by responsibility (pipeline
vs. review) so neither grows past the code-quality file-size budget.
Both import the shared schema snippets + coercion helpers from
:mod:`meho_backplane.mcp.tools._connector_shared`.

Async ingest offload (#1531)
============================

A real (``dry_run=false``) ingest of a real-world vendor OpenAPI spec
(SDDC Manager 9.0, ~375 ops; vmware/9.0, 1275 ops) runs the parser +
register + LLM-grouping pipeline for tens of seconds. Run inline on the
MCP request, that blocks past the agent's tool-call deadline and the
call times out with no handle to recover the result — the register +
grouping phases still commit in their own sessions (no work is lost),
but the agent can't confirm the connector populated.

This tool carries the #1303 REST async-202 offload to the MCP surface,
reusing the same in-memory
:class:`~meho_backplane.operations.ingest.IngestJobRegistry` +
:func:`~meho_backplane.operations.ingest.run_ingest_job` the REST route
drives. With ``async=true`` (and ``dry_run=false``) the handler creates
a job row, fires the pipeline off the request via
:func:`asyncio.create_task`, and returns an
:class:`~meho_backplane.operations.ingest.IngestJobHandle` immediately;
the agent polls ``meho_connector_ingest_status`` to completion. A run
started over MCP is poll-able over the REST
``GET /api/v1/connectors/ingest/jobs/{job_id}`` endpoint and vice versa
— the shared registry is the single source of truth, the same
cross-surface property :mod:`meho_backplane.mcp.tools.agent_runs` has
for agent runs (#811).

``dry_run=true`` and ``async=false`` keep the existing **inline** shape
— the pipeline runs on the request and the full
:class:`~meho_backplane.operations.ingest.IngestResponse` returns
synchronously. ``dry_run`` is the fast path (no embedding, no LLM
grouping, every write rolled back); small-spec callers and CI fixtures stay synchronous by leaving
``async`` unset. ``async`` is ignored on the dry-run path, mirroring
the REST route.

Error mapping
=============

Every typed ``SpecError`` sibling the pipeline raises is a caller-input
validation error that surfaces as JSON-RPC ``-32602`` with the shared
structured detail on ``error.data`` (the #777 envelope pattern,
completed for the sibling set in #1534):
``VersionMismatchError`` / ``UncoveredVersionLabel`` (version-vs-label
mistakes), ``UpstreamNotSpecError`` (URL served HTML, not a spec),
``UnsupportedSpecError`` (Swagger 2.0 / OpenAPI 4.x / cross-document
``$ref``), ``InvalidSpecError`` (not a structurally valid spec),
``InvalidSchemaError`` (broken ``$ref`` / schema), ``OpIdCollision``
(two ops share an ``op_id``), ``LlmOutputInvalid`` (grouping LLM
returned invalid output), and ``ProductImplIdMismatch`` (#1817 — the
supplied ``product`` doesn't round-trip its ``connector_id``; the
service-layer round-trip guard reaches this tool now, so the divergence
surfaces as a structured ``-32602`` instead of silently persisting a
non-dispatchable shadow row). Before #1534 only the first two were caught;
the rest fell through to the dispatcher's generic ``except Exception``
and surfaced as a bare ``-32603 "internal error: <ClassName>"`` with
``str(exc)`` discarded — the MCP↔REST asymmetry #1534 closes (REST
already attached the detail). These are only catchable on the
**inline** path — the async path has already returned a handle by the
time the pipeline raises, so a failure there flips the job to
``failed`` and the diagnostic surfaces via ``error`` / ``error_class``
on the ``meho_connector_ingest_status`` response (same trade-off the
REST async path makes). A missing / cross-tenant job id on the poll
tool surfaces as ``-32602`` ``ingest_job_not_found``.

One deliberate exception to the async-failures-surface-on-the-poll
trade-off: a foreign ``tenant_id`` (neither omitted/``null`` nor the
operator's own tenant) is rejected **eagerly on both paths** (#2214,
the MCP twin of REST #2208). The handler runs the shared scope
predicate :meth:`IngestionPipelineService.authorize_scope` before the
inline/async branch split — before the async path mints its job row —
and maps the :class:`PermissionError` onto a structured ``-32602``
(MCP's only handler-error channel; there is no HTTP-403 on this
transport). Without the eager check the async path returned a
success-shaped handle plus a ``failed`` job minted under the *foreign*
scope, which the caller's poll could never see (the job read gate is
tenant-scoped), and the sync path's :class:`PermissionError` fell
through the dispatcher's generic ``except Exception`` as an opaque
``-32603 "internal error: PermissionError"`` with the message
discarded. The service-layer re-check inside :meth:`ingest` stays as
defence-in-depth.
"""

from __future__ import annotations

import asyncio
from typing import Any, Final
from uuid import UUID

import structlog

from meho_backplane.api.v1.connectors_ingest import get_llm_client_factory
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.profile import NAMED_AUTH_SCHEMES
from meho_backplane.mcp.registry import ToolDefinition, ToolSurface, register_mcp_tool
from meho_backplane.mcp.server import McpInvalidParamsError, McpPermissionDeniedError
from meho_backplane.mcp.tools._connector_shared import (
    _OP_CLASS_READ,
    _OP_CLASS_WRITE,
    _TENANT_ID_PROPERTY,
    SPEC_ERROR_TYPES,
    _coerce_tenant_id,
    _model_dump_json_safe,
    raise_invalid_params_for_spec_error,
)
from meho_backplane.operations._ingested_owner import (
    IngestedOperationsNotAccepted,
    build_ingested_ops_not_accepted_detail,
)
from meho_backplane.operations.ingest import (
    IngestionPipelineResult,
    IngestionPipelineService,
    IngestJob,
    IngestJobHandle,
    IngestJobNotFoundError,
    IngestJobStatusResponse,
    IngestRequest,
    SpecSource,
    get_job_registry,
    run_ingest_job,
)
from meho_backplane.operations.ingest.source_replacement import stored_specs
from meho_backplane.operations.ingest.version_labels import (
    UnknownVersionLabelError,
    assert_version_label_known,
    build_unknown_version_label_detail,
)

__all__: list[str] = []

_log = structlog.get_logger(__name__)


#: Strong references to in-flight background tasks. Python's
#: :func:`asyncio.create_task` does not retain its tasks; without an
#: external reference the garbage collector can drop the task
#: mid-execution. Cleared by each task's completion callback so a
#: steady stream of async ingests doesn't grow the set unbounded.
#: Mirrors the REST route's ``_background_tasks`` map
#: (:mod:`meho_backplane.api.v1.connectors_ingest`); the MCP surface
#: keys by the task itself (a ``set``) rather than by job id because
#: the MCP path has no cancel-by-id verb yet.
_background_tasks: set[asyncio.Task[None]] = set()


# ---------------------------------------------------------------------------
# meho_connector_ingest
# ---------------------------------------------------------------------------


def _build_ingest_request(arguments: dict[str, Any]) -> IngestRequest:
    """Translate the JSON-Schema-validated MCP arguments into an IngestRequest.

    The MCP path always constructs the explicit-quadruple shape (the
    JSON-Schema layer doesn't expose ``catalog_entry`` — that lives
    only on the REST surface today), so product / version / impl_id are
    guaranteed non-None after validation. The asserts pin the invariant
    for mypy after the schema's optional typing widened to support the
    REST ``catalog_entry`` shape (G0.14-T9 / #1150).

    Each ``specs[*]`` entry carries a required ``uri`` (the audit label)
    and an optional ``content`` string (#2326). When ``content`` is set,
    it is passed straight to :attr:`SpecSource.content`, so the pipeline
    uses the inline bytes verbatim and skips the fetch — the same on-ramp
    the CLI upload uses (:func:`_catalog_entry_specs` /
    ``meho connector ingest --spec file://…`` reads the file client-side
    and posts the bytes here, #1535). This lets an MCP-driven flow ingest
    an appliance-served or hand-authored spec that has no public https URL
    (NSX, VCFA) without publishing it to a gist purely to satisfy the
    fetcher; the ``uri`` stays the audit label the origin classification
    reads (a non-``spec:`` label with inline content classifies as
    ``inline``, matching the CLI upload). ``file://`` on a **content-less**
    ``uri`` is still rejected by the fetch-path scheme guard — inline
    content is the supported private-spec path, not a co-located
    filesystem fetch (the task's out-of-scope deployment-topology
    question).
    """
    request = IngestRequest(
        product=arguments["product"],
        version=arguments["version"],
        impl_id=arguments["impl_id"],
        specs=[
            SpecSource(uri=spec["uri"], content=spec.get("content")) for spec in arguments["specs"]
        ],
        base_url=arguments.get("base_url"),
        dry_run=bool(arguments.get("dry_run", False)),
        # #2289: an operator-selected named auth scheme (+ optional secret-field
        # NAMES) stamps a dispatchable profiled connector instead of the bare
        # shim. Left unset (the common path) keeps the bare-shim behaviour. The
        # closed-set / reserved-scheme rejection happens in the IngestRequest
        # Literal below, surfacing as a -32602 invalid_params on a bad value.
        auth_scheme=arguments.get("auth_scheme"),
        auth_secret_fields=arguments.get("auth_secret_fields"),
    )
    assert request.product is not None
    assert request.version is not None
    assert request.impl_id is not None
    return request


async def _ingest_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    """Run the full T1 + T2 + T3 ingest pipeline (inline or async).

    Translates the MCP arguments into the canonical
    :class:`IngestRequest` and delegates to
    :meth:`IngestionPipelineService.ingest`. The handler reads the
    **active** LLM-client factory via
    :func:`meho_backplane.api.v1.connectors_ingest.get_llm_client_factory`,
    so it shares the production factory FastAPI lifespan startup installs
    rather than pinning the fail-closed default (#1386).

    ``async=true`` (and ``dry_run=false``) returns an
    :class:`IngestJobHandle` immediately and runs the pipeline off the
    request (#1531). ``dry_run=true`` / ``async=false`` keep the inline
    shape and return the canonical :class:`IngestResponse`.
    """
    request = _build_ingest_request(arguments)
    tenant_id = _coerce_tenant_id(arguments.get("tenant_id"))
    service = IngestionPipelineService(
        operator,
        llm_client_factory=get_llm_client_factory(),
    )
    # Eager tenant-scope gate, before the inline/async branch split —
    # the MCP twin of the REST route's ``_authorize_write_scope_or_403``
    # (#2208): the async branch below mints a job row and detaches the
    # pipeline before the service-layer check would run, so the check
    # must fire here for a foreign ``tenant_id`` to fail synchronously
    # with a structured error instead of a success-shaped handle plus an
    # unpollable ``failed`` job (#2214).
    _authorize_write_scope_or_invalid_params(service, tenant_id)
    try:
        # Each mark once per request, off the event loop; the service keeps them.
        specs = await asyncio.to_thread(stored_specs, request.specs)
    except SPEC_ERROR_TYPES as exc:
        raise_invalid_params_for_spec_error(exc)
    request = request.model_copy(update={"specs": specs})
    # A label that the connector's rules in code do not know is refused
    # here, before the async branch makes a job; the service checks it again.
    try:
        assert_version_label_known(
            product=str(request.product),
            version=str(request.version),
            impl_id=str(request.impl_id),
        )
    except UnknownVersionLabelError as exc:
        raise McpInvalidParamsError(str(exc), data=build_unknown_version_label_detail(exc)) from exc
    except SPEC_ERROR_TYPES as exc:
        raise_invalid_params_for_spec_error(exc)
    # Async offload only when the operator opted in *and* this is a real
    # write — ``dry_run`` runs the register step and rolls it back, with
    # no embedding and no grouping, so it stays inline and ``async`` is
    # ignored there (mirrors the REST route).
    if bool(arguments.get("async", False)) and not request.dry_run:
        return await _spawn_async_ingest(
            service=service,
            request=request,
            operator=operator,
            tenant_id=tenant_id,
        )
    return await _run_inline_ingest(
        service=service,
        request=request,
        tenant_id=tenant_id,
    )


def _authorize_write_scope_or_invalid_params(
    service: IngestionPipelineService,
    tenant_id: UUID | None,
) -> None:
    """Eager tool-level tenant-scope gate for both ingest paths (#2214).

    The MCP twin of the REST route's ``_authorize_write_scope_or_403``
    (#2208): runs the shared scope predicate
    :meth:`IngestionPipelineService.authorize_scope` before the
    inline/async branch split so a foreign ``tenant_id`` fails the same
    request the same way on both paths — synchronously, before the
    async path creates its job row or detaches the pipeline task.

    The denial maps onto :class:`McpPermissionDeniedError` (JSON-RPC
    ``-32602``, so it still writes a decision row once the wrapper rows
    are retired, #3757) carrying the shared :class:`PermissionError` message
    verbatim — the same string the REST 403's plain ``detail`` carries,
    so the cross-surface diagnostic can't drift. MCP tools return
    errors in-envelope (there is no HTTP-403 on this transport); the
    dispatcher's audit projection classifies the post-dispatch
    ``McpInvalidParamsError`` as a 403 "denied" status (#1481), so the
    audit row still records an authorization denial. Before this gate,
    the sync path's :class:`PermissionError` degraded to an opaque
    ``-32603 "internal error: PermissionError"`` via the dispatcher's
    generic catch-all, and the async path minted a ``failed`` job under
    the foreign scope that the caller's tenant-scoped poll could never
    see. The service-layer re-check inside :meth:`ingest` stays as
    defence-in-depth.
    """
    try:
        service.authorize_scope(tenant_id)
    except PermissionError as exc:
        raise McpPermissionDeniedError(str(exc)) from exc


async def _run_inline_ingest(
    *,
    service: IngestionPipelineService,
    request: IngestRequest,
    tenant_id: UUID | None,
) -> dict[str, Any]:
    """Run the pipeline on the request and return the canonical IngestResponse.

    The inline path is the pre-#1531 behaviour, preserved verbatim for
    ``dry_run=true`` and ``async=false`` callers (no regression). Every
    typed ``SpecError`` sibling the pipeline raises is a caller-input
    mistake — the supplied spec is the wrong OpenAPI flavour, isn't a
    valid spec, served HTML instead of YAML/JSON, collides op-ids, or
    drove the grouping LLM to invalid output — so each maps to JSON-RPC
    ``-32602 Invalid Params`` with the shared structured detail on
    ``error.data`` (the #777 envelope pattern, completed for the sibling
    set in #1534). Before #1534 only ``VersionMismatchError`` /
    ``UncoveredVersionLabel`` were caught here; the rest fell through to
    the dispatcher's generic ``except Exception`` and surfaced as a bare
    ``-32603 "internal error: <ClassName>"`` with ``str(exc)`` discarded,
    while the REST surface carried the detail — the MCP↔REST asymmetry
    this closes. The shared builders in
    :mod:`operations/ingest/error_envelopes` are the single source of
    truth so the REST 4xx envelope and the MCP ``error.data`` member
    can't drift. (The **async** path can't catch these — the handle has
    already returned by the time the pipeline raises — so there a failure
    flips the job to ``failed`` and surfaces via ``error`` /
    ``error_class`` on the ``ingest_status`` poll, the same trade-off the
    REST async path makes.)
    """
    assert request.product is not None
    assert request.version is not None
    assert request.impl_id is not None
    try:
        result = await service.ingest(
            product=request.product,
            version=request.version,
            impl_id=request.impl_id,
            specs=request.specs,
            base_url=request.base_url,
            tenant_id=tenant_id,
            dry_run=request.dry_run,
            auth_scheme=request.auth_scheme,
            auth_secret_fields=(
                tuple(request.auth_secret_fields)
                if request.auth_secret_fields is not None
                else None
            ),
        )
    except IngestedOperationsNotAccepted as exc:
        raise McpInvalidParamsError(
            str(exc), data=build_ingested_ops_not_accepted_detail(exc)
        ) from exc
    except SPEC_ERROR_TYPES as exc:
        # The whole typed SpecError sibling set maps onto JSON-RPC -32602
        # with the shared structured ``data`` envelope; the dispatch table
        # lives in ``_connector_shared`` next to the exception tuple so the
        # two can't drift (#1534, completing the #777 pattern).
        raise_invalid_params_for_spec_error(exc)
    ingestion_model, grouping_model = result.to_api_models()
    # Build the canonical IngestResponse shape manually — the explicit
    # dict here is the same wire contract the REST router emits.
    return {
        "ingestion": ingestion_model.model_dump(mode="json"),
        "grouping": (
            grouping_model.model_dump(mode="json") if grouping_model is not None else None
        ),
    }


async def _spawn_async_ingest(
    *,
    service: IngestionPipelineService,
    request: IngestRequest,
    operator: Operator,
    tenant_id: UUID | None,
) -> dict[str, Any]:
    """Create a job row, fire the pipeline off the request, return a handle.

    Carries the #1303 REST async-202 offload onto the MCP surface
    (#1531). Reuses the shared :class:`IngestJobRegistry` +
    :func:`run_ingest_job` the REST route drives, so a run started over
    MCP is poll-able over REST and vice versa. The handle returns
    immediately — well inside the agent's tool-call deadline — and the
    long-running parse + register + LLM-grouping pass runs in a
    background :func:`asyncio.create_task` (not the request).

    The job is scoped to the operator's tenant; the poll tool applies
    the same cross-tenant 404 conflation. A typed caller-input failure
    (version mismatch / uncovered label) raised by the pipeline now
    flips the job to ``failed`` and surfaces via the poll response's
    ``error`` / ``error_class`` rather than as an inline ``-32602`` —
    the same trade-off the REST async path documents.

    ``request`` is already in the explicit-quadruple shape — its
    product / version / impl_id are non-None (proven at construction by
    :func:`_build_ingest_request`). :meth:`IngestJobRegistry.create`
    takes ``str | None`` for those descriptors, so no re-assert is
    needed here; the closure's stricter :meth:`ingest` call carries the
    ``# type: ignore`` that pins the runtime guarantee for mypy.

    Pre-condition (#2214, mirroring REST #2208): the handler has
    already run :meth:`IngestionPipelineService.authorize_scope`
    against ``tenant_id`` via
    :func:`_authorize_write_scope_or_invalid_params`, so the job row
    minted below is always in a scope the caller may poll. Callers must
    not reach this helper with an unauthorised foreign scope — the job
    read gate is tenant-scoped, and a foreign-scoped job row is
    invisible to the caller (the handle-then-unpollable-failure this
    task fixed).
    """
    registry = get_job_registry()
    job = await registry.create(
        operator_sub=operator.sub,
        tenant_id=tenant_id,
        catalog_entry=None,  # the MCP path is always explicit-quadruple
        product=request.product,
        version=request.version,
        impl_id=request.impl_id,
        spec_uris=[spec.uri for spec in request.specs],
    )

    async def _pipeline_call() -> IngestionPipelineResult:
        return await service.ingest(
            product=request.product,  # type: ignore[arg-type]
            version=request.version,  # type: ignore[arg-type]
            impl_id=request.impl_id,  # type: ignore[arg-type]
            specs=request.specs,
            base_url=request.base_url,
            tenant_id=tenant_id,
            dry_run=False,
            auth_scheme=request.auth_scheme,
            auth_secret_fields=(
                tuple(request.auth_secret_fields)
                if request.auth_secret_fields is not None
                else None
            ),
        )

    # ``asyncio.create_task`` (not the request itself) so the work
    # survives the tool call returning the handle. Parallels the REST
    # route's ``_spawn_async_ingest`` and every other background-worker
    # spawn in the backplane.
    task = asyncio.create_task(
        run_ingest_job(job.job_id, pipeline_call=_pipeline_call),
        name=f"mcp-ingest-job-{job.job_id}",
    )
    _track_background_task(task)

    handle = IngestJobHandle(
        job_id=job.job_id,
        status=job.status,
        poll_url=f"/api/v1/connectors/ingest/jobs/{job.job_id}",
    )
    return _model_dump_json_safe(handle)


def _track_background_task(task: asyncio.Task[None]) -> None:
    """Hold a strong reference to *task* until it completes.

    See :data:`_background_tasks` for the rationale — a bare
    :func:`asyncio.create_task` task can be GC'd mid-execution if no
    code retains a reference. The completion callback removes the
    reference; double-removal is tolerated (``set.discard``).
    """
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


# ---------------------------------------------------------------------------
# meho_connector_ingest_status
# ---------------------------------------------------------------------------


async def _ingest_status_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    """Poll an async ingest job's durable status by handle.

    Companion to the async path of :func:`_ingest_handler`. Reads the
    in-memory :class:`IngestJob` row from the shared registry, applies
    the tenant-isolation gate (a non-admin operator probing a built-in
    job, or any operator probing another tenant's job, sees the same
    ``ingest_job_not_found`` a missing id returns), and projects the
    row into the :class:`IngestJobStatusResponse` wire shape the REST
    poll endpoint also returns.

    An unknown / cross-tenant / malformed handle surfaces as JSON-RPC
    ``-32602`` (``job_id must be a valid UUID`` /
    ``ingest_job_not_found``) — the closest spec-blessed shape for
    "bad input" / "not found", matching the connector-ingest error
    convention.
    """
    raw = arguments["job_id"]
    try:
        job_id = UUID(raw)
    except (ValueError, TypeError, AttributeError) as exc:
        raise McpInvalidParamsError("job_id must be a valid UUID") from exc
    registry = get_job_registry()
    try:
        job = await registry.get(
            job_id,
            tenant_id=operator.tenant_id,
            is_tenant_admin=operator.effective_tenant_role is TenantRole.TENANT_ADMIN,
            is_platform_admin=operator.platform_admin,
        )
    except IngestJobNotFoundError as exc:
        raise McpInvalidParamsError("ingest_job_not_found") from exc
    return _model_dump_json_safe(_job_to_response(job))


def _job_to_response(job: IngestJob) -> IngestJobStatusResponse:
    """Project an :class:`IngestJob` into its Pydantic response shape.

    Mirrors the REST route's ``_job_to_response`` projection so the MCP
    poll response and the REST poll response carry an identical wire
    shape. A terminal success populates ``ingestion`` (+ optional
    ``grouping``); a ``degraded`` terminal populates ``ingestion`` and
    ``error`` + ``error_class``; a terminal failure populates ``error`` +
    ``error_class``; ``running`` leaves both clusters ``None`` so
    clients branch on ``status`` rather than presence-checking.
    """
    ingestion_model = None
    grouping_model = None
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


# ---------------------------------------------------------------------------
# Tool registrations
# ---------------------------------------------------------------------------


_INGEST_DESCRIPTION: Final[str] = (
    "Ingest one or more OpenAPI specs into a MEHO connector "
    "(tenant_admin only). Parses each spec, registers the operations "
    "into the endpoint_descriptor table, and runs the LLM-summarised "
    "grouping pass. The connector lands in 'staged' state — operators "
    "must review groups + per-op flags and then call "
    "meho_connector_enable before the connector's operations become "
    "dispatchable. "
    "Use when adding a new vendor surface (product=gh version=3 "
    "impl_id=gh-rest specs=[...]); supports merging multiple specs "
    "under one connector (a product can publish its API in several files). "
    "Each specs entry needs a uri (the audit label); add an optional "
    "content field to upload the spec text inline (~20 MiB cap) — the "
    "backplane then uses those bytes verbatim and skips the fetch, the "
    "same path the CLI upload uses. Use content for an appliance-served "
    "or hand-authored spec with no public https URL (NSX, VCFA); omit it "
    "to have the backplane fetch uri under the https guard. "
    "For a real-world vendor spec set async=true to get a job handle "
    "back immediately (the parse+register+grouping pass blocks past the "
    "tool-call timeout otherwise); then poll meho_connector_ingest_status "
    "with the returned job_id until status is 'succeeded' or 'failed'. "
    "dry_run=true validates specs without writing and always returns "
    "inline (async is ignored). "
    "The tenant_id parameter controls the write scope: omit it or pass "
    "null for built-in / global ingest (platform_admin only: the rows "
    "are shared by every tenant); pass the "
    "operator's own tenant UUID for tenant-scoped ingest. Any other "
    "UUID is rejected immediately with an invalid-params error on both "
    "the inline and async paths — no job is created — unless the "
    "operator holds platform_admin: a platform_admin may name another "
    "tenant's UUID to ingest on that tenant's behalf, and the write is "
    "audited. The REST "
    "endpoint POST /api/v1/connectors/ingest accepts the same optional "
    "tenant_id body field with identical semantics — omitted or null "
    "resolves to the built-in / global scope on both surfaces, "
    "so the same body means the same scope over MCP and REST. "
    "Re-ingesting the same spec under a different scope creates a "
    "shadow copy in the other namespace (the dedup lookup is "
    "scope-aware and will not match across scopes); verify the target "
    "scope matches your intent before switching scopes. "
    "Do NOT use for typed connectors (Vault, K8s, bind9) — those "
    "register via register_typed_operation() at connector init and "
    "never need this tool."
)


register_mcp_tool(
    definition=ToolDefinition(
        feature="connector_ingest",
        name="meho_connector_ingest",
        surface=ToolSurface.OPERATOR,
        description=_INGEST_DESCRIPTION,
        inputSchema={
            "type": "object",
            "properties": {
                "product": {"type": "string", "minLength": 1, "maxLength": 64},
                "version": {"type": "string", "minLength": 1, "maxLength": 64},
                "impl_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "specs": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 16,
                    "items": {
                        "type": "object",
                        "properties": {
                            "uri": {"type": "string", "minLength": 1, "maxLength": 2048},
                            "content": {
                                "type": ["string", "null"],
                                "minLength": 1,
                                "maxLength": 20 * 1024 * 1024,
                                "description": (
                                    "Inline spec text (YAML/JSON). When set, the "
                                    "backplane uses these bytes verbatim and skips "
                                    "the fetch — the same on-ramp the CLI upload "
                                    "uses (meho connector ingest --spec file://… "
                                    "reads the file client-side and posts it here). "
                                    "Use for an appliance-served or hand-authored "
                                    "spec with no public https URL (NSX, VCFA) "
                                    "instead of publishing it to a gist to satisfy "
                                    "the fetcher; uri stays the audit label. Omit "
                                    "to have the backplane fetch uri under the "
                                    "https guard. ~20 MiB cap (the REST bound)."
                                ),
                            },
                        },
                        "required": ["uri"],
                        "additionalProperties": False,
                    },
                },
                "base_url": {"type": ["string", "null"], "maxLength": 2048},
                "auth_scheme": {
                    "type": ["string", "null"],
                    "enum": [*sorted(NAMED_AUTH_SCHEMES), None],
                    "description": (
                        "Optional named auth scheme (closed catalog) for a "
                        "non-catalog ingest. When set, the connector is stamped "
                        "as a dispatchable profiled connector — staged behind "
                        "the review/enable gate, never auto-enabled — instead of "
                        "a non-dispatchable bare shim. Selection only: there is "
                        "no free-form auth config, and reserved typed-only "
                        "schemes are not selectable. Omit for the historical "
                        "bare-shim behaviour."
                    ),
                },
                "auth_secret_fields": {
                    "type": ["array", "null"],
                    "maxItems": 8,
                    "items": {"type": "string", "minLength": 1},
                    "description": (
                        "Optional override of the secret-field NAMES the "
                        "auth_scheme reads at dispatch (never the values — those "
                        "stay in the target's secret_ref). Omit for the "
                        "per-scheme defaults. Requires auth_scheme."
                    ),
                },
                "dry_run": {"type": "boolean", "default": False},
                "async": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Return a job handle immediately and run the "
                        "pipeline off the request, instead of blocking "
                        "for the full parse + register + grouping pass. "
                        "Required for real-world vendor specs, which "
                        "block past the agent's tool-call deadline when "
                        "run inline. Poll meho_connector_ingest_status "
                        "with the returned job_id. Ignored when "
                        "dry_run=true (the dry run runs the register "
                        "step, rolls it back and stays inline)."
                    ),
                },
                "tenant_id": _TENANT_ID_PROPERTY,
            },
            "required": ["product", "version", "impl_id", "specs"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class=_OP_CLASS_WRITE,
    ),
    handler=_ingest_handler,
)


register_mcp_tool(
    definition=ToolDefinition(
        feature="connector_ingest",
        name="meho_connector_ingest_status",
        surface=ToolSurface.OPERATOR,
        description=(
            "Poll the durable status of an async connector-ingest job "
            "by handle (operator-level). Use after a "
            "meho_connector_ingest call made with async=true returned a "
            "job_id — call this repeatedly until status is 'succeeded' "
            "(carries the final ingestion + grouping counts so you can "
            "confirm the connector populated) or 'failed' (carries "
            "error_class + error). While the pipeline runs the status is "
            "'running' and the result clusters are null; branch on "
            "status rather than presence-checking the fields. 'phase' "
            "says which step runs now (parse, register, then grouping) "
            "and 'phase_started_at' when that step started, so a slow "
            "run can be told from a stuck one. Reads the "
            "same in-memory job registry the REST "
            "GET /api/v1/connectors/ingest/jobs/{job_id} endpoint uses, "
            "so a run started over either surface is pollable from the "
            "other. Do NOT use for a sync (inline) ingest — those return "
            "the full result directly and mint no job_id. An unknown / "
            "cross-tenant handle returns 'ingest_job_not_found'."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "job_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": (
                        "The job handle (a UUID) returned by an async meho_connector_ingest call."
                    ),
                },
            },
            "required": ["job_id"],
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
        op_class=_OP_CLASS_READ,
    ),
    handler=_ingest_status_handler,
)
