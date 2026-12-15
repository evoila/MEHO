# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

# code-quality-allow: file-size — the cohesive bulk-upsert helper for parsed
# specs (batch orchestration + result projection + safety-change join);
# already over the line-count limit on origin/main. This change only adds the
# op-allowlist filter call + the dropped-op result fields (security review
# T3-F01); the per-op upsert already lives in _upsert.py.

"""``register_ingested_operations()`` -- bulk upsert helper for parsed specs.

G0.7-T2 (#403) of Initiative #389. Takes the
:class:`~meho_backplane.operations.ingest.schemas.EndpointDescriptorProto`
output of :func:`~meho_backplane.operations.ingest.openapi.parse_openapi`
(T1 #401) and persists it as
:class:`~meho_backplane.db.models.EndpointDescriptor` rows with
``source_kind='ingested'``.

The helper is the spec-ingested twin of
:func:`~meho_backplane.operations.typed_register.register_typed_operation`
(G0.6-T4 #395). Both write to the same ``endpoint_descriptor`` table
through the same body-hash skip-re-embed path; what differs is:

* ``source_kind='ingested'`` vs ``source_kind='typed'``.
* ``handler_ref`` is NULL on ingested rows (the dispatcher uses
  ``method`` + ``path`` for HTTP calls).
* Ingested rows land ``is_enabled=False`` so the agent's
  ``search_operations`` meta-tool (G0.6-T8 #399) hides them until the
  operator vets the connector via T4's review state machine. Typed
  rows land ``is_enabled=True`` because typed-connector authors vouch
  for them at code-review time.
* Auto-registered groups land ``review_status='staged'`` (T4 flips to
  ``'enabled'`` after operator review). Typed groups land
  ``review_status='enabled'``.
* The helper auto-registers a :class:`GenericRestConnector` shim
  against the v2 registry (G0.6-T2 #393) on the first ingest of a
  ``(product, version, impl_id)`` triple. Typed connectors register
  their own subclass at module-import time.

Multi-spec merge
----------------

A product whose API is split across two spec files ingests both under
one ``connector_id`` (for example ``'gh-rest-3'``). The CLI / API caller invokes
:func:`register_ingested_operations` twice -- once per spec -- with
distinct ``spec_source`` arguments. Each call tags every row's
``tags`` with ``f"spec:{spec_source}"`` so the operator-facing
review payload distinguishes "this op came from vcenter.yaml" vs
"this op came from vi-json.yaml". The natural key
``(product, version, impl_id, op_id)`` is unique by partial index,
so two specs that happen to expose the same ``op_id`` would
silently UPDATE the first row with the second's payload -- the
helper rejects this with :exc:`OpIdCollision` before any DB write.

Idempotency
-----------

Re-running with identical args is a true no-op for the embedding
pipeline. The body-hash skip path inherits from
:mod:`meho_backplane.operations.typed_register`: the helper
recomputes the embedding text + SHA-256 hash from the persisted
row's ``summary`` / ``description`` / ``custom_description`` /
``tags``; if it matches the incoming hash, the embedding is reused
verbatim. The expensive ONNX inference is skipped on every
unchanged row.

Re-ingesting with changed operations triggers a re-embed for
changed rows only. Obsolete operations (in DB but absent from the
new ingestion) are NOT auto-deleted in v0.2 -- the operator uses
T4's disable verb to hide them. Auto-deletion lands in v0.2.next
once the review-queue ergonomics around "this op disappeared from
the upstream spec" are calibrated.

Behavioural contract
--------------------

* **First call** for a given ``(product, version, impl_id)`` triple
  -- auto-registers a :class:`GenericRestConnector` shim against
  the v2 registry, creates an :class:`OperationGroup` row per
  distinct group_key referenced (``review_status='staged'``),
  inserts every operation as a new
  :class:`EndpointDescriptor` row with ``source_kind='ingested'``,
  ``is_enabled=False``, embedding computed once per row.
* **Subsequent call** with a different ``spec_source`` against the
  same connector_id -- the shim is left in place, new operations
  are inserted under the existing connector, and rows tagged
  ``"spec:<new-source>"`` so the operator can distinguish them
  during review.
* **Re-call with unchanged operations** -- one row per op in the
  table; embedding service called zero times across the re-call
  (skip-re-embed path).
* **Re-call with changed operations** -- changed rows re-embed,
  unchanged rows skip-re-embed.

The helper opens its own transaction (or uses a caller-supplied
:class:`AsyncSession`) and commits **once per register call** -- the
whole spec is a single unit of work. An exception mid-batch rolls the
helper-owned session back on context exit, so a crashed ingest leaves
**zero** descriptor rows for the crashing spec rather than stranding
the already-upserted ops as retry-blocking debris (#2273). The
per-op branches only ``flush()``; the sole ``commit()`` runs after
the loop.

Two consequences of the single-commit boundary, both deliberate:

* The embedding (ONNX) inference runs **inside** the loop, so one
  write transaction stays open across the whole batch's embed pass --
  tens of seconds for a large spec such as vSphere. Correctness (an
  all-or-nothing spec, no retry-blocking debris) is worth the
  longer-held transaction; ingest is an operator-driven, low-
  concurrency path, not a hot request.
* The process-local :class:`GenericRestConnector` auto-shim is not part
  of the DB transaction. A helper-owned session registers it only after
  the commit, so a refused import leaves no new class. With a
  caller-owned session it is registered before the loop, as the caller
  commits.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID

import structlog
from sqlalchemy import ColumnElement, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.log_host import spec_source_for_log
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Sensor
from meho_backplane.operations.ingest._llm_grouping_internals import build_connector_id
from meho_backplane.operations.ingest._upsert import (
    SafetyLevelChange,
    UpsertContext,
    build_upsert_context,
    source_identity,
    upsert_one_operation,
)
from meho_backplane.operations.ingest.api_schemas import LoginSetupOutcome
from meho_backplane.operations.ingest.connector_op_classes import lock_connector_op_classes
from meho_backplane.operations.ingest.connector_registration import (
    check_product_round_trips,
    check_version_covered_by_registered_class,
    ensure_connector_class_registered,
)
from meho_backplane.operations.ingest.exceptions import OpIdCollision
from meho_backplane.operations.ingest.group_attributes import (
    AnswerChange,
    clear_marks_of_changed_answers,
    lock_connector_groups,
    pack_confirmer,
    person_marks,
    record_emptied_ungrouped_facts,
)
from meho_backplane.operations.ingest.op_allowlist import (
    DroppedOp,
    apply_op_allowlist,
    disable_disallowed_ingested_rows,
)
from meho_backplane.operations.ingest.rules_version import rules_version_for
from meho_backplane.operations.ingest.safety_floors import apply_safety_floor
from meho_backplane.operations.ingest.schemas import EndpointDescriptorProto
from meho_backplane.operations.ingest.source_replacement import (
    ConnectorCoordinates,
    SourceClaim,
    forget_unused_sources,
    record_replacement,
    record_source,
    sources_by_operation,
    sources_replaced_by,
)
from meho_backplane.operations.ingest.spec_corrections import apply_spec_corrections
from meho_backplane.retrieval.embedding import EmbeddingService

_log = structlog.get_logger(__name__)

__all__ = [
    "AffectedSensor",
    "DroppedOp",
    "IngestionResult",
    "RefusedOp",
    "SafetyChange",
    "register_ingested_operations",
    "register_ingested_specs",
]


#: The most op ids in one query of the sensor lookup (:func:`_collect_safety_changes`).
_SENSOR_BATCH = 1000


@dataclass(frozen=True, slots=True)
class AffectedSensor:
    """A Sensor row pinning an op whose ``safety_level`` changed (#2702).

    Identity-only projection (id / name / tenant_id) of
    :class:`~meho_backplane.db.models.Sensor` -- enough for the
    operator to find and re-audit the sensor, without dragging the
    full ORM row into the frozen result.
    """

    id: UUID
    name: str
    tenant_id: UUID


@dataclass(frozen=True, slots=True)
class SafetyChange:
    """One op whose persisted ``safety_level`` changed on re-ingest (#2702).

    The sensor-enriched twin of
    :class:`~meho_backplane.operations.ingest._upsert.SafetyLevelChange`:
    carries the raw ``(op_id, old, new)`` diff plus every Sensor row --
    any tenant -- pinning ``(connector_id, op_id)``. Those sensors keep
    auto-executing the op on schedule under the stale create-time
    ``safe`` assumption (the documented create-time-only trade-off in
    ``checks/runner.py``), so surfacing them is the report-only half of
    that platform-level concern.
    """

    op_id: str
    old_safety_level: str
    new_safety_level: str
    affected_sensors: tuple[AffectedSensor, ...]


@dataclass(frozen=True, slots=True)
class RefusedOp:
    """An imported operation that was not written, because a typed row has its id.

    The natural key ``(product, version, impl_id, op_id)`` already belongs
    to a row that no import made (a typed or composite operation). The
    import writes nothing for this operation and leaves that row as it is.
    """

    op_id: str
    reason: str


def _refusal_reason(op_id: str) -> str:
    return (
        f"The operation {op_id} was not imported: a typed operation of this "
        "connector already has this id."
    )


@dataclass(frozen=True, slots=True)
class IngestionResult:
    """Counts + flags from one :func:`register_ingested_operations` call.

    Attributes
    ----------
    inserted_count:
        Number of brand-new :class:`EndpointDescriptor` rows
        inserted -- the natural key ``(product, version, impl_id,
        op_id)`` did not previously exist.
    updated_count:
        Number of rows whose embedding text changed and so were
        re-embedded + UPDATEd.
    skipped_count:
        Number of rows whose embedding text was unchanged -- the
        body-hash skip path. ``updated_at`` is still advanced on
        these rows (so operators can grep "when did this op last
        get reregistered") but the embedding compute is skipped.
    connector_registered:
        ``True`` when the helper auto-registered a new
        :class:`GenericRestConnector` shim against the v2 registry
        for the ``(product, version, impl_id)`` triple. ``False``
        when an entry already existed (subsequent ingests of
        additional specs under the same connector_id).
    operations_grouped:
        Always ``False`` in v0.2 -- the T3 LLM-grouping pass runs
        as a separate step after T2. Present on the result type so
        T3 + T5 can flip it without a schema change.
    safety_changes:
        One :class:`SafetyChange` per existing row whose
        ``safety_level`` was overwritten with a different value by
        this call (#2702), each carrying the Sensors pinning the
        reclassified op. Empty on first ingests, dry runs, and
        re-ingests that leave every op's safety class unchanged.
    dropped_count:
        Number of parsed operations the product's declared ingest op
        allowlist dropped before persistence (security review T3-F01).
        ``0`` for products that declare no allowlist (the common case).
    dropped_ops:
        The ``(method, path)`` of each dropped operation, so the
        operator sees exactly what the allowlist excluded. Empty when
        ``dropped_count`` is ``0``.
    login_setup:
        What happened to the login setup of an ingest with a login type
        (a :data:`~meho_backplane.operations.ingest.login_setup.LoginSetupOutcome`
        value). ``None`` for an ingest without a login type.
    refused_ops:
        The operations that were not written because a typed row already
        has their id, each with a sentence that names the id. The other
        operations of the spec are imported as usual. Empty in the common
        case.
    """

    inserted_count: int
    updated_count: int
    skipped_count: int
    connector_registered: bool
    operations_grouped: bool
    safety_changes: tuple[SafetyChange, ...] = ()
    dropped_count: int = 0
    dropped_ops: tuple[DroppedOp, ...] = ()
    login_setup: LoginSetupOutcome | None = None
    refused_ops: tuple[RefusedOp, ...] = ()


def _detect_op_id_collisions(
    operations: Sequence[EndpointDescriptorProto],
    *,
    product: str,
    version: str,
    impl_id: str,
) -> None:
    """Raise :exc:`OpIdCollision` when two ops in the batch share an ``op_id``.

    Runs before any DB write so a colliding pair is caught at the
    Python boundary rather than after half the batch has been
    persisted. The partial unique index on the natural key would
    eventually catch the collision at flush time, but as an
    :class:`IntegrityError` whose message names the index, not the
    colliding values; the operator-facing CLI / API needs the
    structured exception shape to render a usable error.
    """
    seen: set[str] = set()
    duplicates: set[str] = set()
    for op in operations:
        if op.op_id in seen:
            duplicates.add(op.op_id)
        else:
            seen.add(op.op_id)
    if duplicates:
        raise OpIdCollision(
            op_ids=list(duplicates),
            product=product,
            version=version,
            impl_id=impl_id,
        )


def _prepare_ingested_operations(
    operations: Sequence[EndpointDescriptorProto],
    *,
    product: str,
    version: str,
    impl_id: str,
    rules_version: str | None = None,
) -> tuple[EndpointDescriptorProto, ...]:
    """Apply connector corrections and floors, then reject duplicate natural keys.

    The corrections and floors run under *rules_version*, the catalog version
    whose rules hold for the label *version*, or under *version* without one.
    """
    rules = rules_version or version
    corrected = apply_spec_corrections(
        product=product, version=rules, impl_id=impl_id, protos=operations
    )
    floored_operations = tuple(
        apply_safety_floor(product=product, version=rules, impl_id=impl_id, proto=operation)
        for operation in corrected
    )
    _detect_op_id_collisions(
        floored_operations,
        product=product,
        version=version,
        impl_id=impl_id,
    )
    return floored_operations


def _build_ingestion_result(
    counts: dict[str, int],
    *,
    connector_registered: bool,
    safety_changes: tuple[SafetyChange, ...],
    dropped: tuple[DroppedOp, ...] = (),
    refused: tuple[RefusedOp, ...] = (),
) -> IngestionResult:
    """Project batch counters into the public registration result."""
    return IngestionResult(
        inserted_count=counts["inserted"],
        updated_count=counts["updated"],
        skipped_count=counts["skipped"],
        connector_registered=connector_registered,
        operations_grouped=False,
        safety_changes=safety_changes,
        dropped_count=len(dropped),
        dropped_ops=dropped,
        refused_ops=refused,
    )


# Per-op upsert helpers live in
# :mod:`meho_backplane.operations.ingest._upsert`; this module owns
# the batch-level orchestration only.


@dataclass(frozen=True, slots=True)
class _BatchCoordinates:
    """Connector coordinates threaded through the batch loop.

    ``claims`` holds one :class:`SourceClaim` per batch, in batch order, or
    is empty (:mod:`~meho_backplane.operations.ingest.source_replacement`).
    """

    tenant_id: UUID | None
    product: str
    version: str
    impl_id: str
    claims: Sequence[SourceClaim] = ()
    rules_version: str | None = None

    @property
    def scope(self) -> ConnectorCoordinates:
        return ConnectorCoordinates(
            tenant_id=self.tenant_id,
            product=self.product,
            version=self.version,
            impl_id=self.impl_id,
        )


@dataclass(slots=True)
class _Tally:
    """What the batch loop collects while it writes the operations."""

    counts: dict[str, int] = field(
        default_factory=lambda: {"inserted": 0, "updated": 0, "skipped": 0}
    )
    shifts: list[SafetyLevelChange] = field(default_factory=list)
    refused: list[RefusedOp] = field(default_factory=list)
    answer_changes: list[AnswerChange] = field(default_factory=list)
    marks_cleared: dict[UUID, str] = field(default_factory=dict)
    #: ``op_id`` -> the address of the file of this import that wrote it;
    #: an operation the import refused is not in it.
    written_by: dict[str, str] = field(default_factory=dict)


async def _run_upsert_loop(
    *,
    session: AsyncSession | None,
    sessionmaker: async_sessionmaker[AsyncSession] | None,
    coords: _BatchCoordinates,
    batches: Sequence[tuple[str, Sequence[EndpointDescriptorProto]]],
    embedding_service: EmbeddingService | None,
    operator: Operator | None,
) -> tuple[dict[str, int], tuple[SafetyChange, ...], tuple[RefusedOp, ...]]:
    """Dispatch to :func:`_register_in_session` with the right session ownership.

    When *session* is provided, run the loop against it and defer
    commit decisions to the caller. When *session* is ``None``, open
    a helper-owned session (from *sessionmaker*, else
    :func:`get_sessionmaker`), run the loop over every batch, commit
    **once** after the last batch, and close on context exit (an
    exception mid-batch rolls back, leaving zero rows).
    """
    if session is not None:
        return await _register_in_session(
            session,
            coords=coords,
            batches=batches,
            embedding_service=embedding_service,
            operator=operator,
            commit=False,
        )

    async with (sessionmaker or get_sessionmaker())() as owned_session:
        return await _register_in_session(
            owned_session,
            coords=coords,
            batches=batches,
            embedding_service=embedding_service,
            operator=operator,
            commit=True,
        )


async def register_ingested_operations(
    *,
    product: str,
    version: str,
    impl_id: str,
    spec_source: str,
    operations: Sequence[EndpointDescriptorProto],
    base_url: str | None = None,
    tenant_id: UUID | None = None,
    session: AsyncSession | None = None,
    embedding_service: EmbeddingService | None = None,
    register_shim: bool = True,
    operator: Operator | None = None,
) -> IngestionResult:
    """Bulk-upsert parsed operations into ``endpoint_descriptor``.

    See the module docstring for the full behavioural contract
    (multi-spec merge, idempotency invariant, connector auto-shim
    semantics, transaction-boundary discipline).

    Persisted rows carry the supplied ``product`` directly. The ingest
    pipeline service (G0.27 / T3 #1817) rejects a supplied product that
    does not round-trip its connector_id at the one chokepoint every
    entry point (REST / MCP / CLI) traverses, so the supplied product
    always equals the dispatch-canonical (parser-derived) spelling here —
    no long↔short row reconciliation is needed or performed.

    Args:
        product, version, impl_id: Connector triple. The persisted row's
            natural key is ``(product, version, impl_id, op_id)`` with
            ``tenant_id IS NULL`` for built-in rows.
        spec_source: Logical-source tag (e.g. ``"vcenter.yaml"``)
            appended as ``f"spec:{spec_source}"`` to every row's
            ``tags`` so multi-spec ingests stay distinguishable.
        operations: Parser output from
            :func:`~meho_backplane.operations.ingest.openapi.parse_openapi`.
        base_url: Optional default base URL for the auto-registered
            :class:`GenericRestConnector` shim.
        tenant_id: ``None`` (default) → built-in / global rows.
        session: Optional caller-owned :class:`AsyncSession` (defers
            commit to the caller). ``None`` opens a helper-owned
            session that commits once after the whole batch (a crash
            mid-batch rolls back to zero rows).
        embedding_service: Test seam; production callers leave
            ``None`` to resolve the process-wide singleton.
        register_shim: ``True`` (default) auto-registers a bare
            :class:`GenericRestConnector` shim for the triple on first
            ingest. ``False`` (#2289) skips it because the caller will
            stamp a dispatchable ``ProfiledRestConnector`` under the same
            triple from an operator-selected ``auth_scheme``; a bare shim
            would occupy the triple and make that stamp a no-op.
        operator: The person or login that runs the import. When the
            import changes a stored answer or an operation of a group a
            person confirmed, the group loses its mark, and the audit row
            of that change names this operator. The same holds when the
            import empties the facts of an operation in no group. Without an operator such
            an import stops with an error and writes nothing. The ingest
            pipeline always passes it.

    Returns:
        :class:`IngestionResult` with per-action counts +
        ``connector_registered`` flag (was a new shim registered?) +
        ``operations_grouped`` flag (always ``False`` in v0.2; T3
        runs grouping next) + ``safety_changes`` (#2702 — one entry
        per existing row whose ``safety_level`` this call overwrote
        with a different value, each naming the Sensors pinning it).

    Raises:
        OpIdCollision: Either (a) two operations in *operations* share an
            ``op_id`` (raised before any DB write by the within-batch
            scan), or (b) a prior call under the same triple persisted
            this ``op_id`` from a different ``spec_source`` (raised
            per-row in :func:`_upsert.upsert_one_operation`); the
            exception names both colliding specs.
        ImportNeedsOperatorError: The import would clear the mark of a
            group a person confirmed, or empty the confirmed facts of an
            operation in no group, and *operator* is ``None``. A
            helper-owned session is rolled back; a caller-owned session
            must be rolled back by the caller.
    """
    return await register_ingested_specs(
        [(spec_source, operations)],
        product=product,
        version=version,
        impl_id=impl_id,
        base_url=base_url,
        tenant_id=tenant_id,
        session=session,
        embedding_service=embedding_service,
        register_shim=register_shim,
        operator=operator,
    )


async def register_ingested_specs(
    specs: Sequence[tuple[str, Sequence[EndpointDescriptorProto]]],
    *,
    product: str,
    version: str,
    impl_id: str,
    base_url: str | None,
    tenant_id: UUID | None,
    session: AsyncSession | None = None,
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    embedding_service: EmbeddingService | None,
    register_shim: bool,
    operator: Operator | None,
    claims: Sequence[SourceClaim] = (),
) -> IngestionResult:
    """Register the operations of every spec of one import as one whole.

    *claims* holds one :class:`SourceClaim` per spec, in the same order, or
    is empty. With claims, the import stores each file's checksum and decides
    which earlier source a file replaces in the same transaction, under the
    connector lock (:mod:`~meho_backplane.operations.ingest.source_replacement`).
    A file that brings an operation an earlier file of the same import wrote
    under another address is refused as a clash.

    *specs* holds ``(spec_source, operations)`` per spec. The rows of all
    specs are written in one transaction that commits once. The import
    collects the changed answers of all specs and clears each group's mark
    once, with one audit row per group, right before that commit. Without a
    caller's *session*, the connector class is registered only after the
    commit. So a refused spec leaves no row, no cleared mark, no audit row
    and no new class.
    """
    if register_shim:
        # The registry refuses such a shim at registration; refuse it here,
        # before the first write, so the refusal stores nothing.
        check_product_round_trips(product=product, version=version, impl_id=impl_id)
    # The rules of the catalog version the label belongs to hold (#8129);
    # a label that belongs to none of them is refused before any write.
    rules_version = rules_version_for(product=product, version=version, impl_id=impl_id)
    rules = rules_version or version
    dropped: list[DroppedOp] = []
    batches: list[tuple[str, Sequence[EndpointDescriptorProto]]] = []
    for spec_source, operations in specs:
        # Security floor (T3-F01): drop any parsed op outside the product's
        # declared ingest allowlist BEFORE persistence, so it is never staged
        # and a later ``enable_connector`` cascade cannot reach it.
        allowlist_result = apply_op_allowlist(product=product, version=rules, operations=operations)
        if allowlist_result.dropped:
            _log.info(
                "ingest_op_allowlist_dropped",
                product=product,
                version=version,
                impl_id=impl_id,
                spec_source=spec_source_for_log(spec_source),
                dropped_count=len(allowlist_result.dropped),
                dropped_ops=[f"{op.method} {op.path}" for op in allowlist_result.dropped],
            )
        dropped.extend(allowlist_result.dropped)
        floored = _prepare_ingested_operations(
            allowlist_result.kept,
            product=product,
            version=version,
            impl_id=impl_id,
            rules_version=rules_version,
        )
        batches.append((spec_source, floored))
    # A caller's session commits later, so its class is registered now.
    connector_registered = _preflight_and_register_class(
        product=product,
        version=version,
        impl_id=impl_id,
        base_url=base_url,
        register_shim=register_shim and session is not None,
    )
    counts, safety_changes, refused = await _run_upsert_loop(
        session=session,
        sessionmaker=sessionmaker,
        coords=_BatchCoordinates(
            tenant_id=tenant_id,
            product=product,
            version=version,
            impl_id=impl_id,
            claims=claims,
            rules_version=rules_version,
        ),
        batches=batches,
        embedding_service=embedding_service,
        operator=operator,
    )
    if session is None and register_shim:
        # After the commit: a refused import registers no class.
        connector_registered = ensure_connector_class_registered(
            product=product, version=version, impl_id=impl_id, base_url=base_url
        )
    return _build_ingestion_result(
        counts,
        connector_registered=connector_registered,
        safety_changes=safety_changes,
        dropped=tuple(dropped),
        refused=refused,
    )


def _preflight_and_register_class(
    *,
    product: str,
    version: str,
    impl_id: str,
    base_url: str | None,
    register_shim: bool = True,
) -> bool:
    """Run the version-coverage pre-flight, then ensure the v2 class exists.

    G0.9-T9 (#741). The pre-flight confirms the operator's ``version``
    label is dispatchable against at least one already-registered class
    for ``(product, impl_id)`` — it must run **before** the auto-shim is
    synthesised, because the shim's ``supported_version_range`` is
    derived from the operator's own ``version`` and would make a
    post-shim check pass vacuously. Raises :exc:`UncoveredVersionLabel`
    (HTTP 422 at the router) when a class is registered but none accepts
    the label; logs ``connector_ingest_orphaned_class`` and proceeds when
    no class is registered yet (the v0.4-staging path).

    Both calls take the supplied ``product``, which — since the ingest
    pipeline service rejects a non-round-tripping product (G0.27 / T3
    #1817) upstream of every entry point — is the dispatch-canonical
    spelling the rows persist under and the connector class registers
    under. So the coverage check finds the real registered class and the
    auto-shim, when synthesised, lands in the dispatchable namespace.

    ``register_shim`` is ``False`` for a profiled ingest (#2289): the
    operator selected a named ``auth_scheme``, so the pipeline stamps a
    dispatchable
    :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`
    under the triple *after* this register phase. Synthesising a bare shim
    here would occupy the triple and make that stamp a no-op, leaving the
    connector non-dispatchable — so the shim is skipped and this returns
    ``False`` (the profiled stamp is the registration). The version-coverage
    pre-flight still runs (a divergent label is caught regardless of tier).

    Returns the ``connector_registered`` flag (``True`` when a fresh
    auto-shim was registered).
    """
    check_version_covered_by_registered_class(
        product=product,
        version=version,
        impl_id=impl_id,
    )
    if not register_shim:
        return False
    return ensure_connector_class_registered(
        product=product,
        version=version,
        impl_id=impl_id,
        base_url=base_url,
    )


async def _collect_safety_changes(
    session: AsyncSession,
    *,
    coords: _BatchCoordinates,
    shifts: Sequence[SafetyLevelChange],
    log: structlog.stdlib.BoundLogger,
) -> tuple[SafetyChange, ...]:
    """Join per-op safety diffs against pinned Sensors + warn per change (#2702).

    Batched ``IN`` queries (at most :data:`_SENSOR_BATCH` op ids each) for
    every reclassified ``op_id`` under the
    operator-facing ``connector_id`` (the inverse of
    :func:`~meho_backplane.operations.ingest.parser.parse_connector_id`,
    rendered by :func:`build_connector_id`). Tenant scoping follows the
    ingest's own scope: a tenant-scoped ingest (``coords.tenant_id``
    set) overwrote only that tenant's descriptor rows, so the join
    filters ``Sensor.tenant_id`` to match -- other tenants' sensors
    resolve their own or the built-in rows (tenant-wins,
    ``operations/_lookup.py``) and are unaffected; listing them would
    leak foreign sensor identities over REST / job report / MCP. Only a
    built-in / global ingest (``coords.tenant_id is None``) stays
    unfiltered: the built-in rows serve every tenant's Sensors, so any
    tenant's pinning row is affected -- each entry carries its own
    ``tenant_id`` for triage. Runs inside the register call's open
    transaction; it's a pure read, so it costs no extra session and
    sees the just-flushed descriptor state.
    """
    if not shifts:
        return ()
    connector_id = build_connector_id(coords.product, coords.version, coords.impl_id)
    # An op can change level more than once in one import; look it up once.
    op_ids = list(dict.fromkeys(shift.op_id for shift in shifts))
    sensors_by_op: dict[str, list[AffectedSensor]] = {}
    # At most _SENSOR_BATCH op ids per query, so any number of changes fits
    # the driver's limit of values in one query. One op id is in one batch,
    # so each op keeps the order of one query.
    for start in range(0, len(op_ids), _SENSOR_BATCH):
        conditions: list[ColumnElement[bool]] = [
            Sensor.connector_id == connector_id,
            Sensor.op_id.in_(op_ids[start : start + _SENSOR_BATCH]),
        ]
        if coords.tenant_id is not None:
            conditions.append(Sensor.tenant_id == coords.tenant_id)
        stmt = (
            select(Sensor.id, Sensor.name, Sensor.tenant_id, Sensor.op_id)
            .where(*conditions)
            .order_by(Sensor.name, Sensor.id)
        )
        for sensor_id, name, tenant_id, op_id in (await session.execute(stmt)).all():
            sensors_by_op.setdefault(op_id, []).append(
                AffectedSensor(id=sensor_id, name=name, tenant_id=tenant_id)
            )

    changes: list[SafetyChange] = []
    for shift in shifts:
        affected = tuple(sensors_by_op.get(shift.op_id, ()))
        changes.append(
            SafetyChange(
                op_id=shift.op_id,
                old_safety_level=shift.old_safety_level,
                new_safety_level=shift.new_safety_level,
                affected_sensors=affected,
            )
        )
        log.warning(
            "ingest_safety_class_changed",
            connector_id=connector_id,
            op_id=shift.op_id,
            old_safety_level=shift.old_safety_level,
            new_safety_level=shift.new_safety_level,
            affected_sensor_count=len(affected),
        )
    return tuple(changes)


async def _register_in_session(
    session: AsyncSession,
    *,
    coords: _BatchCoordinates,
    batches: Sequence[tuple[str, Sequence[EndpointDescriptorProto]]],
    embedding_service: EmbeddingService | None,
    operator: Operator | None,
    commit: bool,
) -> tuple[dict[str, int], tuple[SafetyChange, ...], tuple[RefusedOp, ...]]:
    """Upsert every op of every ``(spec_source, operations)`` batch against *session*.

    The changed answers of all batches are collected, and the marks they
    clear get one audit row per group (:func:`clear_marks_of_changed_answers`),
    after the last batch and before the commit. The operations in no group
    whose facts the import emptied get one audit row together
    (:func:`record_emptied_ungrouped_facts`).

    Returns ``(action_counts, safety_changes, refused)``: the per-action
    tally, the sensor-enriched ``safety_level`` diffs the batch produced
    (#2702), and the operations not written because a typed row has
    their id. Split out from :func:`register_ingested_operations` so the
    public function can branch on caller-owned-vs-helper-owned session
    without duplicating the loop body. ``commit=True`` commits **once
    after the whole batch**, so a mid-batch crash rolls the session
    back and leaves zero descriptor rows for the spec (#2273);
    ``commit=False`` defers transaction boundaries to the caller.
    """
    log = structlog.get_logger(__name__)
    tally = _Tally()
    # The start step stores marked classes under this lock, so the two
    # never run at the same time (one lock, taken before any other).
    await lock_connector_op_classes(session, product=coords.product, impl_id=coords.impl_id)
    await lock_connector_groups(
        session,
        product=coords.product,
        version=coords.version,
        impl_id=coords.impl_id,
        tenant_id=coords.tenant_id,
    )
    marks_before = await person_marks(
        session,
        product=coords.product,
        version=coords.version,
        impl_id=coords.impl_id,
        tenant_id=coords.tenant_id,
    )

    now = datetime.now(UTC)
    replaced: set[str] = set()
    for index, (spec_source, operations) in enumerate(batches):
        claim = coords.claims[index] if coords.claims else None
        replaces = frozenset[str]()
        before: dict[str, str] = {}
        if claim is not None:
            replaces = await sources_replaced_by(session, coords.scope, claim)
            before = await sources_by_operation(session, coords.scope)
        replaced |= replaces
        for proto in operations:
            _refuse_clash_within_import(tally, coords, spec_source, proto.op_id)
            ctx = build_upsert_context(
                tenant_id=coords.tenant_id,
                product=coords.product,
                version=coords.version,
                impl_id=coords.impl_id,
                spec_source=spec_source,
                proto=proto,
                now=now,
                replaces=replaces,
                rules_version=coords.rules_version,
            )
            await _upsert_and_tally(session, ctx, tally, embedding_service=embedding_service)
        if claim is not None:
            await record_source(
                session,
                coords.scope,
                claim,
                operator_sub=None if operator is None else operator.sub,
            )
            # Only sources that lost an operation to this file are named.
            lost = {
                before[proto.op_id]
                for proto in operations
                if proto.op_id in before and tally.written_by.get(proto.op_id) == spec_source
            }
            real = [uri for uri in replaces if source_identity(uri) in lost]
            await record_replacement(session, coords.scope, claim, real, operator=operator)
    await forget_unused_sources(session, coords.scope, replaced)
    disabled_disallowed = await disable_disallowed_ingested_rows(
        session,
        tenant_id=coords.tenant_id,
        product=coords.product,
        version=coords.version,
        impl_id=coords.impl_id,
        rules_version=coords.rules_version,
        now=now,
    )
    if disabled_disallowed:
        log.warning(
            "ingest_op_allowlist_disabled_existing",
            product=coords.product,
            version=coords.version,
            impl_id=coords.impl_id,
            disabled_count=len(disabled_disallowed),
            disabled_ops=list(disabled_disallowed),
        )

    safety_changes = await _collect_safety_changes(
        session,
        coords=coords,
        shifts=tally.shifts,
        log=log,
    )
    connector_id = build_connector_id(coords.product, coords.version, coords.impl_id)
    operator_sub = None if operator is None else operator.sub
    operator_tenant_id = None if operator is None else operator.tenant_id
    await clear_marks_of_changed_answers(
        session,
        tally.answer_changes,
        marks_before=marks_before,
        marks_cleared=tally.marks_cleared,
        pack_confirmer_id=pack_confirmer(coords.product, coords.version),
        connector_id=connector_id,
        operator_sub=operator_sub,
        operator_tenant_id=operator_tenant_id,
    )
    await record_emptied_ungrouped_facts(
        session,
        tally.answer_changes,
        connector_id=connector_id,
        operator_sub=operator_sub,
        operator_tenant_id=operator_tenant_id,
    )
    await session.flush()

    if commit:
        # One commit per register call (= per import, all its specs): the
        # batches are a single unit of work. A crash mid-loop rolls the
        # helper-owned session back on context exit, so a failed ingest leaves
        # zero descriptor rows instead of stranding the already-upserted ops as
        # retry-blocking debris (#2273). The per-op upserts above only flush.
        await session.commit()

    log.info(
        "ingested_operations_registered",
        product=coords.product,
        version=coords.version,
        impl_id=coords.impl_id,
        spec_count=len(batches),
        safety_change_count=len(safety_changes),
        refused_count=len(tally.refused),
        **tally.counts,
    )
    return tally.counts, safety_changes, tuple(tally.refused)


def _refuse_clash_within_import(
    tally: _Tally, coords: _BatchCoordinates, spec_source: str, op_id: str
) -> None:
    """Refuse an operation an earlier file of this import wrote under another address.

    Without this check, a later file that replaces the earlier source (by
    its checksum or by ``replaces``) would overwrite what the earlier file
    of the same import just wrote. The refusal names both files: the way
    out is to remove the overlap, not to name a replaced source.
    """
    earlier = tally.written_by.get(op_id)
    if earlier is not None and source_identity(earlier) != source_identity(spec_source):
        raise OpIdCollision(
            op_ids=[op_id],
            product=coords.product,
            version=coords.version,
            impl_id=coords.impl_id,
            existing_spec_source=earlier,
            incoming_spec_source=spec_source,
            same_import=True,
        )


async def _upsert_and_tally(
    session: AsyncSession,
    ctx: UpsertContext,
    tally: _Tally,
    *,
    embedding_service: EmbeddingService | None,
) -> None:
    """Write one operation and add its outcome to *tally*."""
    log = structlog.get_logger(__name__)
    op_id = ctx.proto.op_id
    where = {
        "product": ctx.product,
        "version": ctx.version,
        "impl_id": ctx.impl_id,
        "op_id": op_id,
        "spec_source": spec_source_for_log(ctx.spec_source),
    }
    action, safety_shift, changed, cleared_mark = await upsert_one_operation(
        session,
        ctx,
        embedding_service=embedding_service,
    )
    tally.answer_changes.extend(changed)
    if cleared_mark is not None:
        tally.marks_cleared.setdefault(*cleared_mark)
    if action == "refused":
        tally.refused.append(RefusedOp(op_id=op_id, reason=_refusal_reason(op_id)))
        log.warning("ingested_operation_refused_typed_row", **where)
        return
    tally.written_by.setdefault(op_id, ctx.spec_source)
    tally.counts[action] += 1
    if safety_shift is not None:
        tally.shifts.append(safety_shift)
    log.debug("ingested_operation_upserted", action=action, **where)


# Public surface intentionally limited to register_ingested_operations
# + IngestionResult (declared in __all__ at the top of the module). The
# LLM-grouping pass that assigns ops to operation_group rows is T3's
# job (#404) and runs as a separate step after this helper's bulk
# upsert; group_id stays NULL on every persisted row until then.
