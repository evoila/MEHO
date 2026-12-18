# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Batch curated-edge import service (Initiative #364, G9.2-T8 #600).

The single-edge :func:`annotate_edge` flow is the ergonomics floor for
asserting one cross-system relationship; bulk import is what makes
seeding the consumer's prose ``INVENTORY.md`` at onboarding a
single declarative pass rather than a 30-verb shell loop.

**Atomicity contract.** The whole batch lives in **one transaction**.
A validation failure (unknown ``kind``, unresolvable endpoint,
ambiguous endpoint) on any row rolls back the entire transaction —
no partial apply. Re-running the same file is a per-row no-op because
each row's idempotent upsert path matches the underlying
:func:`annotate_edge_in_txn` contract. The chosen semantics (the
issue body offers two options — atomic OR partial with explicit
failure reporting) are atomic-only in v0.2 because:

* The consumer's INVENTORY.md is the source of truth: a partially-
  applied batch leaves the operator with no clean re-run path other
  than "diff what landed vs the file, fix the file, rerun"; an atomic
  failure surfaces the bad row and lets the operator fix-and-retry.
* Bulk import is a v0.2 stretch (Initiative #364 §7); a future widening
  to a ``--continue-on-error`` mode is back-compat and can ship in a
  follow-up.
* The per-row audit + broadcast events still fire — one per applied
  row, fail-open broadcast publish after commit — so a successful
  batch is indistinguishable from N single annotates at the audit /
  event level.

**Dry-run.** Returns the per-row plan (``create`` / ``update`` /
``conflict``) without opening any write transaction. The validation
pass still runs (resolves endpoints, runs ``_find_existing_edge``)
inside a single ``session.begin()`` block that the caller's bulk
import contract makes read-only — no row is added, no row is mutated,
and the transaction always rolls back at the end of the dry-run
block. Acceptance criterion: ``--dry-run`` produces the per-edge plan
and performs zero writes (asserted: row count unchanged, no audit
rows).

**Broadcast.** None. Topology writes publish no Broadcast event
(#3758); the per-row audit rows are the record.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

import structlog
from sqlalchemy import insert, select

from meho_backplane.db.models import GraphEdge, GraphEdgeHistory, GraphEdgeKind, GraphNode
from meho_backplane.topology.annotate import (
    AnnotatePlan,
    AnnotateWrite,
    InvalidEdgeKindError,
    NodeRef,
    _merge_onto_existing_edge,
    _stamp_conflicts,
    _stamp_superseded,
    _validate_kind,
    annotation_properties,
    new_curated_edge,
    record_annotate,
)
from meho_backplane.topology.resolvers import (
    AmbiguousNodeError,
    NodeLookup,
    NodeNotFoundError,
    resolve_nodes,
)

if TYPE_CHECKING:
    import uuid

    from sqlalchemy.ext.asyncio import AsyncSession

    from meho_backplane.auth.operator import Operator

__all__ = [
    "BulkEdgeAction",
    "BulkEdgeResult",
    "BulkImportResult",
    "BulkImportRow",
    "BulkImportRowError",
    "BulkImportValidationError",
    "build_bulk_import_rows",
    "bulk_import_edges",
    "serialize_bulk_result",
    "serialize_bulk_validation_error",
    "validate_bulk_import_rows",
]

_log = structlog.get_logger(__name__)


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class BulkImportRow:
    """One edge to import.

    ``from_ref`` / ``to_ref`` mirror the single-edge :class:`NodeRef`
    pair the :func:`annotate_edge` service takes. ``note`` /
    ``evidence_url`` are the same optional free-text fields. Plain
    immutable dataclass so the REST + CLI fronts have a stable shape
    to coerce their input rows into.
    """

    from_ref: NodeRef
    kind: str
    to_ref: NodeRef
    note: str | None = None
    evidence_url: str | None = None


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------


#: Per-row outcome on a successful (or dry-run) batch. ``create`` is a
#: fresh row insert; ``update`` is the idempotent upsert path (the
#: ``(tenant_id, from, to, kind)`` row already existed); ``conflict``
#: surfaces a row that landed with §6 markers attached so the operator
#: sees the recoverability listing the conflict-detection produced.
BulkEdgeAction = Literal["create", "update", "conflict"]


@dataclass(frozen=True, slots=True)
class BulkEdgeResult:
    """Per-row outcome surfaced in :class:`BulkImportResult`.

    ``index`` is the source-order position (zero-based) so a caller
    rendering a YAML file can point at the offending row. ``edge_id``
    is populated post-commit (apply path) and pre-flush (dry-run path
    returns ``None`` — no edge exists yet to point at). ``superseded``
    / ``conflicts`` echo the §6 marker arrays the underlying
    :func:`annotate_edge_in_txn` writes, so a consumer can detect that
    a "successful" import nonetheless rewrote the auto-edge landscape.
    """

    index: int
    action: BulkEdgeAction
    edge_id: str | None
    from_name: str
    from_kind: str
    to_name: str
    to_kind: str
    kind: str
    superseded: list[str]
    conflicts: list[str]


@dataclass(frozen=True, slots=True)
class BulkImportResult:
    """Aggregate outcome of one batch.

    ``dry_run`` echoes the call-site flag so callers (REST handler,
    CLI renderer) can branch on it without reading the request side.
    Counts are derived but pre-computed so the JSON shape is stable
    for the operator's eye (the consumer's onboarding doc renders
    them).
    """

    dry_run: bool
    created: int
    updated: int
    conflicts: int
    rows: list[BulkEdgeResult]


# ---------------------------------------------------------------------------
# Errors (HTTP-agnostic; API layer maps to status codes)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class BulkImportRowError:
    """One row's validation failure, attached to a
    :class:`BulkImportValidationError`.

    ``index`` is the source-order position; ``error`` is a short
    machine-readable token (``invalid_kind`` / ``node_not_found`` /
    ``ambiguous_node``); ``message`` is the human-readable diagnostic
    the front layer renders. The shape mirrors the per-row error
    envelopes the REST layer surfaces — one struct per failure rather
    than a free-form string blob, so the CLI / MCP fronts can render
    a structured "row 3: invalid_kind 'made-up'" list.
    """

    index: int
    error: str
    message: str
    name: str | None = None
    kind: str | None = None
    kinds: list[str] | None = None


class BulkImportValidationError(ValueError):
    """Aggregate validation failure for one or more rows.

    Raised after the validation pass collects every row's error — the
    batch is rejected atomically, but the operator sees **all** the
    problems in one shot rather than fixing one and rediscovering the
    next on the rerun. The REST layer maps this to a 422 with the
    structured ``errors`` array in ``detail``.
    """

    def __init__(self, errors: list[BulkImportRowError]) -> None:
        self.errors = errors
        super().__init__(f"bulk import rejected: {len(errors)} row(s) failed validation")


# ---------------------------------------------------------------------------
# Public service
# ---------------------------------------------------------------------------


async def bulk_import_edges(
    session: AsyncSession,
    operator: Operator,
    rows: list[BulkImportRow],
    *,
    dry_run: bool = False,
) -> BulkImportResult:
    """Annotate every row in ``rows`` in one transaction (or plan only).

    The function performs two passes:

    1. **Validation pass.** Resolves both endpoints of every row,
       validates the ``kind`` against the open slug grammar
       (:data:`~meho_backplane.db.models.KIND_SLUG_PATTERN`), and
       records what the apply pass would do (``create`` for a row that
       does not yet exist; ``update`` for a row that matches an
       existing ``(tenant, from, to, kind)``; ``conflict`` for a row
       whose endpoint pair already carries a §6 conflict marker).
       Failure on any row aggregates into a single
       :class:`BulkImportValidationError` carrying every row's
       per-row :class:`BulkImportRowError`.

       The pass runs inside a transaction so the endpoint and edge
       reads see a consistent snapshot. In dry-run mode no row is
       mutated and no audit row is inserted.

    2. **Apply pass.** Skipped under ``dry_run=True``. Otherwise opens
       a single ``session.begin()`` block, annotates each row inside
       it (:func:`_apply_row`, the same writes as
       :func:`annotate_edge_in_txn`), and commits. One audit row per
       edge is written inside the transaction.

    Each pass reads the endpoint nodes and the edges leaving them in a
    few queries (:func:`_load_batch_graph`) and works on them in memory,
    and the apply pass writes everything in one flush at the commit. So
    the number of queries does not grow with the number of rows: a
    batch of a thousand edges is not tens of thousands of round trips.

    Args:
        session: Caller-owned :class:`AsyncSession` with **no active
            transaction**. The function opens its own
            ``session.begin()`` block (twice — once for validation,
            once for apply); reusing a session that already has a
            txn-in-flight is a programming error.
        operator: The acting principal. Supplies the tenant scope
            (every endpoint resolution + every edge upsert respects
            ``operator.tenant_id``) and the audit attribution.
        rows: Source-ordered list of :class:`BulkImportRow`. Empty
            list is a no-op (returns a zero-row result; no
            validation error). The caller is free to dedupe inputs;
            this function does not.
        dry_run: When true, the apply pass is skipped. The returned
            :class:`BulkImportResult` echoes the plan with
            ``edge_id=None`` on every row; no audit row is written,
            no broadcast event is published.

    Returns:
        A :class:`BulkImportResult` carrying the per-row outcomes +
        the aggregate counts.

    Raises:
        BulkImportValidationError: One or more rows failed validation
            (invalid ``kind``, missing endpoint, ambiguous endpoint).
            The error carries every row's failure; partial rejection
            is the deliberate semantics — a malformed batch is never
            partially applied.
    """
    if not rows:
        return BulkImportResult(dry_run=dry_run, created=0, updated=0, conflicts=0, rows=[])

    # ----- Pass 1: validation in a read-only transaction --------------------
    #
    # We open a single ``session.begin()`` block so every resolver
    # lookup + every existing-edge probe sees a consistent snapshot.
    # The pass either succeeds (apply pass is allowed to proceed) or
    # fails atomically — no partial annotate ever leaks past this
    # check. The dry-run path also exits through this branch (with
    # the transaction rolled back via the ``raise`` path on the
    # else-clause when ``dry_run`` is true; see below).

    errors: list[BulkImportRowError] = []
    plan_rows: list[BulkEdgeResult] = []

    async with session.begin():
        graph = await _load_batch_graph(session, operator.tenant_id, rows)
        for index, row in enumerate(rows):
            try:
                action, edge_summary = _classify_row(graph, index, row)
            except _RowValidationError as exc:
                errors.append(exc.error)
                continue
            plan_rows.append(
                BulkEdgeResult(
                    index=index,
                    action=action,
                    edge_id=edge_summary.edge_id,
                    from_name=edge_summary.from_name,
                    from_kind=edge_summary.from_kind,
                    to_name=edge_summary.to_name,
                    to_kind=edge_summary.to_kind,
                    kind=edge_summary.kind,
                    superseded=edge_summary.superseded,
                    conflicts=edge_summary.conflicts,
                )
            )

    if errors:
        raise BulkImportValidationError(errors)

    counts = _aggregate_counts(plan_rows)
    if dry_run:
        return BulkImportResult(
            dry_run=True,
            created=counts.created,
            updated=counts.updated,
            conflicts=counts.conflicts,
            rows=plan_rows,
        )

    # ----- Pass 2: apply — one transaction wrapping every annotate ----------

    async with session.begin():
        # Read again: the rows may have changed since the validation pass.
        graph = await _load_batch_graph(session, operator.tenant_id, rows)
        plans: list[AnnotatePlan] = []
        history: list[dict[str, Any]] = []
        for row in rows:
            plan, row_history = _apply_row(session, operator, graph, row)
            plans.append(plan)
            history.extend(row_history)
        # One insert for the history rows of the whole batch. It flushes
        # the new edges first, which the rows point at.
        if history:
            await session.execute(insert(GraphEdgeHistory), history)

    # Re-build the row list with post-commit edge ids so the response
    # can carry the actually-applied row state (the validation-pass
    # plan_rows have stale ids — the upsert path on update may have
    # mutated the existing row, the create path adds a new id we now
    # know).
    applied_rows = _materialise_apply_rows(plans, plan_rows)
    apply_counts = _aggregate_counts(applied_rows)
    _log.info(
        "topology_bulk_import_committed",
        operator_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
        created=apply_counts.created,
        updated=apply_counts.updated,
        conflicts=apply_counts.conflicts,
        total=len(applied_rows),
    )
    return BulkImportResult(
        dry_run=False,
        created=apply_counts.created,
        updated=apply_counts.updated,
        conflicts=apply_counts.conflicts,
        rows=applied_rows,
    )


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Counts:
    created: int
    updated: int
    conflicts: int


def _aggregate_counts(rows: list[BulkEdgeResult]) -> _Counts:
    """Tally action buckets for the result envelope."""
    created = sum(1 for r in rows if r.action == "create")
    updated = sum(1 for r in rows if r.action == "update")
    conflicts = sum(1 for r in rows if r.action == "conflict")
    return _Counts(created=created, updated=updated, conflicts=conflicts)


@dataclass(frozen=True, slots=True)
class _EdgeSummary:
    """Mid-classify holder so the per-row record stays a single struct."""

    edge_id: str | None
    from_name: str
    from_kind: str
    to_name: str
    to_kind: str
    kind: str
    superseded: list[str]
    conflicts: list[str]


class _RowValidationError(Exception):
    """Internal sentinel: the row failed validation; carries the error."""

    def __init__(self, error: BulkImportRowError) -> None:
        self.error = error
        super().__init__(error.message)


def _kind_row_error(index: int, exc: InvalidEdgeKindError) -> _RowValidationError:
    """The row error for a malformed ``kind``; ``kinds`` lists the well-known kinds."""
    return _RowValidationError(
        BulkImportRowError(
            index=index,
            error="invalid_kind",
            message=str(exc),
            kind=exc.kind,
            kinds=sorted(k.value for k in GraphEdgeKind),
        )
    )


def _node_row_error(index: int, exc: NodeNotFoundError | AmbiguousNodeError) -> _RowValidationError:
    """The row error for an endpoint that is missing or ambiguous in the tenant."""
    if isinstance(exc, NodeNotFoundError):
        return _RowValidationError(
            BulkImportRowError(
                index=index,
                error="node_not_found",
                message=str(exc),
                name=exc.name,
                kind=exc.kind,
            )
        )
    return _RowValidationError(
        BulkImportRowError(
            index=index,
            error="ambiguous_node",
            message=str(exc),
            name=exc.name,
            kinds=sorted(exc.kinds),
        )
    )


async def validate_bulk_import_rows(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    rows: list[BulkImportRow],
) -> None:
    """Raise the :class:`BulkImportValidationError` :func:`bulk_import_edges` would raise.

    Checks the ``kind`` and both endpoints of every row in the tenant,
    with the same per-row errors as the validation pass of the import.
    It reads no edge, so it skips the plan (``create`` / ``update`` /
    ``conflict``). All endpoints are looked up together
    (:func:`resolve_nodes`), so the number of queries does not grow with
    the number of rows. Reads only; changes nothing.
    """
    lookups = await resolve_nodes(session, tenant_id, _endpoint_keys(rows))
    errors: list[BulkImportRowError] = []
    for index, row in enumerate(rows):
        try:
            try:
                _validate_kind(row.kind)
            except InvalidEdgeKindError as exc:
                raise _kind_row_error(index, exc) from exc
            for ref in (row.from_ref, row.to_ref):
                _row_node(lookups, index, ref)
        except _RowValidationError as exc:
            errors.append(exc.error)
    if errors:
        raise BulkImportValidationError(errors)


def _endpoint_keys(rows: list[BulkImportRow]) -> list[tuple[str, str | None]]:
    """The ``(name, kind)`` of both endpoints of every row."""
    return [(ref.name, ref.kind) for row in rows for ref in (row.from_ref, row.to_ref)]


def _row_node(
    lookups: dict[tuple[str, str | None], NodeLookup], index: int, ref: NodeRef
) -> GraphNode:
    """The node *ref* names, or the row error for a missing or ambiguous one."""
    found = lookups[(ref.name, ref.kind)]
    if isinstance(found, (NodeNotFoundError, AmbiguousNodeError)):
        raise _node_row_error(index, found) from found
    return found


@dataclass(slots=True)
class _BatchGraph:
    """The endpoint nodes of a batch and every edge that leaves one of them.

    Read in a few queries (:func:`_load_batch_graph`), so the passes look up
    nodes and edges in memory and the number of queries does not grow with
    the number of rows. Every edge a row reads or marks leaves the row's
    ``from`` node: the existing ``(from, to, kind)`` edge, the auto edges of
    the same kind to another node (§6 class 1) and the edges of another
    kind over the same pair (§6 class 2). The filters below match the
    queries of :func:`annotate._mark_same_kind_different_endpoint_superseded`
    and :func:`annotate._mark_incompatible_kinds_conflict`.
    """

    nodes: dict[tuple[str, str | None], NodeLookup]
    edges_from: dict[uuid.UUID, list[GraphEdge]] = field(default_factory=dict)

    def find(self, from_id: uuid.UUID, to_id: uuid.UUID, kind: str) -> GraphEdge | None:
        """The edge on the ``(from, to, kind)`` unique key, or ``None``."""
        for edge in self.edges_from.get(from_id, []):
            if edge.to_node_id == to_id and edge.kind == kind:
                return edge
        return None

    def auto_same_kind_elsewhere(
        self, from_id: uuid.UUID, to_id: uuid.UUID, kind: str
    ) -> list[GraphEdge]:
        """The auto edges of *kind* from *from_id* to another node (§6 class 1)."""
        return [
            edge
            for edge in self.edges_from.get(from_id, [])
            if edge.kind == kind and edge.source == "auto" and edge.to_node_id != to_id
        ]

    def other_kinds(self, from_id: uuid.UUID, to_id: uuid.UUID, kind: str) -> list[GraphEdge]:
        """The edges of another kind over the same pair (§6 class 2)."""
        return [
            edge
            for edge in self.edges_from.get(from_id, [])
            if edge.to_node_id == to_id and edge.kind != kind
        ]

    def add(self, edge: GraphEdge) -> None:
        """Note an edge this batch adds, so later rows see it."""
        self.edges_from.setdefault(edge.from_node_id, []).append(edge)


#: ``from`` node ids per ``IN`` query of :func:`_load_batch_graph`.
_IDS_PER_QUERY = 500


async def _load_batch_graph(
    session: AsyncSession, tenant_id: uuid.UUID, rows: list[BulkImportRow]
) -> _BatchGraph:
    """Read the endpoint nodes of *rows* and every edge leaving one of them.

    Only *tenant_id*'s rows. The edges are read with their stored values,
    also when the session already holds them from the validation pass.
    """
    graph = _BatchGraph(nodes=await resolve_nodes(session, tenant_id, _endpoint_keys(rows)))
    from_ids = sorted(
        {
            found.id
            for row in rows
            if isinstance(found := graph.nodes[(row.from_ref.name, row.from_ref.kind)], GraphNode)
        },
        key=str,
    )
    for start in range(0, len(from_ids), _IDS_PER_QUERY):
        stmt = (
            select(GraphEdge)
            .where(
                GraphEdge.tenant_id == tenant_id,
                GraphEdge.from_node_id.in_(from_ids[start : start + _IDS_PER_QUERY]),
            )
            .execution_options(populate_existing=True)
        )
        for edge in (await session.execute(stmt)).scalars():
            graph.add(edge)
    return graph


def _classify_row(
    graph: _BatchGraph,
    index: int,
    row: BulkImportRow,
) -> tuple[BulkEdgeAction, _EdgeSummary]:
    """Resolve endpoints + kind + existing-row state for one input row.

    Returns the planned action (``create`` / ``update`` / ``conflict``)
    + a summary the result envelope renders. The ``conflict``
    classification is conservative: a pre-existing edge over the same
    endpoint pair that already carries §6 markers (``conflicts_with``
    or ``superseded_by``) routes through ``conflict`` so the operator
    sees the recoverability listing alongside the apply plan. A row
    that fires *new* §6 markers via the conflict-detection scan still
    classifies as ``create``/``update`` here — the marker arrays carry
    the diagnostic the operator needs. Reads *graph* only; changes
    nothing.

    Raises:
        _RowValidationError: Any of the three validation surfaces
            failed for this row.
    """
    # Validate kind first; an invalid row reports only its kind.
    # `kinds` carries the well-known set as suggestions (the vocabulary
    # is open; membership is not enforced).
    try:
        canonical_kind = _validate_kind(row.kind)
    except InvalidEdgeKindError as exc:
        raise _kind_row_error(index, exc) from exc

    from_node = _row_node(graph.nodes, index, row.from_ref)
    to_node = _row_node(graph.nodes, index, row.to_ref)

    existing = graph.find(from_node.id, to_node.id, canonical_kind)

    action: BulkEdgeAction
    edge_id: str | None
    superseded: list[str] = []
    conflicts: list[str] = []
    if existing is None:
        action = "create"
        edge_id = None
    else:
        edge_id = str(existing.id)
        existing_props = existing.properties or {}
        raw_conflicts = existing_props.get("conflicts_with")
        if isinstance(raw_conflicts, list):
            conflicts = [str(c) for c in raw_conflicts]
        if existing_props.get("superseded_by"):
            superseded = [str(existing_props["superseded_by"])]
        # A pre-existing edge that already carries §6 markers gets the
        # ``conflict`` classification so the operator sees it in the
        # plan; a clean re-annotate gets ``update``.
        action = "conflict" if (conflicts or superseded) else "update"

    # Same-kind / different-endpoint: are there auto edges this apply
    # would supersede? The marker write happens in the apply pass.
    incoming_supersedes = [
        str(edge.id)
        for edge in graph.auto_same_kind_elsewhere(from_node.id, to_node.id, canonical_kind)
    ]
    if incoming_supersedes:
        superseded = list({*superseded, *incoming_supersedes})
        if action == "create":
            # A row that creates a curated edge AND supersedes an auto
            # edge surfaces as ``conflict`` so the recoverability
            # listing flags it pre-apply.
            action = "conflict"

    # Incompatible-kind / same-endpoint: §6 class 2. The apply pass
    # stamps bidirectional ``conflicts_with`` markers; pre-apply we
    # surface the row as ``conflict`` so the dry-run plan exposes the
    # recoverability listing for *both* §6 classes.
    incoming_conflict_kinds = [
        str(edge.id) for edge in graph.other_kinds(from_node.id, to_node.id, canonical_kind)
    ]
    if incoming_conflict_kinds:
        conflicts = list({*conflicts, *incoming_conflict_kinds})
        action = "conflict"

    return action, _EdgeSummary(
        edge_id=edge_id,
        from_name=from_node.name,
        from_kind=from_node.kind,
        to_name=to_node.name,
        to_kind=to_node.kind,
        kind=canonical_kind,
        superseded=superseded,
        conflicts=conflicts,
    )


def _resolved(graph: _BatchGraph, ref: NodeRef) -> GraphNode:
    """The node *ref* names; raises the lookup error, as :func:`resolve_node` does."""
    found = graph.nodes[(ref.name, ref.kind)]
    if isinstance(found, (NodeNotFoundError, AmbiguousNodeError)):
        raise found
    return found


def _apply_row(
    session: AsyncSession, operator: Operator, graph: _BatchGraph, row: BulkImportRow
) -> tuple[AnnotatePlan, list[dict[str, Any]]]:
    """Annotate one row against *graph*: the in-memory :func:`annotate_edge_in_txn`.

    Same upsert, same §6 markers, same audit and history rows as the
    single-edge annotate; only the reads come from *graph*. An edge the
    row adds goes into *graph*, so a later row of the batch sees it, as it
    would see it in the database. Adds the edge and audit rows to
    *session* and returns the history rows for the caller to write.
    """
    canonical_kind = _validate_kind(row.kind)
    from_node = _resolved(graph, row.from_ref)
    to_node = _resolved(graph, row.to_ref)
    now = datetime.now(UTC)
    properties = annotation_properties(operator, row.note, row.evidence_url, now)
    existing = graph.find(from_node.id, to_node.id, canonical_kind)
    edge_before: dict[str, Any] | None
    if existing is None:
        edge = new_curated_edge(
            operator=operator,
            from_node=from_node,
            to_node=to_node,
            canonical_kind=canonical_kind,
            properties=properties,
            now=now,
        )
        session.add(edge)
        graph.add(edge)
        edge_before = None
    else:
        edge, edge_before = _merge_onto_existing_edge(
            existing=existing, operator=operator, properties=properties, now=now
        )
    superseded_pairs = _stamp_superseded(
        graph.auto_same_kind_elsewhere(from_node.id, to_node.id, canonical_kind), edge.id
    )
    conflict_pairs = _stamp_conflicts(
        graph.other_kinds(from_node.id, to_node.id, canonical_kind), edge
    )
    return record_annotate(
        session,
        operator,
        AnnotateWrite(
            from_node=from_node,
            to_node=to_node,
            kind=canonical_kind,
            edge=edge,
            edge_before=edge_before,
            was_created=existing is None,
            superseded_pairs=superseded_pairs,
            conflict_pairs=conflict_pairs,
            note=row.note,
            evidence_url=row.evidence_url,
            now=now,
        ),
    )


def _materialise_apply_rows(
    plans: list[AnnotatePlan],
    plan_rows: list[BulkEdgeResult],
) -> list[BulkEdgeResult]:
    """Rebuild per-row results with post-commit edge ids + final markers.

    The validation pass produced ``plan_rows`` keyed by source index;
    the apply pass produced :class:`AnnotatePlan` objects in the same
    order. The plan ids point at the freshly-flushed (or refreshed)
    rows, and the audit payload carries the final ``superseded`` /
    ``conflicts`` lists post-marker-write — so we re-pack the result
    using those authoritative numbers.

    The per-row ``action`` is re-derived from the apply pass's actual
    insert-vs-merge outcome (:attr:`AnnotatePlan.was_created`) plus the
    post-commit marker arrays, **not** carried forward from the pass-1
    plan. The pass-1 ``action`` is a *prediction* that two situations
    can invalidate:

    1. **Intra-batch duplicates.** Two rows in the same batch resolving
       to the same ``(from, to, kind)`` triple — pass-1 saw the row as
       missing for both rows (the first row was not yet flushed); pass-2
       inserts on row N and merges on row N+1. Carrying pass-1's action
       forward would count both as ``create`` and report 2 created
       edges when the DB only holds 1.

    2. **Inter-pass races.** A concurrent transaction inserted the row
       between pass-1 and pass-2. Pass-1 planned ``create``; pass-2 got
       a unique-constraint hit on flush, then the second annotate
       merged onto the racing row. Pass-1's action no longer reflects
       what actually happened.

    Re-deriving from the apply outcome makes the reported counts match
    the committed DB state by construction. Any post-commit marker
    array — ``superseded`` (§6 class 1, same-kind/different-endpoint)
    or ``conflicts`` (§6 class 2, incompatible-kind/same-endpoint) —
    forces ``action='conflict'`` so the recoverability listing
    surfaces; otherwise ``was_created`` distinguishes ``create``
    (fresh insert) from ``update`` (idempotent merge).
    """
    out: list[BulkEdgeResult] = []
    for plan_row, applied in zip(plan_rows, plans, strict=True):
        payload = applied.audit_payload
        edge = applied.edge
        superseded = [str(s) for s in payload.get("superseded", [])]
        conflicts = [str(c) for c in payload.get("conflicts", [])]
        action: BulkEdgeAction
        if superseded or conflicts:
            action = "conflict"
        elif applied.was_created:
            action = "create"
        else:
            action = "update"
        out.append(
            BulkEdgeResult(
                index=plan_row.index,
                action=action,
                edge_id=str(edge.id),
                from_name=plan_row.from_name,
                from_kind=plan_row.from_kind,
                to_name=plan_row.to_name,
                to_kind=plan_row.to_kind,
                kind=plan_row.kind,
                superseded=superseded,
                conflicts=conflicts,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Front adapters (shared by the MCP dry-run front and the typed-op apply
# handler so the two paths coerce input + serialise output identically).
# ---------------------------------------------------------------------------


def build_bulk_import_rows(rows: list[dict[str, Any]]) -> list[BulkImportRow]:
    """Coerce a list of param dicts into :class:`BulkImportRow` objects.

    Each dict is one single-edge annotate's params (the row grammar is
    :data:`~meho_backplane.connectors.topology.schemas.ANNOTATE_PARAMETER_SCHEMA`):
    ``from_name`` / ``kind`` / ``to_name`` plus the optional
    ``from_node_kind`` / ``to_node_kind`` pins and ``note`` /
    ``evidence_url``. Shared by the ``meho_topology_bulk_import`` MCP
    front (dry-run) and the ``topology.bulk_import`` typed-op handler
    (apply) so the two paths build identical rows from identical input.
    """
    return [
        BulkImportRow(
            from_ref=NodeRef(str(row["from_name"]), row.get("from_node_kind")),
            kind=str(row["kind"]),
            to_ref=NodeRef(str(row["to_name"]), row.get("to_node_kind")),
            note=row.get("note"),
            evidence_url=row.get("evidence_url"),
        )
        for row in rows
    ]


def serialize_bulk_result(result: BulkImportResult) -> dict[str, Any]:
    """Render a :class:`BulkImportResult` into the JSON wire shape.

    Matches
    :data:`~meho_backplane.connectors.topology.schemas.BULK_IMPORT_RESPONSE_SCHEMA`.
    Shared by the dry-run and apply fronts so both return the same
    envelope.
    """
    return {
        "dry_run": result.dry_run,
        "created": result.created,
        "updated": result.updated,
        "conflicts": result.conflicts,
        "rows": [
            {
                "index": row.index,
                "action": row.action,
                "edge_id": row.edge_id,
                "from_name": row.from_name,
                "from_kind": row.from_kind,
                "to_name": row.to_name,
                "to_kind": row.to_kind,
                "kind": row.kind,
                "superseded": row.superseded,
                "conflicts": row.conflicts,
            }
            for row in result.rows
        ],
    }


def serialize_bulk_validation_error(exc: BulkImportValidationError) -> dict[str, Any]:
    """Render a :class:`BulkImportValidationError` into the structured detail shape.

    Mirrors the REST ``422 invalid_bulk`` body
    (``api/v1/topology.bulk_import_edges_route``) so the MCP front can
    surface every row's failure together on the ``error.data`` member of
    a JSON-RPC -32602 — the same "fix the whole file in one pass"
    diagnostic the REST front gives.
    """
    return {
        "error": "invalid_bulk",
        "errors": [
            {
                "index": e.index,
                "error": e.error,
                "message": e.message,
                "name": e.name,
                "kind": e.kind,
                "kinds": e.kinds,
            }
            for e in exc.errors
        ],
    }
