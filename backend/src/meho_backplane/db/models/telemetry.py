# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Records of what ran: dispatch traces and spans, request usage events,
and operation search and call records.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal

import sqlalchemy as sa
from sqlalchemy import (
    JSON,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import _PORTABLE_JSON, Base

__all__ = [
    "DispatchTrace",
    "DispatchTraceSpan",
    "OperationCallRecord",
    "OperationSearchRecord",
    "RequestUsageEvent",
]


class DispatchTrace(Base):
    """Per-dispatch flight-recorder trace header (#3212, F6).

    The durable-but-short-lived debugging exhaust for one governed
    dispatch: a header row here plus its ordered :class:`DispatchTraceSpan`
    children capture the vendor call(s) a connector made, the composite
    sub-steps, and the JSONFlux reduction. Decision of record:
    ``docs/decisions/dispatch-flight-recorder.md``.

    The trace is **referenced from** the dispatch's ``audit_log`` row, never
    embedded in it: :attr:`AuditLog` stays slim and append-only (the
    permanent record of account), and the trace is a side channel the
    retention reaper (:mod:`meho_backplane.flight_recorder.reaper`) deletes
    on its own cadence without ever touching the audit row. The linkage
    points from the trace to the audit row via :attr:`audit_id` -- the same
    downstream-of-audit direction as :attr:`BroadcastEvent.audit_id` /
    :attr:`AddonStepEvent.audit_id` / :attr:`GraphNodeHistory.audit_id`.

    Schema decisions for :class:`DispatchTrace`:

    * ``id`` -- UUID primary key. Portable :class:`Uuid` (``UUID`` on PG,
      ``CHAR(32)`` on SQLite). No ``gen_random_uuid()`` server default -- the
      write API (:func:`meho_backplane.flight_recorder.store.record_trace`)
      always supplies ``id`` via ``default=uuid.uuid4`` on insert, matching the
      ``addon_step_event`` (``0083``) precedent.
    * ``audit_id`` -- UUID NOT NULL. **Soft-FK** to :attr:`AuditLog.id`
      (no DB-level ``REFERENCES``): the trace is downstream of the audit
      write, and the audit row's own retention is independent of the
      trace's, so a real FK would couple the two lifecycles the decision
      deliberately keeps separate. Unique index
      ``dispatch_trace_audit_id_idx`` -- one trace header per dispatch.
    * ``tenant_id`` -- UUID NOT NULL with a real ``REFERENCES tenant(id)``
      FK. Same brand-new-substrate rationale as :class:`Document` /
      :class:`BroadcastOverride` / :class:`AddonStepEvent`: a trace is only
      ever written for a tenant that opted capture in, so the id always
      resolves and the FK makes the ownership invariant unbreakable.
    * ``created_at`` -- ``timestamptz`` NOT NULL. Capture time. PG-side
      ``now()`` server default; the ORM also declares
      ``default=lambda: datetime.now(UTC)`` for the SQLite dev/test path.
    * ``expires_at`` -- ``timestamptz`` NOT NULL. The retention deadline,
      stamped at write time as ``created_at + resolved_retention_days`` (F4;
      the per-tenant window resolved by
      :mod:`meho_backplane.flight_recorder.config`). The reaper is a
      portable ``WHERE expires_at < now()`` sweep, so the per-tenant window
      math lives in the resolver (unit-tested) and the reaper stays a plain
      bounded delete. Indexed (``dispatch_trace_expires_at_idx``) so the
      sweep rides a btree scan.
    * ``redaction_uncertain`` -- Boolean NOT NULL DEFAULT ``false``. The F5
      redaction-uncertainty degrade flag: set by the capture/redaction seam
      (#3213 / #3214) when a header, body path, or op family could not be
      proven fully redacted. The agent-read surface (a sibling task)
      withholds any trace with this flag set from the agent handle, keeping
      it operator-only. Stored here (a header-level attribute) so the seam
      that writes it needs no further migration.

    The model deliberately ships with no helper methods: the write path is
    :func:`meho_backplane.flight_recorder.store.record_trace`, the retention
    path is the reaper, and the read paths are sibling tasks.
    """

    __tablename__ = "dispatch_trace"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Soft-FK to audit_log.id -- see class docstring. No DB REFERENCES.
    audit_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        nullable=False,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    redaction_uncertain: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    # Request id and caller of the call (migration 0169). They let a trace be
    # found without its audit row. NULL on a trace stored before the change.
    request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    operator_sub: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        # One trace header per dispatch: unique on the soft-FK to audit_log.
        Index(
            "dispatch_trace_audit_id_idx",
            "audit_id",
            unique=True,
            postgresql_using="btree",
        ),
        # Drives the retention reaper's ``WHERE expires_at < now()`` sweep.
        Index(
            "dispatch_trace_expires_at_idx",
            "expires_at",
            postgresql_using="btree",
        ),
        Index("dispatch_trace_request_id_idx", "request_id", postgresql_using="btree"),
        Index(
            "dispatch_trace_operator_created_idx",
            "tenant_id",
            "operator_sub",
            "created_at",
            postgresql_using="btree",
        ),
    )


class DispatchTraceSpan(Base):
    """One ordered span within a :class:`DispatchTrace` (#3212, F6).

    A span is a single captured step of a dispatch -- a vendor HTTP call, a
    composite sub-step, the JSONFlux reduction, or a typed-handler
    interaction. Spans are ordered within their trace by :attr:`seq` and
    hang off the header via a real ``REFERENCES dispatch_trace(id)
    ON DELETE CASCADE`` FK, so the retention reaper deletes a header's spans
    with it (and an explicit span-first delete in the reaper keeps the sweep
    correct even where the SQLite ``foreign_keys`` pragma is off).

    The span's redacted, capped payload -- method, URL, redacted headers,
    the redacted/capped body, the JSONFlux input/kept/output sizes, the
    result-handle id -- lives in the free-form :attr:`attributes` JSON. This
    task (#3212) owns the container shape; the capture seam (#3214) and the
    redaction engine (#3213) own what goes into it. The frequently-queried
    axes (:attr:`status`, :attr:`duration_ms`) are hoisted to typed columns.

    Schema decisions for :class:`DispatchTraceSpan`:

    * ``id`` -- UUID primary key (portable :class:`Uuid`, ORM-supplied
      ``default=uuid.uuid4``; no ``gen_random_uuid()`` server default, matching
      the ``0083`` precedent).
    * ``trace_id`` -- UUID NOT NULL, real ``REFERENCES dispatch_trace(id)
      ON DELETE CASCADE`` FK. Cascade so header retention takes the spans.
    * ``seq`` -- Integer NOT NULL. 0-based ordering within the trace.
      Composite index ``dispatch_trace_span_trace_seq_idx`` on
      ``(trace_id, seq)`` drives the ordered read and the index PG wants
      behind the ``trace_id`` FK's cascade.
    * ``span_kind`` -- Text NOT NULL. One of ``vendor_call`` /
      ``composite_step`` / ``jsonflux_reduction`` / ``typed`` / ``opaque``
      (the decision's enumerated span kinds). Text (no DB ``CHECK``) so a
      new kind lands without a migration; the seam validates.
    * ``name`` -- Text NOT NULL. Human label (``"GET /repos/{owner}/{repo}"``,
      ``"jsonflux.reduce"``, a composite sub-step name).
    * ``started_at`` -- ``timestamptz`` NOT NULL. Span start time.
    * ``duration_ms`` -- ``numeric(10,2)`` nullable. Same shape as
      :attr:`AuditLog.duration_ms`.
    * ``status`` -- Text nullable. HTTP status code (as text) or
      ``"ok"``/``"error"`` for non-HTTP spans.
    * ``attributes`` -- portable JSON (JSONB on PG) NOT NULL DEFAULT ``{}``.
      The redacted, capped span detail; inner shape owned by the seam.
    """

    __tablename__ = "dispatch_trace_span"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    trace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("dispatch_trace.id", ondelete="CASCADE"),
        nullable=False,
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    span_kind: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    duration_ms: Mapped[Decimal | None] = mapped_column(
        Numeric(10, 2),
        nullable=True,
    )
    status: Mapped[str | None] = mapped_column(Text, nullable=True)
    attributes: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )

    __table_args__ = (
        # Ordered read within a trace + the index PG wants behind the
        # ``trace_id`` FK's cascade.
        Index(
            "dispatch_trace_span_trace_seq_idx",
            "trace_id",
            "seq",
            postgresql_using="btree",
        ),
    )


class RequestUsageEvent(Base):
    """One privacy-bounded usage event at the REST or MCP boundary (#3734).

    Routine activity (a list, a search, a resource read) is usage, not an
    accountable action. This table keeps it apart from ``audit_log``. It is
    written by :mod:`meho_backplane.request_usage.collector` and only when
    ``REQUEST_USAGE_RETENTION_DAYS`` is set; the retention job deletes rows
    older than that window. During the dual-write phase the wrapper
    ``audit_log`` rows are still written too.

    The row holds only opaque ids and bounded labels. It never holds a
    request body, a query string, tool arguments, a prompt, a token, or a
    target name. ``route`` is a route template or a registered MCP tool /
    resource template / method name, never a concrete path.

    * ``kind`` -- ``request_finished`` (one per boundary) or
      ``context_selected`` (optional; says context was picked, never that
      it was followed).
    * ``tenant_id`` -- soft reference, same as ``audit_log.tenant_id``.
    * ``outcome`` -- bounded code (``ok`` / ``client_error`` / ``denied``
      / ``not_found`` / ``rate_limited`` / ``server_error``); ``NULL`` on
      ``context_selected``.
    * ``correlation_id`` -- opaque id that links a ``context_selected``
      event to later evaluation data; ``NULL`` on ``request_finished``.
    * ``tool_texts`` -- ``short`` when the MCP session asked for the short
      tool texts with ``?texts=short``; ``NULL`` otherwise (migration
      ``0158``).

    Indexes are declared in migrations ``0107`` and ``0113``:
    ``(tenant_id, occurred_at)`` for tenant-scoped window reads,
    ``occurred_at`` for the retention delete, and ``session_id`` for the
    reflex advisory's "did this session read the feed" check (#3757).
    """

    __tablename__ = "request_usage_event"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    session_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    run_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    correlation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    transport: Mapped[str] = mapped_column(Text, nullable=False)
    route: Mapped[str] = mapped_column(Text, nullable=False)
    outcome: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[Decimal | None] = mapped_column(Numeric(12, 2), nullable=True)
    tool_texts: Mapped[str | None] = mapped_column(Text, nullable=True)


class OperationSearchRecord(Base):
    """One ``search_operations`` call: what it was asked and what it returned.

    Written by :mod:`meho_backplane.operation_picks.recorder`, only when
    ``REQUEST_USAGE_RETENTION_DAYS`` is set. The request usage retention job
    deletes rows older than that window. Migration ``0147`` makes the table.

    * ``transport`` -- ``mcp``, ``rest`` or ``agent`` (a hosted agent run).
    * ``mode`` -- ``ranked`` (a query) or ``exact`` (one ``op_id``).
    * ``op_ids`` -- the returned operation ids, in rank order.
    * ``query_hash`` -- SHA-256 of the query text; ``NULL`` in exact mode.
    * ``query_text`` -- the query itself, only when
      ``OPERATION_SEARCH_STORE_QUERY_TEXT`` is on. Otherwise ``NULL``.
    """

    __tablename__ = "operation_search_record"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    session_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    transport: Mapped[str] = mapped_column(Text, nullable=False)
    connector_id: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[str] = mapped_column(Text, nullable=False)
    group_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    search_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False)
    op_ids: Mapped[list[str]] = mapped_column(JSON().with_variant(JSONB(), "postgresql"))
    query_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    query_text: Mapped[str | None] = mapped_column(Text, nullable=True)


class OperationCallRecord(Base):
    """One ``call_operation`` call, linked to the search it followed.

    Written next to :class:`OperationSearchRecord`, under the same switch
    and retention. ``search_id`` is the newest search of the same caller,
    session and connector within five minutes, or ``NULL`` when there was
    none. ``rank`` is the 1-based place of ``op_id`` in that search's
    results, or ``NULL`` when it was not there. ``outcome`` is the call's
    status (``ok``, ``error``, ``denied``, ...) or ``unknown_op``.
    """

    __tablename__ = "operation_call_record"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    session_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    transport: Mapped[str] = mapped_column(Text, nullable=False)
    connector_id: Mapped[str] = mapped_column(Text, nullable=False)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    search_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    rank: Mapped[int | None] = mapped_column(Integer, nullable=True)
