# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Pydantic schemas for the audit-query substrate.

Three consumer-facing models — :class:`AuditQueryFilters` (input),
:class:`AuditEntry` (one row), :class:`AuditQueryResult` (page of rows +
next-cursor). All frozen via ``ConfigDict(frozen=True)`` so a row handed to a
caller cannot mutate after construction.

Substrate-vs-issue-body reconciliation
======================================

The G8.1 Initiative (#334) and Task body (#465) advertise a richer
:class:`AuditEntry` shape than the ``audit_log`` table actually carries today.
The substrate ships the consumer-facing shape so T2 (REST) / T3 (CLI) / T4
(MCP) dispatch through a stable surface, but several fields are not yet
backed by real columns and are populated as :data:`None` until follow-up
tasks land the schema additions:

* ``principal_name`` — partially populated as of G0.15-T3 #1212. The MCP
  audit writer (``meho_backplane.mcp.audit.write_mcp_audit_row``) now
  merges ``Operator.name`` and ``Operator.email`` (both JWT-derived) into
  ``audit_log.payload`` under the keys ``principal_name`` /
  ``principal_email``, and ``_build_audit_entry`` reads
  ``payload['principal_name']`` onto this field. The chassis HTTP audit
  middleware (``meho_backplane.audit``) still does not bind the name claim
  to contextvars and continues to leave the field None on HTTP-method
  rows; closing that gap is a separate follow-up.
* ``parent_audit_id`` — composite-operation lineage column landed by
  G0.6-T7 (#398) via migration ``0006``. Populated on the returned row from
  ``audit_log.parent_audit_id`` (G8.2-T3 #1011). The flat filter on
  ``parent_audit_id`` is an exact match that returns the direct children of
  one row (#4030).
* ``agent_session_id`` — the MCP-session correlation column landed by
  G8.2-T1 (#1009) via migration ``0014``. Populated on the returned row from
  ``audit_log.agent_session_id``; the filter is un-gated (G8.2-T3 #1011) and
  drives the per-session replay query
  (:func:`~meho_backplane.audit_query.replay.replay_session`).
* ``broadcast_event_id`` — the FK direction is the reverse of what the
  Task body implies: :class:`BroadcastEvent.audit_id` points at the audit
  row, not vice versa. Always None.

The three computed fields — ``op_id``, ``op_class``, ``result_status`` — are
derived at query time using the same logic the broadcast middleware uses on
the publish side (``meho_backplane.audit._resolve_op_id_and_class_override``,
``meho_backplane.broadcast.events.classify_op``,
``meho_backplane.audit._classify_http_status``). MCP-written rows carry
``op_id`` / ``op_class`` inside the ``payload`` JSON dict (see
``mcp/handlers.py:214-221``); HTTP-written rows derive them from
``f"http.{method.lower()}:{path}"``.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_serializer

from meho_backplane.db.models import AuditEventClass
from meho_backplane.settings import get_settings

__all__ = [
    "AuditEntry",
    "AuditQueryFilters",
    "AuditQueryResult",
    "EventClassCounts",
    "MyRecentPage",
    "ReplayNode",
]


class AuditQueryFilters(BaseModel):
    """Filters for the ``query_audit`` handler.

    ``tenant_id`` is **not** on this model — it is a separate mandatory
    argument to :func:`~meho_backplane.audit_query.query.query_audit` so it
    can never be supplied by an operator-controllable input. The handler
    injects it from the validated JWT.

    Glob semantics: ``op_id`` accepts shell-style ``*`` wildcards
    (``"k8s.pod.*"``), which the query handler translates to SQL ``LIKE``
    with ``%`` substitution. ``?`` and bracket expressions are not supported
    in v0.2 — the consumer use case is prefix matching, not arbitrary glob.

    Duration shorthand (``"24h"`` / ``"7d"``) is **not** parsed here — that
    belongs in the T2 / T3 router layer. T1 accepts absolute :class:`datetime`
    values only; the router parses the shorthand into an absolute timestamp
    before constructing the filter object.
    """

    model_config = ConfigDict(frozen=True)

    target: str | None = None
    # Partial, case-insensitive match on the user id (``operator_sub``) or
    # the name (``payload['principal_name']``) -- #4668.
    principal: str | None = None
    # Exact match on the user id only. Not on the REST body or the MCP
    # input schema: the "my recent" views set it from the caller's own
    # token so the result never widens to another person's rows.
    principal_sub: str | None = None
    op_id: str | None = None
    op_class: str | None = None
    result_status: str | None = None
    since: datetime | None = None
    until: datetime | None = None
    audit_id: uuid.UUID | None = None
    parent_audit_id: uuid.UUID | None = None
    agent_session_id: uuid.UUID | None = None
    work_ref: str | None = None
    # Exact match on ``audit_log.event_class`` (#3733). ``None`` (the
    # default) applies no class filter, so a query returns every class --
    # the same rows it returned before the column existed.
    event_class: AuditEventClass | None = None
    # Whether the row has a stored flight-recorder trace (#4855). ``True``
    # keeps only the ``operation_execution`` rows with a ``dispatch_trace``
    # row for the same audit id and tenant: the rows the trace route
    # returns a trace for. ``False`` keeps the other rows. ``None`` (the
    # default) applies no filter.
    has_trace: bool | None = None
    # Rows the audit writer marked (#6452). ``full_row_lost=True`` keeps only
    # the short rows (the database refused the full row); ``text_changed=True``
    # keeps only the rows where a character or a number was replaced so the
    # table could store it. ``False`` keeps the other rows. ``None`` (the
    # default) applies no filter.
    full_row_lost: bool | None = None
    text_changed: bool | None = None
    limit: int = Field(default=100, ge=1, le=1000)
    cursor: str | None = None


class AuditEntry(BaseModel):
    """One row of the audit query result.

    Field-to-column mapping (see module docstring for the substrate
    reconciliation):

    * ``id`` ← ``audit_log.id``
    * ``ts`` ← ``audit_log.occurred_at``
    * ``tenant_id`` ← ``audit_log.tenant_id``
    * ``tenant_name`` ← LEFT JOIN ``tenant.name`` ON ``audit_log.tenant_id``.
      ``None`` when the tenant row is gone; show ``tenant_id`` then.
    * ``principal_sub`` ← ``audit_log.operator_sub``
    * ``target_id`` ← ``audit_log.target_id``
    * ``target_name`` ← LEFT JOIN ``targets.name`` ON ``audit_log.target_id``
    * ``method`` / ``path`` / ``status_code`` / ``request_id`` / ``duration_ms``
      / ``payload`` ← columns of the same name
    * ``op_id`` / ``op_class`` / ``result_status`` — computed at query time
    * ``parent_audit_id`` ← ``audit_log.parent_audit_id`` (lineage)
    * ``agent_session_id`` ← ``audit_log.agent_session_id`` (MCP session)
    * ``work_ref`` ← ``audit_log.work_ref`` (external change-ticket reference;
      work_ref I1-T1). NULL until a bind source lands (I1-T2); the flat
      ``work_ref`` filter on :class:`AuditQueryFilters` takes the whole id (see its field).
    * ``principal_name`` ← ``payload['principal_name']`` when set. The MCP
      audit-write helper (``write_mcp_audit_row``) populates it from
      ``Operator.name`` since G0.15-T3; HTTP-chassis rows remain
      None pending a separate fix to bind ``name`` to contextvars in
      ``verify_jwt_and_bind``.
    * ``sandbox_mode`` ← ``audit_log.sandbox_mode`` (the column keeps its
      old name). A row written since release 0.50: whether test mode was
      on. A row written by an older release: whether the old sandbox mode
      was on.
    * ``actor_sub`` ← ``audit_log.actor_sub``: the agent that acted
      for the person in ``principal_sub``, in a run the person started.
      ``None`` when nobody acted for another login.
    * ``actor_name`` — the agent's name, read from ``actor_sub``
      (``agent:<name>``). ``None`` when ``actor_sub`` is not of that form.
    * ``caller_kind`` ← ``audit_log.caller_kind`` (the kind of caller).
      Left out of the answer when the row has none.
    * ``broadcast_event_id`` — v0.2 placeholder, always None (FK direction
      is reversed: ``BroadcastEvent.audit_id`` points at the audit row).
    """

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    ts: datetime
    tenant_id: uuid.UUID | None
    tenant_name: str | None = None
    principal_sub: str
    principal_name: str | None
    target_id: uuid.UUID | None
    target_name: str | None
    method: str
    path: str
    status_code: int
    request_id: uuid.UUID | None
    duration_ms: Decimal | None
    payload: dict[str, Any]
    op_id: str
    op_class: str
    result_status: str
    parent_audit_id: uuid.UUID | None
    agent_session_id: uuid.UUID | None
    work_ref: str | None
    # Policy-gate verdict stamped on the row (#130): ``auto-execute`` /
    # ``needs-approval`` / ``deny``, or ``None`` on rows where no gate ran
    # (pre-#130 rows, pre-gate usage errors, system-internal writers). Sourced
    # from the real ``audit_log.policy_decision`` column, so a consumer reads
    # the verdict directly instead of joining ``method``+``path`` + parsing
    # ``payload``.
    policy_decision: str | None
    # The policy rule that matched the call and the policy file version
    # (#6044), from ``audit_log.policy_rule`` / ``policy_version``. A rule
    # that ends with ``(shadow)`` did not decide: an older row, written
    # while the old policy evaluator ran in shadow mode. Without the mark
    # it decided. ``None`` when no gate ran.
    policy_rule: str | None = None
    policy_version: int | None = None
    # What kind of accountable event the row records (#3733), from the real
    # ``audit_log.event_class`` column. Rows written before the column
    # existed read as ``legacy_request``.
    event_class: str
    # Whether test mode (``YOLO_MODE``) was on when the instance wrote the row
    # (#4622), from the real ``audit_log.sandbox_mode`` column. A row that
    # a release before 0.50 wrote holds whether the old sandbox mode was
    # on; no stored row is changed. Rows written before the column existed
    # read as ``False``.
    sandbox_mode: bool
    # The agent that acted for the person in ``principal_sub`` (#5773), from
    # the real ``audit_log.actor_sub`` column, and the agent's name from it.
    actor_sub: str | None = None
    actor_name: str | None = None
    # The id of the login that a secret store accepted when the secret this
    # call used was read, from ``audit_log.secret_read_as``. The read can be
    # in this call or in an earlier call (a login MEHO kept in memory), so a
    # value does not prove a new store read. Or one of three fixed texts:
    # ``meho`` when the store saw MEHO's own identity; ``check-runner`` when
    # the check runner read the secret and its token has no readable id;
    # ``kept-login:reader-unknown`` when the call used a login MEHO kept in
    # memory and it is not known whose login read it. ``None`` when no login
    # read a secret for this call. An answer carries the field only
    # while ``AUDIT_SECRET_READ_AS`` is on (see ``_hide_secret_read_as``).
    secret_read_as: str | None = None
    # The kind of caller (``person``, ``personal_agent``, ``service_agent``,
    # ``runner`` or ``system``), from ``audit_log.caller_kind``. An answer
    # leaves the field out for a row with no kind (an older row); it never
    # sends ``null``.
    caller_kind: str | None = None
    broadcast_event_id: uuid.UUID | None

    @model_serializer(mode="wrap")
    def _hide_secret_read_as(self, handler):  # type: ignore[no-untyped-def]
        """Leave ``secret_read_as`` out while its switch is off, and an empty ``caller_kind``."""
        # No annotations on purpose: a return type would replace the answer's
        # schema in the API file with a plain object.
        data = handler(self)
        if not get_settings().audit_secret_read_as:
            data.pop("secret_read_as", None)
        if data.get("caller_kind") is None:
            data.pop("caller_kind", None)
        return data


class ReplayNode(AuditEntry):
    """One node of a per-session audit-replay tree (G8.2-T3).

    Subclasses :class:`AuditEntry` so it carries every audit field verbatim —
    forward-compatible with the v0.2.next compliance-export contract, which
    treats a replay node as an audit row plus its position in the session
    graph. Two structural fields are added:

    * ``depth`` — distance from the session root. ``0`` for roots; assigned
      during tree assembly in :func:`~meho_backplane.audit_query.replay.replay_session`.
    * ``children`` — the node's direct children, ordered by ``(occurred_at,
      id)``. Self-referential — the forward reference is resolved by the
      module-level :func:`ReplayNode.model_rebuild` call below.

    Frozen like its parent: a node handed to a caller cannot mutate after the
    tree is built.
    """

    model_config = ConfigDict(frozen=True)

    depth: int
    children: list[ReplayNode] = Field(default_factory=list)


# Resolve the ``list[ReplayNode]`` self-reference now that the class exists.
ReplayNode.model_rebuild()


class AuditQueryResult(BaseModel):
    """Page of audit rows plus the forward-only continuation cursor.

    ``next_cursor`` is :data:`None` when fewer than ``limit`` rows were
    available (the query reached the end of the matching set). Consumers
    iterate by re-issuing the same filter with ``cursor = next_cursor``
    until ``next_cursor`` is None.
    """

    model_config = ConfigDict(frozen=True)

    rows: list[AuditEntry]
    next_cursor: str | None


class EventClassCounts(BaseModel):
    """Rows per event class, and the start of the counted window (#3747)."""

    model_config = ConfigDict(frozen=True)

    counts: dict[str, int]
    since: datetime


class MyRecentPage(BaseModel):
    """Unified list envelope for ``GET /api/v1/audit/my-recent``.

    The `{items, next_cursor}` shape codified in
    ``docs/codebase/api-shape-conventions.md`` §2. It carries the same
    audit rows and forward-only cursor as :class:`AuditQueryResult`, but
    names the list field ``items`` (not ``rows``) so the reference list
    endpoints agree on one envelope. The sibling audit-query endpoints
    (``/query`` / ``/who-touched`` / ``/by-work-ref``) keep the
    :class:`AuditQueryResult` ``rows`` shape and are out of the §2
    reference set.
    """

    model_config = ConfigDict(frozen=True)

    items: list[AuditEntry]
    next_cursor: str | None = None
