# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/api/v1/audit/*`` — REST surface for the audit-query substrate (G8.1-T2).

Mounts six routes. Five dispatch through the T1
:func:`~meho_backplane.audit_query.query_audit` handler; the sixth
(replay, G8.2-T4) dispatches through
:func:`~meho_backplane.audit_query.replay_session`. The class counters
(#3747) live in :mod:`meho_backplane.api.v1.audit_counts`:

* ``POST /api/v1/audit/query`` — full filter; body is
  :class:`~meho_backplane.api.v1.audit_models.AuditQueryRequest`.
* ``GET /api/v1/audit/who-touched/{target}`` — pre-canned shortcut
  bound to ``target=<path>``.
* ``GET /api/v1/audit/by-work-ref/{ref}`` — pre-canned shortcut bound
  to ``work_ref=<path>`` (whole ticket id); the "show every write
  authorised by change-ticket X" lookup (work_ref I1-T1 #1655).
* ``GET /api/v1/audit/my-recent`` — pre-canned shortcut bound to
  ``principal_sub=<operator.sub>`` (exact match on the user id).
* ``GET /api/v1/audit/show/{audit_id}`` — single-row fetch. 404 (not
  403) when the audit row is not in the operator's tenant, so the
  route never leaks the existence of an audit row across tenants.
* ``GET /api/v1/audit/sessions/{session_id}/replay`` — per-session
  parent/child replay tree (G8.2-T4), dispatching through
  :func:`~meho_backplane.audit_query.replay_session`. An unknown or
  foreign session yields ``root=[]`` / ``row_count=0`` (never 404 —
  same cross-tenant non-leakage posture as ``show``). A session
  larger than :data:`_REPLAY_ROW_CAP` rows returns 413 from a
  count-first guard evaluated *before* the recursive tree build runs,
  so a runaway session cannot produce an unbounded response or pay
  the cost of materializing the tree just to reject it.

Tenant scoping
==============

Every route passes ``operator.tenant_id`` (lifted from the JWT by
:func:`~meho_backplane.auth.rbac.require_role`) to the substrate as
the mandatory keyword-only ``tenant_id`` argument. Client-supplied
``tenant_id`` (or any other unknown field) in the POST body is
rejected at 422 ``extra_forbidden`` per
:class:`AuditQueryRequest`'s ``extra="forbid"`` config (G0.9-T2 /
#729); the route never reads tenant from the body. Cross-tenant
queries are impossible by construction.

Audit-on-audit-query (decision #3, ``docs/decisions/locked-decisions.md``)
======================================================================

Every route binds two audit-override contextvars before calling the
substrate so the row this request writes (via the chassis
:class:`~meho_backplane.audit.AuditMiddleware`) carries the canonical
audit-surface identity:

* ``audit_op_id`` — the four query routes write under
  ``"meho.audit.query"`` (regardless of which one the operator hit);
  the replay route writes under ``"meho_audit_replay"``. Operators
  querying ``audit_log`` for "everyone who used the audit-query
  surface" filter on ``payload->>'op_id' = 'meho.audit.query'``, and
  on ``'meho_audit_replay'`` for replay usage.
* ``audit_op_class = "audit_query"`` — bound by *every* route
  (including replay). It flips the broadcast event into aggregate-only
  mode per :func:`~meho_backplane.broadcast.events.classify_op`
  policy: SSE feed + Slack subscribers see
  ``{op_id, result_status, row_count}`` only, never the request filter
  contents or the replayed ``ReplayNode`` payload. Audit-query filter
  shapes and a replayed session tree both encode the investigation
  target and the investigator's hunch — both are privacy-sensitive.

``audit_row_count`` is bound after the substrate call returns so the
broadcast event's row-count field reflects the actual returned
cardinality.

RBAC
====

The five **flat / self-scoped** routes (``query``, ``who-touched``,
``by-work-ref``, ``my-recent``, ``show``) require ``operator`` role
minimum (:class:`~meho_backplane.auth.operator.TenantRole.OPERATOR`):
``read_only`` gets 403; ``tenant_admin`` gets 200. The shape mirrors
:mod:`~meho_backplane.api.v1.retrieve` and
:mod:`~meho_backplane.api.v1.retrieve_usage`. These match the MCP
``query_audit`` tool, which is also ``operator``-gated — including its
``shape="tree"`` *self-session* replay, which holds only the rows of
the caller's own calls.

The **cross-session replay** route
(``GET /api/v1/audit/sessions/{session_id}/replay``) takes an
*arbitrary* ``session_id`` and reconstructs another principal's full
session trace — a privileged forensic act. It requires ``tenant_admin``
(#1843): ``read_only`` and ``operator`` get 403; ``tenant_admin`` gets
200. This aligns the REST surface with the MCP posture, where
cross-session replay is the ``tenant_admin``-gated ``meho_audit_replay``
tool (the operator-level ``query_audit`` ``shape="tree"`` path replays
*only your own* session). Before #1843 the REST route gated cross-session
replay at ``operator``, making the web/CLI surface more permissive than
MCP and than ``docs/cross-repo/audit-replay.md``; tightening to
``tenant_admin`` closes that gap. Self-scoped audit access
(``my-recent``, an operator querying their own principal) stays at
``operator`` — only the arbitrary-session forensic path is lifted.

Who reads which rows: a person reads every row of the tenant. A service
login (an agent, a runner, an add-on, any client-credentials login)
reads only the rows of its own calls on every route here, whatever role
it carries (:func:`~meho_backplane.audit_query.own_rows_sub`). A row or a
session of another login answers like one that does not exist.

Error mapping
=============

* :class:`~meho_backplane.audit_query.DurationParseError`
  (``since`` / ``until`` shorthand) → 400 with the parser's message.
* :class:`~meho_backplane.audit_query.InvalidCursorError` (tampered
  cursor) → 400 with the substrate's message.
* :class:`~meho_backplane.audit_query.UnsupportedFilterError` → 400 with
  the column-name message from the substrate. No filter raises it today;
  ``parent_audit_id`` and ``agent_session_id`` are both normal filters.

Other exceptions propagate; the chassis middleware turns them into 500.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Final

import sqlalchemy as sa
import structlog
from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.api.v1.audit_models import (
    AuditEntryDetail,
    AuditQueryRequest,
    AuditReplayResult,
    AuditTraceResult,
    AuditTraceSearchResult,
)
from meho_backplane.audit_query import (
    AuditQueryFilters,
    AuditQueryResult,
    DurationParseError,
    InvalidCursorError,
    MyRecentPage,
    ReplayNode,
    UnsupportedFilterError,
    count_loose_rows_in_forest,
    own_rows_sub,
    parse_duration,
    query_audit,
    replay_session,
)
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.rbac import require_role
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass, AuditLog
from meho_backplane.flight_recorder import (
    TraceView,
    find_traces,
    load_trace,
    should_expose_to_agent,
)
from meho_backplane.flight_recorder.agent_view import agent_view_trace
from meho_backplane.session_store.audit_links import (
    may_read_sessions,
    session_links_on,
    stored_session_for,
)
from meho_backplane.work_ref import WORK_REF_FILTER_DESCRIPTION, WorkRefFilter

__all__ = ["router"]

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])

_log = structlog.get_logger(__name__)

#: Module-level :class:`Depends` closure for the flat / self-scoped
#: routes' RBAC gate (``operator`` minimum). Built once at import time to
#: satisfy ruff's B008 rule, matching the convention
#: :mod:`~meho_backplane.api.v1.retrieve_usage` established.
_require_operator = Depends(require_role(TenantRole.OPERATOR, reads_only=True))

#: RBAC gate for the cross-session replay route (#1843). Replaying an
#: *arbitrary* ``session_id`` exposes another principal's full session
#: trace, so it is a ``tenant_admin`` forensic act — matching the MCP
#: ``meho_audit_replay`` tool and ``docs/cross-repo/audit-replay.md``.
#: The operator-level paths above stay self-/flat-scoped.
_require_tenant_admin = Depends(require_role(TenantRole.TENANT_ADMIN))

#: Canonical op_id every audit-query call (POST + 3 GET shortcuts) emits
#: via the ``audit_op_id`` contextvar override honoured by
#: :func:`~meho_backplane.audit._resolve_op_id_and_class_override`. The companion
#: ``op_class="audit_query"`` flips the broadcast event into aggregate-
#: only mode.
_AUDIT_QUERY_OP_ID: Final[str] = "meho.audit.query"

#: op_id the replay route (G8.2-T4) emits. Distinct from
#: :data:`_AUDIT_QUERY_OP_ID` so operators can tell replay usage apart
#: from flat-query usage in ``audit_log``; it shares the same
#: ``op_class="audit_query"`` so the broadcast event stays aggregate-
#: only (no ``ReplayNode`` tree in the SSE / Slack payload).
_AUDIT_REPLAY_OP_ID: Final[str] = "meho_audit_replay"

#: op_id the flight-recorder trace route (#3215) emits. Distinct from the
#: query / replay op_ids so operators can tell trace-read usage apart in
#: ``audit_log``; shares ``op_class="audit_query"`` so the read stays
#: aggregate-only on the broadcast feed (it reveals the investigation target).
_AUDIT_TRACE_OP_ID: Final[str] = "meho_audit_trace"

#: Hard cap on the number of anchor rows a single replay may carry. A
#: session above this returns 413 from the route's count-first guard
#: (before the recursive tree build runs). The CLI (T5) turns the 413
#: into a redirect to ``meho audit query --session-id``.
_REPLAY_ROW_CAP: Final[int] = 10_000

#: Default ``since`` for the two duration-shorthand GET routes. 24
#: hours matches the issue body's default and the chassis's general
#: "what happened today" framing.
_DEFAULT_SINCE: Final[str] = "24h"


def _bind_audit_overrides(op_id: str = _AUDIT_QUERY_OP_ID) -> None:
    """Bind the audit-override contextvars BEFORE the substrate call.

    Binding early — i.e. before the substrate runs — means a handler
    exception still produces an audit row carrying the correct
    ``op_id`` / ``op_class``; the row-count is bound after success
    because a partial query never produced rows. Mirrors
    :func:`~meho_backplane.api.v1.retrieve_usage._bind_request_audit_context`.

    :param op_id: the ``audit_op_id`` to bind. Defaults to the
        canonical query op_id so the four query routes keep their
        existing behaviour with no call-site change; the replay route
        passes :data:`_AUDIT_REPLAY_OP_ID`. ``op_class`` is always
        ``"audit_query"`` — every route on this surface is
        aggregate-only by policy.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=op_id,
        audit_op_class="audit_query",
        row_is_audit_query=True,
    )


async def _dispatch(
    filters: AuditQueryFilters,
    *,
    operator: Operator,
    own_rows_only: bool = True,
) -> AuditQueryResult:
    """Acquire a session, call :func:`query_audit`, bind ``audit_row_count``.

    Centralises the substrate dispatch so each route handler stays
    focused on filter construction. The tenant is the caller's own. A
    service login reads only the rows of its own calls
    (:func:`~meho_backplane.audit_query.own_rows_sub`); a person reads
    every row of the tenant. ``own_rows_only=False`` reads every row of the
    tenant for any caller and binds no ``audit_row_count``; only
    :func:`trace` uses it, and it checks the row's owner and binds the
    count itself. Maps the substrate's operator-
    facing validation errors (:class:`InvalidCursorError`,
    :class:`UnsupportedFilterError`) to 400 — other exceptions
    propagate and the chassis turns them into 500.
    """
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as session:
            result = await query_audit(
                filters,
                tenant_id=operator.tenant_id,
                session=session,
                owner_sub=own_rows_sub(operator) if own_rows_only else None,
            )
    except (InvalidCursorError, UnsupportedFilterError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Row count flows into the broadcast event's ``row_count`` field
    # via ``audit_row_count`` (per ``broadcast/events.py::_maybe_row_count``),
    # giving SSE / Slack subscribers an aggregate signal without
    # revealing the request filter or the matched audit rows.
    if own_rows_only:
        structlog.contextvars.bind_contextvars(audit_row_count=len(result.rows))
    return result


@router.post("/query", response_model=AuditQueryResult)
async def query(
    body: AuditQueryRequest,
    operator: Operator = _require_operator,
) -> AuditQueryResult:
    """Run a tenant-scoped audit query with arbitrary filter combinations.

    Body fields mirror :class:`AuditQueryFilters` except ``since`` /
    ``until`` are duration strings (``"24h"`` / ``"7d"`` / ISO-8601)
    parsed at the router layer. Client-supplied ``tenant_id`` (or any
    other unknown field) in the body is rejected at 422
    ``extra_forbidden`` per :class:`AuditQueryRequest`'s
    ``extra="forbid"`` config; the route always passes
    ``operator.tenant_id`` to the substrate.
    """
    _bind_audit_overrides()
    try:
        filters = body.to_filters()
    except DurationParseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await _dispatch(filters, operator=operator)


@router.get("/who-touched/{target}", response_model=AuditQueryResult)
async def who_touched(
    target: str,
    since: str = Query(default=_DEFAULT_SINCE, max_length=32),
    limit: int = Query(default=100, ge=1, le=1000),
    operator: Operator = _require_operator,
) -> AuditQueryResult:
    """Audit rows that touched *target* within the *since* window.

    Pre-canned shortcut over :func:`query_audit` with the ``target``
    filter bound to the path param. The substrate matches *target*
    against the ``targets`` table scoped to the operator's tenant; a
    non-matching name returns an empty result, never an error.
    """
    _bind_audit_overrides()
    now = datetime.now(UTC)
    try:
        since_dt = parse_duration(since, now=now)
    except DurationParseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    filters = AuditQueryFilters(target=target, since=since_dt, limit=limit)
    return await _dispatch(filters, operator=operator)


@router.get("/by-work-ref/{ref:path}", response_model=AuditQueryResult)
async def by_work_ref(
    ref: Annotated[WorkRefFilter, Path(description=WORK_REF_FILTER_DESCRIPTION)],
    since: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=100, ge=1, le=1000),
    operator: Operator = _require_operator,
) -> AuditQueryResult:
    """Audit rows authorised by the external change-ticket reference *ref*.

    Pre-canned shortcut over :func:`query_audit` with the ``work_ref``
    filter bound to the path param (work_ref I1-T1 #1655) — the headline
    "show every write authorised by ticket X" lookup. ``ref`` is the whole
    ticket id (e.g. ``gh:evoila/meho#1``), not a search term. White space at
    both ends is ignored. A value with control or invisible characters, or
    longer than 256 characters, is refused with an error. A valid value that
    matches no row returns an empty result.

    Unlike :func:`who_touched` / :func:`my_recent`, ``since`` has **no**
    default window: a change-ticket lookup wants the whole governed history
    of that ref, not just the last 24h. Passing ``?since=`` narrows it when
    a window is wanted.

    The path converter is ``{ref:path}`` (not the default ``{ref}``) because a
    work_ref carries embedded slashes — ``gh:evoila/meho#1`` — that the default
    converter would refuse to match (404). The ``#`` is passed percent-encoded
    (``%23``); FastAPI decodes it. The OpenAPI path string is still
    ``/api/v1/audit/by-work-ref/{ref}``.
    """
    _bind_audit_overrides()
    since_dt = None
    if since is not None:
        now = datetime.now(UTC)
        try:
            since_dt = parse_duration(since, now=now)
        except DurationParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    filters = AuditQueryFilters(work_ref=ref, since=since_dt, limit=limit)
    return await _dispatch(filters, operator=operator)


@router.get("/my-recent", response_model=MyRecentPage)
async def my_recent(
    since: str = Query(default=_DEFAULT_SINCE, max_length=32),
    limit: int = Query(default=100, ge=1, le=1000),
    operator: Operator = _require_operator,
) -> MyRecentPage:
    """Audit rows the calling operator produced within the *since* window.

    The user id is taken from ``operator.sub`` (the JWT subject) and
    matched exactly, so an operator cannot see another operator's
    recent activity through this route — for that, the full POST
    surface filters on ``principal`` (user id or name, partial match).

    Returns the unified ``{"items": [...], "next_cursor": ...}`` list
    envelope per ``docs/codebase/api-shape-conventions.md`` §2 (#2338
    breaking pass — the response shape converged from the v0.8.0
    :class:`AuditQueryResult` ``{"rows": [...]}`` shape onto the
    reference envelope, renaming ``rows`` -> ``items``; the
    ``?envelope=v2`` opt-in that bridged the migration was retired),
    carrying the same forward-only cursor. The sibling audit-query
    endpoints (``/query`` / ``/who-touched`` / ``/by-work-ref``) keep
    the :class:`AuditQueryResult` ``rows`` shape and are out of the §2
    reference set.
    """
    _bind_audit_overrides()
    now = datetime.now(UTC)
    try:
        since_dt = parse_duration(since, now=now)
    except DurationParseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    filters = AuditQueryFilters(principal_sub=operator.sub, since=since_dt, limit=limit)
    result = await _dispatch(filters, operator=operator)
    return MyRecentPage(items=result.rows, next_cursor=result.next_cursor)


@router.get("/show/{audit_id}", response_model=AuditEntryDetail)
async def show(
    audit_id: uuid.UUID,
    operator: Operator = _require_operator,
) -> AuditEntryDetail:
    """Fetch a single audit row by id, scoped to the operator's tenant.

    Cross-tenant probe semantics: the substrate's first WHERE clause
    is always ``tenant_id = operator.tenant_id``, so a request for an
    ``audit_id`` that exists but belongs to another tenant returns
    zero rows. The route then surfaces 404 — never 403 — so a probing
    operator cannot distinguish "row doesn't exist" from "row belongs
    to another tenant".

    ``stored_session_id`` names the stored agent session of the row (#4904).
    It is sent only with the switch ``AUDIT_SESSION_LINKS`` on, to a person
    who may read sessions
    (:func:`~meho_backplane.session_store.audit_links.may_read_sessions`).
    For anyone else, and for a row with no stored session, the answer has
    no such field: it is the same as before the switch existed.
    """
    _bind_audit_overrides()
    filters = AuditQueryFilters(audit_id=audit_id, limit=1)
    result = await _dispatch(filters, operator=operator)
    if not result.rows:
        raise HTTPException(status_code=404, detail="audit row not found")
    entry = result.rows[0]
    link = None
    if session_links_on() and may_read_sessions(operator):
        async with get_sessionmaker()() as session:
            link = await stored_session_for(
                session,
                tenant_id=operator.tenant_id,
                audit_id=entry.id,
                agent_session_id=entry.agent_session_id,
                payload=entry.payload,
            )
    return AuditEntryDetail(
        **entry.model_dump(), stored_session_id=link.session_id if link else None
    )


async def _load_trace_for(operator: Operator, audit_id: uuid.UUID) -> TraceView | None:
    """Load the trace of *audit_id* that *operator* may read, or ``None``.

    A person gets every trace of the tenant. An agent or service login
    gets only the trace of a call it made itself (the trace's
    ``operator_sub`` is its own ``sub``); a trace with no stored caller is
    never shown to it. An agent login also gets a trace only when the
    tenant lets agents read traces, and never one marked
    ``redaction_uncertain``. The tenant switch is checked first, so a
    tenant that keeps traces from agents has no trace loaded for them.
    """
    is_agent = operator.principal_kind is PrincipalKind.AGENT
    if is_agent and not await should_expose_to_agent(tenant_id=operator.tenant_id):
        return None
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        view = await load_trace(session, audit_id=audit_id, tenant_id=operator.tenant_id)
    if view is None:
        return None
    if is_agent and view.redaction_uncertain:
        return None
    if _reads_own_traces_only(operator) and (
        not view.operator_sub or view.operator_sub != operator.sub
    ):
        return None
    if is_agent:
        return await _agent_copy(view)
    return view


async def _trace_asked_by(sub: str, audit_id: uuid.UUID, *, tenant_id: uuid.UUID) -> bool:
    """True when the stored trace of *audit_id* names *sub* as its caller.

    The caller of a trace is the login that asked for the call, also when a
    person approved it and the audit row names that person.
    """
    async with get_sessionmaker()() as session:
        view = await load_trace(session, audit_id=audit_id, tenant_id=tenant_id)
    return view is not None and view.operator_sub == sub


async def _agent_copy(view: TraceView) -> TraceView | None:
    """The copy of *view* an agent login reads, or ``None`` when it cannot be made.

    A Kubernetes span has its secret env values, command-line secrets and
    annotation secrets hidden
    (:mod:`meho_backplane.flight_recorder.agent_view`). When the copy fails,
    the agent gets no trace.
    """
    try:
        return await agent_view_trace(view)
    except Exception:
        _log.warning("audit_trace_agent_copy_failed", audit_id=str(view.audit_id), exc_info=True)
        return None


def _reads_own_traces_only(operator: Operator) -> bool:
    """True when *operator* may read only the traces of its own calls."""
    return operator.principal_kind in (PrincipalKind.AGENT, PrincipalKind.SERVICE)


@router.get("/traces", response_model=AuditTraceSearchResult)
async def search_traces(
    request_id: uuid.UUID | None = Query(default=None),
    caller: str | None = Query(default=None, max_length=512),
    since: str = Query(default=_DEFAULT_SINCE, max_length=32),
    until: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=20, ge=1, le=100),
    operator: Operator = _require_operator,
) -> AuditTraceSearchResult:
    """Find stored flight-recorder traces without their audit row (#6452).

    Filters: ``request_id`` (the id of the request that made the call),
    ``caller`` (the exact login subject of the caller) and the window
    ``since`` / ``until`` (duration shorthand or ISO-8601; ``since`` defaults
    to 24 hours). The newest traces come first. Use it when the audit row of
    a call was never stored, so ``GET /{audit_id}/trace`` cannot be used.

    The trace tables hold the request id and the caller since migration
    ``0169``; an older trace is found by the time window only. The access
    rules are those of the single trace read: a person reads every trace of
    the tenant; an agent or service login reads only the traces of its own
    calls (its ``caller`` value is ignored); an agent login reads none
    unless the tenant lets agents read traces, and never a trace marked
    ``redaction_uncertain``.
    """
    _bind_audit_overrides(_AUDIT_TRACE_OP_ID)
    now = datetime.now(UTC)
    try:
        since_dt = parse_duration(since, now=now)
        until_dt = parse_duration(until, now=now) if until is not None else None
    except DurationParseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    is_agent = operator.principal_kind is PrincipalKind.AGENT
    if is_agent and not await should_expose_to_agent(tenant_id=operator.tenant_id):
        return AuditTraceSearchResult(items=[])
    async with get_sessionmaker()() as session:
        items = await find_traces(
            session,
            tenant_id=operator.tenant_id,
            request_id=request_id,
            # An agent or service login reads only its own traces: its
            # ``caller`` is ignored.
            operator_sub=operator.sub if _reads_own_traces_only(operator) else caller,
            since=since_dt,
            until=until_dt,
            include_redaction_uncertain=not is_agent,
            limit=limit,
        )
    if is_agent:
        copies = [await _agent_copy(item) for item in items]
        items = [item for item in copies if item is not None]
    structlog.contextvars.bind_contextvars(audit_row_count=len(items))
    return AuditTraceSearchResult(items=items)


@router.get("/{audit_id}/trace", response_model=AuditTraceResult)
async def trace(
    audit_id: uuid.UUID,
    operator: Operator = _require_operator,
) -> AuditTraceResult:
    """Fetch the flight-recorder trace for one dispatch, scoped to the tenant.

    The **operator read surface** of the dispatch flight recorder
    (``docs/decisions/dispatch-flight-recorder.md``): the ordered, already
    redacted+capped spans a governed dispatch produced. Read-only — it renders
    what the capture/redaction seams stored and never
    re-processes, un-redacts, or writes.

    A person keeps **full** access, independent of the agent gate: this serves
    redaction-uncertain traces too, surfacing ``trace.redaction_uncertain`` so
    an operator sees when a trace was withheld from agents. Paired add-ons
    use this same route — no separate add-on surface. A paired add-on logs in
    as a service login, so it gets the traces of its own calls.

    An **agent** login gets the same rules as the agent read
    (:mod:`meho_backplane.flight_recorder.agent_read`): no trace unless the
    tenant lets agents read traces
    (:func:`~meho_backplane.flight_recorder.should_expose_to_agent`), only
    the trace of a call the agent made itself, and never a trace marked
    ``redaction_uncertain``. A **service** login gets only the trace of a
    call it made itself. Each answers ``trace_present=False``, like a
    dispatch with no trace. A call that ran after a person approved it
    belongs to the login that asked for it.

    Absence has two levels. A missing / cross-tenant **audit row** is a 404
    (never 403), matching :func:`show`: the existence check runs through the
    tenant-scoped substrate, so a foreign ``audit_id`` yields zero rows and the
    answer is the same as for an id that does not exist. An audit row that
    exists but carries **no trace** is a 200 with ``trace_present=False`` —
    capture is a best-effort opt-in
    (F1/F7), so "no trace" is a normal observable state, not an error.

    A service login reads only the rows of its own calls, so for a row of
    another login it gets the same 404. One case differs: a call that ran
    after a person approved it. Its audit row names the person who
    approved, but its trace names the login that asked for the call. That
    login gets the trace (:func:`_trace_asked_by`); the answer holds no
    field of the approver's audit row.

    Tenant isolation is enforced twice: the existence check is tenant-scoped,
    and :func:`~meho_backplane.flight_recorder.load_trace` additionally filters
    the trace header on ``tenant_id`` as defence in depth.

    Only an ``operation_execution`` row resolves to the flight recorder; any
    other class answers ``trace_present=False``.
    """
    _bind_audit_overrides(_AUDIT_TRACE_OP_ID)
    # Audit-existence gate first: 404 (never 403) on a missing / cross-tenant
    # row, exactly as ``show`` does — so a probing operator cannot distinguish
    # "no such dispatch" from "dispatch in another tenant".
    audit = await _dispatch(
        AuditQueryFilters(audit_id=audit_id, limit=1),
        operator=operator,
        own_rows_only=False,
    )
    # The stored row count is bound only after the owner check, so a row of
    # another login and a missing row leave the same count (0) in the
    # caller's own audit row.
    structlog.contextvars.bind_contextvars(audit_row_count=0)
    if not audit.rows:
        raise HTTPException(status_code=404, detail="audit row not found")
    owner_sub = own_rows_sub(operator)
    row = audit.rows[0]
    if (
        owner_sub is not None
        and row.principal_sub != owner_sub
        and not (
            row.event_class == AuditEventClass.OPERATION_EXECUTION
            and await _trace_asked_by(owner_sub, audit_id, tenant_id=operator.tenant_id)
        )
    ):
        raise HTTPException(status_code=404, detail="audit row not found")
    structlog.contextvars.bind_contextvars(audit_row_count=1)

    event_class = row.event_class
    view = None
    if event_class == AuditEventClass.OPERATION_EXECUTION:
        view = await _load_trace_for(operator, audit_id)

    return AuditTraceResult(
        audit_id=audit_id,
        trace_present=view is not None,
        trace=view,
        event_class=event_class,
    )


async def _count_session_rows(
    session_id: uuid.UUID,
    *,
    tenant_id: uuid.UUID,
    session: AsyncSession,
    owner_sub: str | None = None,
) -> int:
    """Cheap tenant-scoped count of a session's *anchor* rows.

    ``SELECT count(*) FROM audit_log WHERE agent_session_id = :id AND
    tenant_id = :tid`` — hits the ``audit_log_agent_session_id_idx``
    b-tree, materializes no rows, and never walks lineage. It is the
    bound the count-first 413 guard evaluates and the ``row_count``
    the 200 body echoes, so both report the same number.

    The closure :func:`~meho_backplane.audit_query.replay_session`
    walks can pull in NULL-session lineage children (a composite
    ``dispatch_child`` whose own ``agent_session_id`` is NULL); those
    are deliberately *not* counted — "session rows" are defined by the
    ``agent_session_id`` anchor, matching the issue's WHERE clause.

    ``owner_sub`` counts only the rows of that login (a service login).
    """
    stmt = (
        sa.select(sa.func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.agent_session_id == session_id,
            AuditLog.tenant_id == tenant_id,
        )
    )
    if owner_sub is not None:
        stmt = stmt.where(AuditLog.operator_sub == owner_sub)
    return await session.scalar(stmt) or 0


async def _count_excluded_null_session_rows(
    *,
    tenant_id: uuid.UUID,
    session: AsyncSession,
    owner_sub: str | None = None,
) -> int:
    """Count the tenant's ``method=MCP`` rows with a NULL ``agent_session_id``.

    These are calls from clients that never negotiated a session via the
    ``initialize`` handshake (#2700): the row records the operation but
    carries no lineage key, so it can never anchor or be walked by *any*
    session replay. Reporting the tally alongside ``row_count`` lets an
    investigator tell an empty forest (this session did nothing) apart
    from an empty history (this identity's MCP traffic is
    un-negotiated and structurally invisible to lineage).

    The count is scoped to ``method='MCP'`` on purpose: only the MCP
    audit path populates ``agent_session_id`` at all, so NULLs on other
    methods (CLI / REST rows) are not "excluded" from a surface they
    were never part of. Tenant-scoped and independent of any
    ``session_id`` — the un-negotiated rows belong to no session.

    ``owner_sub`` counts only the rows of that login (a service login).
    """
    stmt = (
        sa.select(sa.func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.tenant_id == tenant_id,
            AuditLog.method == "MCP",
            AuditLog.agent_session_id.is_(None),
        )
    )
    if owner_sub is not None:
        stmt = stmt.where(AuditLog.operator_sub == owner_sub)
    return await session.scalar(stmt) or 0


async def _replay_tree(
    session_id: uuid.UUID,
    *,
    tenant_id: uuid.UUID,
    owner_sub: str | None,
    session: AsyncSession,
) -> tuple[int, list[ReplayNode]]:
    """Return the anchor row count and the tree of one session.

    With *owner_sub* set (a service login, whatever role it carries), only
    the login's own rows are counted and walked: the tree, ``row_count``
    and every other count of the answer hold only its own stored rows. So
    a session of another login answers ``(0, [])``, the same as a session
    that does not exist. A session above
    :data:`_REPLAY_ROW_CAP` anchor rows raises 413 before the tree is built.
    """
    row_count = await _count_session_rows(
        session_id,
        tenant_id=tenant_id,
        session=session,
        owner_sub=owner_sub,
    )
    if row_count > _REPLAY_ROW_CAP:
        # Bind the count so the audit-on-replay broadcast still
        # reports the (rejected) cardinality, then refuse before
        # the recursive build runs.
        structlog.contextvars.bind_contextvars(audit_row_count=row_count)
        # FastAPI 0.136 renamed the 413 constant to
        # ``HTTP_413_CONTENT_TOO_LARGE`` (same value, 413) and
        # deprecated the old ``..._REQUEST_ENTITY_TOO_LARGE`` spelling.
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail={"detail": "session_too_large", "row_count": row_count},
        )
    root = await replay_session(
        session_id,
        tenant_id=tenant_id,
        session=session,
        owner_sub=owner_sub,
    )
    return row_count, root


@router.get("/sessions/{session_id}/replay", response_model=AuditReplayResult)
async def replay(
    session_id: uuid.UUID,
    operator: Operator = _require_tenant_admin,
) -> AuditReplayResult:
    """Replay one agent session as a tenant-scoped parent/child tree.

    **RBAC (#1843): ``tenant_admin`` required.** This route takes an
    *arbitrary* ``session_id`` and reconstructs another principal's full
    session trace — a privileged forensic act, not self-service. It
    therefore gates at ``tenant_admin`` (``read_only`` / ``operator`` →
    403), matching the MCP ``meho_audit_replay`` tool and
    ``docs/cross-repo/audit-replay.md``. An operator replaying *their
    own* session uses the MCP ``query_audit`` ``shape="tree"`` path
    instead (operator-level, self-session-only). Cross-tenant isolation
    is unchanged and orthogonal to this gate (see below).

    Dispatches through
    :func:`~meho_backplane.audit_query.replay_session`. ``tenant_id``
    is always ``operator.tenant_id`` from the JWT, never client input,
    so a session belonging to another tenant — or one that does not
    exist — yields ``root=[]`` / ``row_count=0`` (never 404; a foreign
    session is indistinguishable from an empty one, the same
    non-leakage posture :func:`show` takes).

    A session larger than :data:`_REPLAY_ROW_CAP` anchor rows returns
    413 from a count-first guard. The count runs *before*
    :func:`replay_session`, so a runaway session never materializes its
    tree just to be rejected — the recursive build is skipped entirely.

    The 200 body also carries ``loose_row_count`` (#4670): the nodes in
    the tree whose parent id names no row in the tenant — see
    :func:`~meho_backplane.audit_query.count_loose_rows_in_forest`.

    The 200 body also carries ``excluded_null_session_count`` (#2700):
    the tenant-wide tally of ``method=MCP`` rows with a NULL
    ``agent_session_id`` (clients that never negotiated a session).
    Those rows can never be part of any replay, so surfacing the count
    keeps an empty forest (``row_count=0``) distinguishable from an
    empty history — see :func:`_count_excluded_null_session_rows`.
    """
    _bind_audit_overrides(_AUDIT_REPLAY_OP_ID)
    owner_sub = own_rows_sub(operator)
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        row_count, root = await _replay_tree(
            session_id,
            tenant_id=operator.tenant_id,
            owner_sub=owner_sub,
            session=session,
        )
        excluded_null_session_count = await _count_excluded_null_session_rows(
            tenant_id=operator.tenant_id,
            session=session,
            owner_sub=owner_sub,
        )
        loose_row_count = await count_loose_rows_in_forest(
            root,
            tenant_id=operator.tenant_id,
            session=session,
            owner_sub=owner_sub,
        )

    structlog.contextvars.bind_contextvars(audit_row_count=row_count)
    return AuditReplayResult(
        root=root,
        session_id=session_id,
        tenant_id=operator.tenant_id,
        row_count=row_count,
        excluded_null_session_count=excluded_null_session_count,
        loose_row_count=loose_row_count,
    )
