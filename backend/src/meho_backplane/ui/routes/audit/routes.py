# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: file-size — pre-existing >600-line audit console router
# (predates #3215, which adds only the drawer trace-pane hook); splitting the
# surface router is out of scope for this task.

"""Audit-query forensic console: a filter form over unbounded history.

Initiative #1841 (G10.15 Audit-query forensic console), Task #1944 (T1).

The console already has a live activity feed (``/ui/broadcast``) and a
24h replay pane, but no **forensic** query surface: an operator could not
answer "who touched target X over all of history", "every write authorised
by ticket Y", or "show me audit row Z" from the console -- they reached for
the CLI. This surface is the entry chassis: a filter form, forward-cursor
paging, and one-click pivots to the pre-canned shortcuts (who-touched /
by-work-ref) and to the replay tree (T3).

Why a session BFF and not the Bearer ``/api/v1/audit/*`` routes
---------------------------------------------------------------

The REST audit routes (``api/v1/audit.py``) are Bearer-gated over a
verified JWT. A browser carrying only the BFF session cookie cannot
authenticate them. So this module dispatches the audit-query substrate
:func:`meho_backplane.audit_query.query_audit` **in-process** with
``tenant_id=session.tenant_id`` -- the same console-surface pattern the
approvals / corpus surfaces use. The in-process call avoids a self-HTTP hop
the cookie could not auth anyway, and ``tenant_id`` comes from the validated
session only, never a query parameter, so a tenant-A operator can never
surface tenant-B rows (the substrate's first WHERE clause is
``audit_log.tenant_id = :tenant_id``).

Two routes, one query
=====================

* ``GET /ui/audit`` -- the full page (``audit/index.html``, extends
  ``base.html``, sidebar highlight ``active_surface="audit"``): the filter
  form (target / principal / op_id / op_class dropdown / result_status /
  ``since`` / ``until`` duration text / work_ref) plus the first result
  page. Sets + echoes the CSRF cookie via :func:`mint_csrf_token` exactly
  as the broadcast feed does -- the form ``hx-get``s and the chassis
  convention pairs the cookie even though every route here is GET.
* ``GET /ui/audit/results`` -- the HTMX fragment swap target for the filter
  form **and** the forward-cursor pager. ``partial=rows`` (the "Load more"
  append fetch) returns ONLY the page's ``<li>`` rows plus an out-of-band
  pager re-render; any other value returns the full ``audit/_results.html``
  console block. No back button is rendered -- the substrate cursor is
  forward-only (:class:`AuditQueryResult`); paging back is "re-run from
  page 1".

Forward cursor vs the approvals offset pager
============================================

The approvals history list (``approvals/routes.py``) ships the same
"Load more" append affordance, but it pages via an **offset** + an
over-fetch-one ``has_more`` flag. This surface threads the substrate's
opaque **forward cursor** (``next_cursor``) instead: the rendered UX is
identical, the continuation token differs. The substrate itself already
over-fetches ``limit + 1`` to compute ``next_cursor``, so this surface
reads ``has_more`` straight off ``result.next_cursor is not None``.

Error mapping (mirrors the REST route, never a 500 on operator input)
====================================================================

* :class:`InvalidCursorError` -> reset to page 1. A tampered / expired
  cursor is treated as "start over" -- the query is re-run with no cursor
  rather than surfacing a 400/500.
* :class:`DurationParseError` -> inline field error on the ``since`` /
  ``until`` field; the first result page is suppressed.
* :class:`UnsupportedFilterError` -> inline error. (T1 exposes no filter
  that raises it -- ``parent_audit_id`` is not on the form -- but the
  mapping is wired for parity with the REST surface and future filters.)

Replay pivot RBAC (T3 deep-link)
================================

The replay pivot deep-links to the T3
``/ui/audit/sessions/{agent_session_id}/replay`` surface, which is
``TENANT_ADMIN``-gated (the REST replay route is ``tenant_admin`` per
#1844). It is rendered enabled only for a tenant admin; a plain operator
sees it disabled with a tooltip. The admin verdict is resolved via the
``runbooks/routes.py`` :func:`_resolve_role` fail-soft role lift (any
hiccup -> treat as operator), so an unavailable role lift degrades the
pivot to disabled rather than 5xx-ing the read surface.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Final
from urllib.parse import urlencode

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.api.v1.audit import _REPLAY_ROW_CAP, _count_session_rows
from meho_backplane.audit_query import (
    AuditEntry,
    AuditQueryFilters,
    AuditQueryResult,
    DurationParseError,
    InvalidCursorError,
    ReplayNode,
    UnsupportedFilterError,
    count_event_classes,
    count_loose_rows_in_forest,
    parse_duration,
    query_audit,
    replay_session,
)
from meho_backplane.audit_query.approval_payload import approval_payload_view
from meho_backplane.auth.client_identity import via_label
from meho_backplane.db.engine import get_raw_session, get_sessionmaker
from meho_backplane.db.models import AuditEventClass, AuditLog, Tenant
from meho_backplane.flight_recorder import load_trace
from meho_backplane.operations._audit import payload_session_from_client
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.middleware import (
    UISessionContext,
    require_ui_operator,
    require_ui_session,
)
from meho_backplane.ui.auth.session_ref import session_ref
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, mint_csrf_token
from meho_backplane.ui.references import resolve_audit_references
from meho_backplane.ui.roles import is_ui_tenant_admin
from meho_backplane.ui.routes.audit.op_class_badges import (
    OP_CLASS_BADGE_CLASSES,
    OP_CLASS_FILTER_OPTIONS,
)
from meho_backplane.ui.routes.audit.stored_session import drawer_rights, stored_session_context
from meho_backplane.ui.routes.audit.trace_pane import project_trace
from meho_backplane.ui.routes.broadcast.aggregate_gate import (
    AGGREGATE_ONLY_OP_CLASSES,
    INTERNAL_PAYLOAD_KEYS,
    fetch_audit_row,
    is_aggregate_only,
    resolve_op_id,
    resolve_row_op_class,
)
from meho_backplane.ui.routes.work_ref_form import (
    filter_work_ref,
    mark_work_ref_refused,
    refused_filter_text,
)
from meho_backplane.ui.templating import get_templates
from meho_backplane.work_ref import WorkRefError

__all__ = ["build_audit_router"]

log = structlog.get_logger(__name__)

#: Page size for the result list. The forensic query is a browse surface,
#: not a glance: "Load more" threads the substrate's forward cursor to the
#: next page. Kept small so the first paint is fast over an unbounded
#: ``audit_log``; the substrate caps ``limit`` at 1000 regardless.
_PAGE_SIZE: Final[int] = 50

#: The ``result_status`` filter dropdown options. These are the five closed
#: values the substrate's ``_result_status_predicate`` understands (an
#: unknown value matches nothing rather than erroring); the empty default is
#: the "Any" sentinel that omits the filter. Surfaced in the
#: ok / pending / error / denied order an operator reads severity in, then
#: ``withdrawn`` (the sender took its approval request back, #5717).
_RESULT_STATUS_OPTIONS: Final[tuple[str, ...]] = (
    "ok",
    "pending",
    "error",
    "denied",
    "withdrawn",
)

#: Plain labels for the event class (#3733) filter, counters and badges, in
#: the closed enum order. The empty form value is the "Any" sentinel.
_EVENT_CLASS_LABELS: Final[dict[str, str]] = {
    AuditEventClass.OPERATION_EXECUTION.value: "Operation run",
    AuditEventClass.POLICY_DECISION.value: "Policy decision",
    AuditEventClass.APPROVAL_DECISION.value: "Approval decision",
    AuditEventClass.SECURITY_EVENT.value: "Security event",
    AuditEventClass.CONFIG_CHANGE.value: "Config change",
    AuditEventClass.LEGACY_REQUEST.value: "Legacy row",
}

#: Max length accepted on the free-text filter inputs. Generous enough for
#: any real target name / principal sub / op_id glob / work_ref while keeping
#: the query string representable and out of unbounded-input territory --
#: mirrors the broadcast feed's per-field caps.
_MAX_FILTER_LENGTH: Final[int] = 256

#: Max length on the duration shorthand inputs (``since`` / ``until``).
#: Matches the REST route's ``max_length=32`` on the same fields.
_MAX_DURATION_LENGTH: Final[int] = 32

#: The ``partial`` discriminator on ``GET /ui/audit/results``. The empty
#: default returns the full ``audit/_results.html`` console block (the
#: form-submit swap target); ``rows`` returns ONLY the page's ``<li>`` rows
#: plus an out-of-band pager re-render -- the "Load more" append response. A
#: foreign value is rejected (422) rather than silently coerced (mirrors the
#: approvals history partial discipline).
_RESULTS_PARTIAL_ROWS: Final[str] = "rows"
_RESULTS_PARTIALS: Final[frozenset[str]] = frozenset({"", _RESULTS_PARTIAL_ROWS})

#: The ``since`` window for the my-recent quick view: the calling
#: operator's last-24h rows. Matches the REST ``/api/v1/audit/my-recent``
#: default (``audit.py:380``); my-recent is a glance ("what did I just
#: do"), not a forensic browse, so the window is fixed rather than a form
#: field.
_MY_RECENT_SINCE: Final[str] = "24h"

#: Module-level :class:`fastapi.Depends` closure for the operator-session
#: gate -- the ruff B008 idiom (no call in a default-argument position) the
#: broadcast / approvals / runbooks routes established.
_require_session = Depends(require_ui_session)

#: The ``operator`` floor of the page, the results fragment, the my-recent
#: quick view and the row drawer: the same minimum the audit API applies
#: (``require_role(TenantRole.OPERATOR)`` in ``api/v1/audit.py``). A
#: ``read_only`` session gets ``403 operator_required`` and no row is read.
#: The replay tree keeps its own tenant_admin check on the session floor.
_require_operator = Depends(require_ui_operator)

#: Module-level :class:`fastapi.Depends` for the raw-session drawer query
#: (same B008 guard) -- the drawer resolves one row directly, not through
#: the cursor-paged substrate.
_get_raw_session_dep = Depends(get_raw_session)


def _filter_form_context(
    *,
    target: str,
    principal: str,
    op_id: str,
    op_class: str,
    result_status: str,
    since: str,
    until: str,
    work_ref: str,
    agent_session_id: uuid.UUID | None,
    event_class: str = "",
) -> dict[str, object]:
    """Echo the operator's filter selection back into the form context.

    The same shape feeds the full page and the results fragment so the
    swapped-in fragment's form keeps the operator's values and the "Load
    more" continuation re-applies them. The op_class / result_status option
    lists ride along so the ``<select>``s render their closed vocabularies.

    ``agent_session_id`` is the T3 replay over-cap pivot's flat filter: it has
    no visible form field, but it is echoed (as a string, or ``""`` when
    unset) so the "Load more" continuation and the ``hx-push-url`` preserve
    the session pre-filter the over-cap fallback landed the operator on.
    """
    return {
        "op_class_options": OP_CLASS_FILTER_OPTIONS,
        "result_status_options": _RESULT_STATUS_OPTIONS,
        "target_filter": target,
        "principal_filter": principal,
        "op_id_filter": op_id,
        "op_class_filter": op_class,
        "result_status_filter": result_status,
        "since_filter": since,
        "until_filter": until,
        "work_ref_filter": work_ref,
        "agent_session_id_filter": str(agent_session_id) if agent_session_id is not None else "",
        "event_class_labels": _EVENT_CLASS_LABELS,
        "event_class_filter": event_class,
    }


def _build_filters(
    *,
    target: str,
    principal: str,
    op_id: str,
    op_class: str,
    result_status: str,
    since: str,
    until: str,
    work_ref: str,
    cursor: str | None,
    agent_session_id: uuid.UUID | None = None,
    event_class: str = "",
    principal_sub: str | None = None,
) -> AuditQueryFilters:
    """Construct the substrate filter object from the echoed form values.

    Blank inputs map to ``None`` (no filter) rather than an empty-string
    predicate. ``since`` / ``until`` are duration shorthand parsed at this
    router layer (the substrate takes :class:`datetime` only); a parse
    failure raises :class:`DurationParseError`, surfaced inline by the
    caller. ``tenant_id`` is **not** set here -- it is a mandatory keyword
    argument to :func:`query_audit`, injected from the session.

    ``agent_session_id`` is the T3 replay over-cap pivot's flat filter: it has
    no form field, but when present it is threaded straight to
    :attr:`AuditQueryFilters.agent_session_id` so ``query_audit`` applies the
    ``audit_log.agent_session_id = :agent_session_id`` predicate -- making
    ``/ui/audit?agent_session_id=<id>`` a usable session-scoped flat view
    (``query.py:201-202``) rather than the unfiltered tenant-wide page.

    ``principal_sub`` has no form field either: the my-recent quick view
    sets it to the session's own user id so the query matches that id
    exactly. The ``principal`` form field matches the user id or the
    name, partially (#4668), which is too wide for a self-only view.
    """
    now = datetime.now(UTC)
    since_dt = parse_duration(since, now=now) if since else None
    until_dt = parse_duration(until, now=now) if until else None
    return AuditQueryFilters(
        target=target or None,
        principal=principal or None,
        principal_sub=principal_sub,
        op_id=op_id or None,
        op_class=op_class or None,
        result_status=result_status or None,
        since=since_dt,
        until=until_dt,
        work_ref=work_ref or None,
        agent_session_id=agent_session_id,
        event_class=AuditEventClass(event_class) if event_class else None,
        limit=_PAGE_SIZE,
        cursor=cursor,
    )


async def _run_query(filters: AuditQueryFilters, *, tenant_id: uuid.UUID) -> AuditQueryResult:
    """Dispatch the audit-query substrate in-process, tenant-scoped.

    Acquires a session and calls :func:`query_audit` with the session's
    ``tenant_id`` as the mandatory keyword argument -- never a query
    parameter -- so cross-tenant rows are impossible by construction.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as db_session:
        return await query_audit(filters, tenant_id=tenant_id, session=db_session)


def _badge_class(op_class: str) -> str:
    """Return the DaisyUI badge variant for *op_class*.

    Reads :data:`OP_CLASS_BADGE_CLASSES`; an op_class outside the closed
    vocabulary falls back to ``badge-ghost``.
    """
    return OP_CLASS_BADGE_CLASSES.get(op_class, "badge-ghost")


def _tenant_label(tenant_name: str | None, tenant_id: uuid.UUID | None) -> str:
    """Return the tenant to show on an audit row: its name, else its id (#5238)."""
    if tenant_name:
        return tenant_name
    return str(tenant_id) if tenant_id is not None else "-"


def _is_agent_session(row: AuditEntry) -> bool:
    """Return True when the row's session id is an agent run or an MCP session.

    A session id the CLI sent for its login session (payload key
    ``session_from_client``) is not an agent session.
    """
    return row.agent_session_id is not None and not payload_session_from_client(row.payload)


def _format_duration_ms(duration_ms: Decimal | None) -> str | None:
    """Format duration_ms concisely for scannable audit list rows."""
    if duration_ms is None:
        return None
    ms = float(duration_ms)
    if ms < 1000:
        return f"{round(ms)} ms"
    return f"{ms / 1000:.1f} s"


def _format_ts_human(ts: datetime) -> str:
    """Short relative + UTC timestamp for scannable audit list rows."""
    utc_ts = ts.astimezone(UTC) if ts.tzinfo is not None else ts.replace(tzinfo=UTC)
    delta = int((datetime.now(UTC) - utc_ts).total_seconds())
    if 0 <= delta < 60:
        return "just now"
    if 60 <= delta < 3600:
        return f"{delta // 60}m ago"
    if 3600 <= delta < 86400:
        return f"{delta // 3600}h ago"
    return utc_ts.strftime("%Y-%m-%d %H:%M UTC")


def _status_badge_class(result_status: str) -> str:
    """Color-coded DaisyUI badge variant for an audit row's result_status."""
    low = (result_status or "").lower()
    if low in ("ok", "approved", "success"):
        return "badge-success"
    if low in ("error", "denied", "rejected", "failed"):
        return "badge-error"
    if low in ("pending", "awaiting_approval", "timeout"):
        return "badge-warning"
    return "badge-ghost"


#: The ``result_status`` values of a row whose call failed or was refused.
_FAILED_RESULTS: Final[frozenset[str]] = frozenset({"error", "denied"})


def _short(text: str) -> str:
    text = text.strip()
    return (text[:160] + "…") if len(text) > 160 else text


def _clean(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _stored_error_text(payload: dict[str, Any]) -> str | None:
    """The error text of a failed row, read where the writers store it.

    The dispatcher stores its error envelope under ``payload["error"]``
    (``error_code``, a refusal's ``reason_code`` and a message or
    ``reason``); other writers store flat keys. A refusal shows both codes,
    so a missing role and a refused grant read differently.
    """
    envelope = payload.get("error")
    if isinstance(envelope, dict):
        code = _clean(envelope.get("error_code"))
        reason_code = _clean(envelope.get("reason_code"))
        if reason_code and reason_code != code:
            code = f"{code} ({reason_code})" if code else reason_code
        message = _clean(
            envelope.get("message") or envelope.get("upstream_message") or envelope.get("reason")
        )
        parts = [v for v in (code, message) if v]
        if parts:
            return ": ".join(parts)
    elif isinstance(envelope, str) and envelope.strip():
        return envelope.strip()
    for key in ("error_message", "denial_reason", "error_code", "reason"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _row_summary_line(row: AuditEntry) -> tuple[str | None, bool]:
    """Return ``(summary_text, is_error)`` for an audit list row, obeying Decision #3.

    Uses the drawer's own check (:func:`resolve_row_op_class` and
    :func:`is_aggregate_only`), so a row whose payload the drawer withholds
    shows no summary here either. ``is_error`` is true only when the row's
    result is an error or a denial; a ``reason`` on any other row is plain
    text.
    """
    payload = row.payload if isinstance(row.payload, dict) else {}
    as_stored = AuditLog(
        method=row.method,
        path=row.path,
        payload=payload,
        event_class=AuditEventClass(row.event_class),
        audit_query=False,
    )
    if is_aggregate_only(as_stored, resolve_row_op_class(as_stored, resolve_op_id(as_stored))):
        return None, False
    if row.result_status in _FAILED_RESULTS:
        error_text = _stored_error_text(payload)
        if error_text:
            return _short(error_text), True
    for key in ("result_summary", "reason"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return _short(val), False
    return None, False


def _project_rows(result: AuditQueryResult, *, is_admin: bool) -> list[dict[str, object]]:
    """Project substrate :class:`AuditEntry` rows to the row template shape.

    Each projected row carries the colour-coded badge class, human time +
    duration, a Decision-#3-safe inline error/summary preview, the three
    pivot affordances (who-touched on ``target_name``, by-work-ref on
    ``work_ref``, replay on ``agent_session_id``), and the admin verdict
    that gates the replay pivot's enabled state. Full ``params`` / raw
    payload stay in the row detail drawer.
    """
    projected: list[dict[str, object]] = []
    for row in result.rows:
        summary_line, summary_is_error = _row_summary_line(row)
        projected.append(
            {
                "id": str(row.id),
                "ts": row.ts.isoformat(),
                "ts_human": _format_ts_human(row.ts),
                "duration_label": _format_duration_ms(row.duration_ms),
                "tenant_label": _tenant_label(row.tenant_name, row.tenant_id),
                "principal_sub": row.principal_sub,
                "principal_name": row.principal_name,
                "target_name": row.target_name,
                "op_id": row.op_id,
                "op_class": row.op_class,
                "badge_class": _badge_class(row.op_class),
                "result_status": row.result_status,
                "status_badge_class": _status_badge_class(row.result_status),
                "summary_line": summary_line,
                "summary_is_error": summary_is_error,
                "event_class": row.event_class,
                "event_class_label": _EVENT_CLASS_LABELS.get(row.event_class, row.event_class),
                "work_ref": row.work_ref,
                "agent_session_id": (
                    str(row.agent_session_id) if row.agent_session_id is not None else None
                ),
                "replay_enabled": is_admin and row.agent_session_id is not None,
                "agent_session": _is_agent_session(row),
            }
        )
    return projected


def _project_replay_node(node: ReplayNode, *, is_admin: bool) -> dict[str, object]:
    """Project one :class:`ReplayNode` to the row template shape, recursively.

    Reuses the T1 row projection so each tree node in ``_replay_tree.html``
    renders with the SAME fields as a ``_results_rows.html`` row (identical
    badge palette, the tenant label, and the "details" affordance that
    opens the T2 detail drawer on click) -- a replayed
    ``credential_read`` node therefore shows the 🔒 placeholder through the
    T2 drawer's aggregate-only gate, per-node, exactly as a flat-query row
    does. Two structural fields are added on top of the flat shape:

    * ``depth`` -- the node's distance from the session root (``0`` for
      roots), threaded so the template can indent each level.
    * ``children`` -- the node's projected direct children, recursively, so
      the nested chronological tree renders the full lineage.

    ``replay_enabled`` mirrors the flat projection (admin + session-bearing),
    so a node's own replay pivot stays disabled for a non-admin -- though on
    this surface the caller is already a ``tenant_admin`` by the route gate.
    """
    return {
        "id": str(node.id),
        "ts": node.ts.isoformat(),
        "tenant_label": _tenant_label(node.tenant_name, node.tenant_id),
        "principal_sub": node.principal_sub,
        "principal_name": node.principal_name,
        "target_name": node.target_name,
        "op_id": node.op_id,
        "op_class": node.op_class,
        "badge_class": _badge_class(node.op_class),
        "result_status": node.result_status,
        "event_class": node.event_class,
        "event_class_label": _EVENT_CLASS_LABELS.get(node.event_class, node.event_class),
        "work_ref": node.work_ref,
        "agent_session_id": (
            str(node.agent_session_id) if node.agent_session_id is not None else None
        ),
        "replay_enabled": is_admin and node.agent_session_id is not None,
        "agent_session": _is_agent_session(node),
        "depth": node.depth,
        "children": [_project_replay_node(child, is_admin=is_admin) for child in node.children],
    }


async def _build_drawer_context(
    db_session: AsyncSession, row: AuditLog, *, is_admin: bool, may_read_sessions: bool
) -> dict[str, object]:
    """Assemble the row-detail drawer context for one ``audit_log`` row.

    Classifies the op with :func:`resolve_row_op_class` (the stored secret class
    of the audit row, else the op id), applies the shared aggregate-only gate
    (:func:`is_aggregate_only`) so a ``credential_read`` / ``credential_mint``
    / ``audit_query`` row -- or any row whose ``broadcast_detail_effective``
    is ``"aggregate"`` -- renders the 🔒 placeholder and **no** payload, and
    strips the audit-only classification + G6.3 forensic keys from the
    rendered request payload otherwise.

    The ``references`` object (internal#236) turns every reference GUID on
    the row into named, linked substance -- principal display name + service
    marker, target name + link, op summary + group, labelled parent /
    session / run lineage, humanized status + timestamp, and the
    plain-language "what happened" line -- shared with the broadcast drawer
    via :func:`~meho_backplane.ui.references.resolve_audit_references`. The
    replay deep-link inside it is enabled only when the session lifted to
    ``tenant_admin`` (``is_admin``) and the row carries an
    ``agent_session_id``. The "Stored session" part shows only when
    *may_read_sessions* is true and the row belongs to a stored session.
    """
    op_id = resolve_op_id(row)
    op_class = resolve_row_op_class(row, op_id)
    aggregate_only = is_aggregate_only(row, op_class)
    # Only the full-detail path projects the request payload; the
    # aggregate-only branch never renders it at all (decision #3).
    request_payload = (
        {}
        if aggregate_only
        else {
            k: v
            for k, v in approval_payload_view(
                method=row.method, operator_sub=row.operator_sub, payload=row.payload
            ).items()
            if k not in INTERNAL_PAYLOAD_KEYS
        }
    )
    references = await resolve_audit_references(
        db_session, row, op_id=op_id, op_class=op_class, is_admin=is_admin
    )
    # Flight-recorder trace pane (#3215). Operator-plane read: full access
    # (redaction-uncertain traces included), tenant-scoped on the row's own
    # tenant (the row was already resolved under ``session.tenant_id`` by the
    # caller, and ``load_trace`` re-filters the trace header on ``tenant_id``).
    # A resolved row always carries a tenant (``fetch_audit_row`` matches on a
    # concrete ``tenant_id``, and ``NULL = :id`` never matches), so the guard's
    # else branch is unreachable for a resolved row -- it only satisfies the
    # nullable column type and shows the empty state for the impossible case.
    #
    # Only an ``operation_execution`` row resolves to the flight recorder
    # (#3747): a decision, security or legacy row is not an execution, so
    # the drawer never offers a trace for it.
    is_execution = row.event_class == AuditEventClass.OPERATION_EXECUTION
    trace_view = (
        await load_trace(db_session, audit_id=row.id, tenant_id=row.tenant_id)
        if is_execution and row.tenant_id is not None
        else None
    )
    # The row's own tenant, by name from the ``tenant`` table (#5238).
    tenant_name = (
        await db_session.scalar(select(Tenant.name).where(Tenant.id == row.tenant_id))
        if row.tenant_id is not None
        else None
    )
    return {
        "row": row,
        "tenant_label": _tenant_label(tenant_name, row.tenant_id),
        "op_id": op_id,
        "op_class": op_class,
        "badge_class": _badge_class(op_class),
        "aggregate_only": aggregate_only,
        "request_payload": request_payload,
        # The red error box: only for a failed or refused row whose payload
        # the drawer shows, with the error where the writers store it.
        "error_callout": (
            _stored_error_text(row.payload if isinstance(row.payload, dict) else {})
            if not aggregate_only and references.status.tone == "error"
            else None
        ),
        "trace": project_trace(trace_view),
        "is_execution": is_execution,
        "event_class_label": _EVENT_CLASS_LABELS.get(row.event_class, row.event_class),
        # The single-source gated op-class set (from the shared
        # broadcast aggregate_gate) names the withheld classes in the 🔒
        # placeholder copy, so the drawer text stays honest about which
        # ops are aggregate-only without a second hard-coded list.
        "gated_op_classes": sorted(AGGREGATE_ONLY_OP_CLASSES),
        "references": references,
        # The login client and channel of the row (AUDIT_CLIENT_IDENTITY).
        "via_label": via_label(row.payload),
        # The login the secret store accepted (AUDIT_SECRET_READ_AS).
        "secret_read_as": row.secret_read_as if get_settings().audit_secret_read_as else None,
        "stored_session": await stored_session_context(db_session, row, may_read=may_read_sessions),
    }


async def _resolve_deep_link_drawer(
    db_session: AsyncSession,
    *,
    session: UISessionContext,
    audit_id: uuid.UUID | None,
) -> dict[str, object] | None:
    """Resolve the ``?audit_id=`` page deep-link to a drawer context.

    Returns the drawer context to pre-render on initial page load, or
    ``None`` when no ``audit_id`` was supplied or it does not resolve in the
    operator's tenant. A missing / cross-tenant id degrades to "no open
    drawer" rather than 404-ing the whole page -- only the dedicated drawer
    fragment route (:func:`_drawer_handler`) returns the 404 not-found
    fragment. Tenant scoping is enforced by :func:`fetch_audit_row`.
    """
    if audit_id is None:
        return None
    row = await fetch_audit_row(db_session, tenant_id=session.tenant_id, audit_id=audit_id)
    if row is None:
        return None
    is_admin, may_read_sessions = await drawer_rights(session)
    return await _build_drawer_context(
        db_session, row, is_admin=is_admin, may_read_sessions=may_read_sessions
    )


async def _build_my_recent_context(session: UISessionContext) -> dict[str, object]:
    """Assemble the my-recent quick-view context (operator-self-scoped).

    Binds ``principal_sub=session.operator_sub`` (exact match on the user
    id) so the query returns only the calling operator's own rows -- a
    second operator's activity is never surfaced through this route
    (mirrors the REST ``/api/v1/audit/my-recent`` binding). Reuses the T1 row
    projection so each row renders through the shared row partial and opens
    the same detail drawer. A bad cursor / duration is impossible here (the
    window is the fixed ``_MY_RECENT_SINCE`` shorthand, no operator input).
    """
    is_admin = await is_ui_tenant_admin(session)
    filters = _build_filters(
        target="",
        principal="",
        principal_sub=session.operator_sub,
        op_id="",
        op_class="",
        result_status="",
        since=_MY_RECENT_SINCE,
        until="",
        work_ref="",
        cursor=None,
    )
    result = await _run_query(filters, tenant_id=session.tenant_id)
    return {
        "rows": _project_rows(result, is_admin=is_admin),
    }


async def _build_replay_context(
    session: UISessionContext,
    *,
    session_id: uuid.UUID,
) -> dict[str, object]:
    """Assemble the session-replay tree context (in-process, count-first).

    Shares the SAME count-first 413 guard + tree build the REST replay route
    runs: :func:`_count_session_rows` runs a cheap tenant-scoped ``count(*)``
    over the session anchor *before* any tree is built, and only when the
    count is within :data:`_REPLAY_ROW_CAP` does
    :func:`meho_backplane.audit_query.replay_session` materialize the forest.
    Dispatching in-process (never a self-HTTP to the cookie-unauthable
    Bearer route) means the UI and REST surfaces share one DoS-guard + tree-
    build code path.

    Over-cap: when the count exceeds the cap the tree is **not** built --
    ``over_cap`` is set with the ``row_count`` so the template renders the
    over-cap notice + the pivot to the T1 flat query
    (``/ui/audit?agent_session_id=<id>``). The cap is single-sourced from the
    backend ``api/v1/audit.py`` :data:`_REPLAY_ROW_CAP`, not a second literal.

    Non-leakage: an unknown / foreign / empty session yields ``row_count=0``
    and ``root=[]`` -- the empty state, **never a 404** -- so a foreign
    session is indistinguishable from an empty one (the same posture the REST
    route's ``root=[]`` / ``row_count=0`` 200 holds).

    ``loose_row_count`` (#4670) is the number of nodes in the tree whose
    parent id names no row in the tenant, the same number the REST and MCP
    envelopes carry.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as db_session:
        row_count = await _count_session_rows(
            session_id,
            tenant_id=session.tenant_id,
            session=db_session,
        )
        context: dict[str, object] = {
            "session_id": str(session_id),
            "row_count": row_count,
            "replay_row_cap": _REPLAY_ROW_CAP,
            "over_cap": False,
            "root": [],
            # Nodes whose parent id names no row (#4670); set after the
            # tree is built, 0 for the empty and over-cap states.
            "loose_row_count": 0,
            # The T1 flat-query pivot the over-cap notice (and the page
            # header) link to: the supported ``agent_session_id`` filter
            # pre-bound to this session.
            "flat_query_href": f"/ui/audit?agent_session_id={session_id}",
        }
        if row_count > _REPLAY_ROW_CAP:
            # Count-first short-circuit: refuse to build a runaway tree. The
            # recursive ``replay_session`` walk is skipped entirely.
            context["over_cap"] = True
            return context

        forest = await replay_session(
            session_id,
            tenant_id=session.tenant_id,
            session=db_session,
        )
        context["loose_row_count"] = await count_loose_rows_in_forest(
            forest,
            tenant_id=session.tenant_id,
            session=db_session,
        )

    # The caller is already a tenant_admin (route gate), so ``is_admin`` is
    # True for the per-node replay-pivot enabled state.
    context["root"] = [_project_replay_node(node, is_admin=True) for node in forest]
    return context


async def _build_results_context(
    session: UISessionContext,
    *,
    target: str,
    principal: str,
    op_id: str,
    op_class: str,
    result_status: str,
    since: str,
    until: str,
    work_ref: str,
    cursor: str | None,
    agent_session_id: uuid.UUID | None = None,
    event_class: str = "",
    include_counts: bool = True,
    work_ref_error: str | None = None,
) -> dict[str, object]:
    """Assemble the context shared by the full page + the results fragment.

    Runs the query, projects the rows, and threads the forward cursor +
    duration / cursor / filter error states. A tampered cursor resets to
    page 1 (re-run with no cursor) rather than erroring; a bad duration
    surfaces an inline field error and suppresses the rows.

    ``agent_session_id`` is the T3 replay over-cap pivot's flat filter:
    threaded into every :func:`_build_filters` call (including the
    cursor-reset re-run) and echoed via :func:`_filter_form_context` so the
    session pre-filter survives the cursor-reset and "Load more" paths.

    ``event_class`` filters on one class (#3733); an unknown value is an
    inline filter error, never a 500. ``include_counts`` adds the per-class
    counters (#3747) for the same filters; the "Load more" append skips
    them because it renders rows only. ``work_ref_error`` (a refused ticket
    id) is an inline filter error too, and the caller answers 422.
    """
    is_admin = await is_ui_tenant_admin(session)
    context: dict[str, object] = {
        **_filter_form_context(
            target=target,
            principal=principal,
            op_id=op_id,
            op_class=op_class,
            result_status=result_status,
            since=since,
            until=until,
            work_ref=work_ref,
            agent_session_id=agent_session_id,
            event_class=event_class,
        ),
        "rows": [],
        "next_cursor": None,
        "has_more": False,
        "duration_error": None,
        "filter_error": None,
        "page_size": _PAGE_SIZE,
        "class_counts": [],
        "class_counts_since": None,
    }
    if work_ref_error is not None:
        context["filter_error"] = work_ref_error
        return context
    if event_class and event_class not in _EVENT_CLASS_LABELS:
        context["filter_error"] = f"Unknown event class '{event_class}'."
        return context

    try:
        filters = _build_filters(
            target=target,
            principal=principal,
            op_id=op_id,
            op_class=op_class,
            result_status=result_status,
            since=since,
            until=until,
            work_ref=work_ref,
            cursor=cursor,
            agent_session_id=agent_session_id,
            event_class=event_class,
        )
    except DurationParseError as exc:
        # Inline field error on since/until -- never a 500 on operator input.
        context["duration_error"] = str(exc)
        return context

    try:
        result = await _run_query(filters, tenant_id=session.tenant_id)
    except InvalidCursorError:
        # A tampered / expired cursor is "start over": re-run from page 1
        # with no cursor rather than surfacing a 400/500 to the operator.
        log.info("ui_audit_invalid_cursor_reset", session_ref=session_ref(session.session_id))
        filters = _build_filters(
            target=target,
            principal=principal,
            op_id=op_id,
            op_class=op_class,
            result_status=result_status,
            since=since,
            until=until,
            work_ref=work_ref,
            cursor=None,
            agent_session_id=agent_session_id,
            event_class=event_class,
        )
        result = await _run_query(filters, tenant_id=session.tenant_id)
    except UnsupportedFilterError as exc:
        # No T1 filter raises this (parent_audit_id is not on the form), but
        # map it inline for parity with the REST route and future filters.
        context["filter_error"] = str(exc)
        return context

    context["rows"] = _project_rows(result, is_admin=is_admin)
    context["next_cursor"] = result.next_cursor
    context["has_more"] = result.next_cursor is not None
    if include_counts:
        context.update(await _class_counts(filters, tenant_id=session.tenant_id))
    return context


async def _class_counts(filters: AuditQueryFilters, *, tenant_id: uuid.UUID) -> dict[str, object]:
    """Return the per-class counters for *filters* and the counted window start."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as db_session:
        result = await count_event_classes(filters, tenant_id=tenant_id, session=db_session)
    return {
        "class_counts": [
            {"value": value, "label": _EVENT_CLASS_LABELS[value], "count": count}
            for value, count in result.counts.items()
        ],
        "class_counts_since": result.since.strftime("%Y-%m-%d %H:%M UTC"),
    }


async def _results_handler(
    request: Request,
    target: str = Query(default="", max_length=_MAX_FILTER_LENGTH),
    principal: str = Query(default="", max_length=_MAX_FILTER_LENGTH),
    op_id: str = Query(default="", max_length=_MAX_FILTER_LENGTH),
    op_class: str = Query(default="", max_length=64),
    result_status: str = Query(default="", max_length=16),
    since: str = Query(default="", max_length=_MAX_DURATION_LENGTH),
    until: str = Query(default="", max_length=_MAX_DURATION_LENGTH),
    work_ref: str = Query(default=""),
    cursor: str | None = Query(default=None),
    agent_session_id: uuid.UUID | None = Query(default=None),
    event_class: str = Query(default="", max_length=32),
    partial: str = Query(default=""),
    session: UISessionContext = _require_operator,
) -> HTMLResponse:
    """``GET /ui/audit/results`` -- the filter-submit + pager fragment.

    ``partial=rows`` (the "Load more" append fetch) renders ONLY the
    page's rows plus an out-of-band pager re-render; any other value
    renders the full ``audit/_results.html`` console block. A foreign
    ``partial`` value is rejected (422) rather than silently coerced.

    ``?agent_session_id=<id>`` is the T3 replay over-cap pivot's flat
    filter: it has no form field but threads to ``query_audit`` so the
    fragment (and the "Load more" continuation) stays scoped to that one
    session rather than the unfiltered tenant-wide list.
    """
    if partial not in _RESULTS_PARTIALS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown audit results partial '{partial}'.",
        )
    checked_work_ref, work_ref_error = _check_work_ref(work_ref)
    context = await _build_results_context(
        session,
        target=target,
        principal=principal,
        op_id=op_id,
        op_class=op_class,
        result_status=result_status,
        since=since,
        until=until,
        work_ref=checked_work_ref,
        cursor=cursor,
        agent_session_id=agent_session_id,
        event_class=event_class,
        include_counts=partial != _RESULTS_PARTIAL_ROWS,
        work_ref_error=work_ref_error,
    )
    template = (
        "audit/_results_rows_oob.html"
        if partial == _RESULTS_PARTIAL_ROWS and work_ref_error is None
        else "audit/_results.html"
    )
    response = get_templates().TemplateResponse(request, template, context)
    if work_ref_error is not None and partial == _RESULTS_PARTIAL_ROWS:
        # The "Load more" button appends into the rows list; the refused
        # answer is the whole results block, so it replaces that block instead.
        mark_work_ref_refused(response, retarget="#audit-results", reswap="innerHTML")
    elif work_ref_error is not None:
        mark_work_ref_refused(response)
    if partial != _RESULTS_PARTIAL_ROWS:
        response.headers["HX-Push-Url"] = _page_url(request)
    return response


#: The filters of ``GET /ui/audit`` that the address bar keeps.
_PAGE_FILTERS: Final[tuple[str, ...]] = (
    "target",
    "principal",
    "op_id",
    "op_class",
    "result_status",
    "since",
    "until",
    "work_ref",
    "agent_session_id",
    "event_class",
)


def _page_url(request: Request) -> str:
    """The ``/ui/audit`` address that shows the page with the request's filters.

    The form fetches the ``/ui/audit/results`` fragment; the address bar
    gets the full page address, so a reload or a shared link opens the same
    filtered view with the toolbar. Each value stays as the person sent it,
    spaces too, so the page shows the same rows after a reload.
    """
    params = [(key, value) for key in _PAGE_FILTERS if (value := request.query_params.get(key, ""))]
    return f"/ui/audit?{urlencode(params)}" if params else "/ui/audit"


def _check_work_ref(raw: str) -> tuple[str, str | None]:
    """The ticket id search value to use, and the refusal text when it is refused.

    A refused value is kept as typed, so the form shows it again.
    """
    try:
        return filter_work_ref(raw) or "", None
    except WorkRefError as exc:
        return raw, refused_filter_text(exc)


async def _page_handler(
    request: Request,
    target: str = Query(default="", max_length=_MAX_FILTER_LENGTH),
    principal: str = Query(default="", max_length=_MAX_FILTER_LENGTH),
    op_id: str = Query(default="", max_length=_MAX_FILTER_LENGTH),
    op_class: str = Query(default="", max_length=64),
    result_status: str = Query(default="", max_length=16),
    since: str = Query(default="", max_length=_MAX_DURATION_LENGTH),
    until: str = Query(default="", max_length=_MAX_DURATION_LENGTH),
    work_ref: str = Query(default=""),
    audit_id: uuid.UUID | None = Query(default=None),
    agent_session_id: uuid.UUID | None = Query(default=None),
    event_class: str = Query(default="", max_length=32),
    session: UISessionContext = _require_operator,
    db_session: AsyncSession = _get_raw_session_dep,
) -> HTMLResponse:
    """``GET /ui/audit`` -- the full page: filter form + first result page.

    Filters are accepted on the full-page route too so a copy-pasted
    filtered URL reproduces the operator's view (the fragment route
    answers with this page's address in ``HX-Push-Url``, as broadcast
    does). Sets + echoes the CSRF cookie so the form's ``hx-get``
    passes the double-submit check, even though every route here is GET.

    ``?audit_id=<id>`` is the drawer deep-link: pasting an audit id into
    a ticket opens the page with that row's detail drawer already
    rendered in the drawer slot. A missing / cross-tenant id resolves to
    ``None`` and simply renders the page with no open drawer (the page
    itself is not a 404 -- only the drawer fragment is).

    ``?agent_session_id=<id>`` is the T3 replay over-cap pivot's flat
    filter (and the always-rendered "View as flat query" header link): it
    has no visible form field but threads to ``query_audit`` so the page
    lands on that one session's rows -- the over-cap fallback's whole point
    -- rather than the unfiltered tenant-wide list.
    """
    checked_work_ref, work_ref_error = _check_work_ref(work_ref)
    context = await _build_results_context(
        session,
        target=target,
        principal=principal,
        op_id=op_id,
        op_class=op_class,
        result_status=result_status,
        since=since,
        until=until,
        work_ref=checked_work_ref,
        cursor=None,
        agent_session_id=agent_session_id,
        event_class=event_class,
        work_ref_error=work_ref_error,
    )
    csrf_token = mint_csrf_token(str(session.session_id))
    context["page_title"] = "Audit"
    context["active_surface"] = "audit"
    context["csrf_token"] = csrf_token
    context["drawer"] = await _resolve_deep_link_drawer(
        db_session, session=session, audit_id=audit_id
    )
    response = get_templates().TemplateResponse(request, "audit/index.html", context)
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=True,
        samesite="strict",
        path="/ui",
    )
    if work_ref_error is not None:
        mark_work_ref_refused(response)
    return response


async def _my_recent_handler(
    request: Request,
    session: UISessionContext = _require_operator,
) -> HTMLResponse:
    """``GET /ui/audit/my-recent`` -- the my-recent quick-view fragment.

    Returns the calling operator's last-24h rows
    (``principal_sub=session.operator_sub``, exact match) rendered through the same row
    partial as the T1 result list, so each row opens the T2 detail
    drawer. ``OPERATOR``-self-scoped: a second operator's activity is
    never reachable here. HTMX-only fragment (no full-page chrome).
    """
    context = await _build_my_recent_context(session)
    return get_templates().TemplateResponse(request, "audit/_my_recent.html", context)


async def _drawer_handler(
    request: Request,
    audit_id: uuid.UUID,
    session: UISessionContext = _require_operator,
    db_session: AsyncSession = _get_raw_session_dep,
) -> HTMLResponse:
    """``GET /ui/audit/show/{audit_id}`` -- the row detail drawer fragment.

    Resolves the row in-process scoped to ``session.tenant_id`` (the
    shared :func:`fetch_audit_row`); a missing / cross-tenant id renders
    the not-found fragment at **404** (never 403, never 200), matching
    the REST ``show`` non-leakage posture (``audit.py:399-404``) and the
    broadcast drawer. The aggregate-only gate withholds the payload for
    sensitive ops; the replay deep-link is enabled only for a
    ``tenant_admin`` lift.
    """
    row = await fetch_audit_row(
        db_session,
        tenant_id=session.tenant_id,
        audit_id=audit_id,
    )
    if row is None:
        return get_templates().TemplateResponse(
            request,
            "audit/_drawer_not_found.html",
            {"audit_id": str(audit_id)},
            status_code=404,
        )
    is_admin, may_read_sessions = await drawer_rights(session)
    context = await _build_drawer_context(
        db_session, row, is_admin=is_admin, may_read_sessions=may_read_sessions
    )
    return get_templates().TemplateResponse(request, "audit/_drawer.html", context)


async def _replay_handler(
    request: Request,
    session_id: uuid.UUID,
    session: UISessionContext = _require_session,
) -> HTMLResponse:
    """``GET /ui/audit/sessions/{session_id}/replay`` -- the session replay tree.

    **TENANT_ADMIN-gated.** Replaying an *arbitrary* session reconstructs
    another principal's full session trace -- a privileged forensic act,
    matching the REST replay route's ``_require_tenant_admin`` gate
    (``api/v1/audit.py``) and the MCP ``meho_audit_replay`` posture. The role
    is lifted via the fail-soft
    :func:`~meho_backplane.ui.roles.resolve_ui_operator`; a ``read_only`` /
    ``operator`` -- or any failed lift -- renders the 403 forbidden fragment
    ("session replay is a tenant-admin forensic action"), never the tree.

    For an admin the tree is built in-process via
    :func:`_build_replay_context` (the SAME count-first 413 guard +
    :func:`~meho_backplane.audit_query.replay_session` the REST route runs).
    An over-cap session renders the over-cap notice + the T1 flat-query pivot
    instead of a tree; an unknown / foreign / empty session renders the empty
    state (``root=[]``), never a 404. Sets + echoes the CSRF cookie per the
    chassis double-submit convention.
    """
    if not await is_ui_tenant_admin(session):
        return get_templates().TemplateResponse(
            request,
            "audit/_replay_forbidden.html",
            {"session_id": str(session_id)},
            status_code=status.HTTP_403_FORBIDDEN,
        )

    context = await _build_replay_context(session, session_id=session_id)
    csrf_token = mint_csrf_token(str(session.session_id))
    context["page_title"] = "Session replay"
    context["active_surface"] = "audit"
    context["csrf_token"] = csrf_token
    response = get_templates().TemplateResponse(request, "audit/replay.html", context)
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=True,
        samesite="strict",
        path="/ui",
    )
    return response


def build_audit_router() -> APIRouter:
    """Construct the ``/ui/audit*`` :class:`APIRouter`.

    Factory function (not a module-level constant) so a test app can
    construct parallel routers without shared route state -- the convention
    every surface router (broadcast / approvals / runbooks) follows.
    Registered ahead of the stubs aggregate in
    :func:`meho_backplane.ui.routes.build_router`.

    Route ordering is the first-match-wins contract. The **literal**
    segments are registered before the ``{audit_id}`` parametrised drawer
    so a literal path never binds as a slug:

    1. ``GET /ui/audit/results`` -- the T1 filter-submit + pager fragment.
    2. ``GET /ui/audit/my-recent`` -- the my-recent quick view (literal,
       registered **before** ``show/{audit_id}`` so ``my-recent`` is never
       read as an ``audit_id``).
    3. ``GET /ui/audit/sessions/{session_id}/replay`` -- the T3 session
       replay tree (tenant_admin). The distinct ``/ui/audit/sessions/``
       prefix + the trailing literal ``/replay`` segment make it
       unambiguous against the ``show/{audit_id}`` drawer and the
       ``my-recent`` quick view -- ``{session_id}`` is the second path
       segment, never the first, so it can never bind as an ``audit_id``.
    4. ``GET /ui/audit/show/{audit_id}`` -- the T2 row detail drawer.
    5. ``GET /ui/audit`` -- the full page.
    """
    router = APIRouter(tags=["ui-audit"])
    router.add_api_route(
        "/ui/audit/results",
        _results_handler,
        methods=["GET"],
        name="ui_audit_results",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/audit/my-recent",
        _my_recent_handler,
        methods=["GET"],
        name="ui_audit_my_recent",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/audit/sessions/{session_id}/replay",
        _replay_handler,
        methods=["GET"],
        name="ui_audit_session_replay",
        response_class=HTMLResponse,
        responses={
            403: {
                "description": (
                    "Session replay is a tenant-admin forensic action; a "
                    "read_only / operator session (or a failed role lift) "
                    "gets the 403 forbidden fragment, not the tree."
                ),
                "content": {"text/html": {}},
            },
        },
    )
    router.add_api_route(
        "/ui/audit/show/{audit_id}",
        _drawer_handler,
        methods=["GET"],
        name="ui_audit_drawer",
        response_class=HTMLResponse,
        responses={
            404: {
                "description": (
                    "Audit id does not exist in this tenant (or exists only "
                    "for another tenant). Returns the not-found drawer fragment."
                ),
                "content": {"text/html": {}},
            },
        },
    )
    router.add_api_route(
        "/ui/audit",
        _page_handler,
        methods=["GET"],
        name="ui_audit_page",
        response_class=HTMLResponse,
    )
    return router
