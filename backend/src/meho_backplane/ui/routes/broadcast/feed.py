# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``GET /ui/broadcast`` + ``GET /ui/broadcast/feed`` -- the live activity feed.

Initiative #338 (G10.1 Activity broadcast UI). Task #867 (G10.1-T1)
shipped the full-page live feed (work items #1, #2, #8, #9); Task #868
(G10.1-T2) adds the **filter bar** that re-renders the feed fragment
with the active filter baked into a new SSE subscription URL (work item
#3).

Two routes, one feed
====================

* ``GET /ui/broadcast`` -- the full page (``broadcast/feed.html``,
  extends ``base.html``). Renders the chrome, the filter bar and the
  feed fragment (``broadcast/_feed.html``) inline.
* ``GET /ui/broadcast/feed`` -- the filter-submit target. Returns the
  **fragment only** (``broadcast/_feed.html``): the SSE sink wired to
  ``/ui/broadcast/stream?<filters>`` plus the feed list. The filter bar
  ``hx-get``s here with ``hx-target="#broadcast-feed"
  hx-swap="outerHTML"``; the swapped-in fragment carries a fresh
  ``sse-connect`` URL so the HTMX ``sse`` extension (which auto-processes
  swapped content) tears down the old subscription and opens the
  filtered one.

What it shows (#3762)
=====================

Only announcements that trusted agents publish on purpose (#3736,
#3758). People read them here under their tenant role; the page has no
way to publish. Operations are not on Broadcast: the audit log is their
record. So the page has no operation filters (no op class, no op id).

Filters
=======

Two server-side filters ride into the ``sse-connect`` query string:
``principal`` (exact match on ``principal_sub``) and ``target`` (exact
match on an announcement's ``target`` or any of its ``targets``). The
server drops non-matching announcements before they reach the browser.

Tenant scoping
==============

The target dropdown is populated from the ``targets`` table scoped to
the session's ``tenant_id`` (never a query parameter), so a tenant-A
operator can only filter by tenant-A targets. The live announcements
arrive over the tenant-scoped stream bridge, which reads the session
tenant's archive; there is no tenant query parameter on either route,
so a tenant-A operator's page can never surface tenant-B announcements.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Final, NamedTuple
from urllib.parse import urlencode

import structlog
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.broadcast.archive_cursor import encode_watch_checkpoint
from meho_backplane.broadcast.archive_sequence import archive_watermark, number_unnumbered_rows
from meho_backplane.broadcast.history import event_matches, row_to_announcement
from meho_backplane.db.engine import get_raw_session
from meho_backplane.db.models import AgentAnnouncement
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_operator
from meho_backplane.ui.auth.tenant import PAGE_TENANT_FORM_FIELD
from meho_backplane.ui.csrf import mint_csrf_token, set_csrf_cookie
from meho_backplane.ui.templating import get_templates

_log = structlog.get_logger(__name__)

#: Number of recent announcements preloaded into the Live feed on open so
#: operators immediately see recent activity instead of an empty screen.
_LIVE_SEED_LIMIT: Final[int] = 50

#: Rows read per query while the preload looks for matching announcements.
_LIVE_SEED_BATCH: Final[int] = 200

__all__ = [
    "IN_DOM_ROW_CAP",
    "build_feed_router",
]

#: Hard cap on the number of event rows kept in the DOM at once (work
#: item #9). New events prepend; an Alpine watcher trims the oldest rows
#: past this count so a sustained event stream keeps page memory
#: bounded. Sized to comfortably cover an operator's scroll-back without
#: letting an all-day wall-monitor session grow the DOM unboundedly.
IN_DOM_ROW_CAP: Final[int] = 1000

#: Max targets surfaced in the filter dropdown. The dropdown is an
#: eyeball-scan filter, not a paginated browser (operators with denser
#: target registries reach for the topology surface). Bounds the
#: per-request SELECT so a tenant with thousands of targets does not
#: balloon the page.
_TARGET_OPTIONS_LIMIT: Final[int] = 500

#: The session-gated SSE bridge the live feed subscribes to. NOT
#: ``/api/v1/feed`` -- see the stream module's docstring for the
#: EventSource-cannot-set-Authorization rationale.
_STREAM_ENDPOINT: Final[str] = "/ui/broadcast/stream"


def _stream_url(
    *, principal: str | None, target: str | None, page_tenant: str, since: str | None = None
) -> str:
    """Build the ``sse-connect`` URL carrying the active server-side filters.

    The two filters (``principal`` / ``target``) ride into the query
    string. Empty / ``None`` filters are omitted so the "All" selection
    streams everything. ``urlencode``
    percent-encodes operator-supplied values (a principal sub or target
    name can contain ``&`` / ``=`` / spaces) so the query string can
    never be corrupted or injected.

    *page_tenant* always rides along as ``meho_tenant`` (#5240): the
    browser's ``EventSource`` can send no header, so the page's tenant
    marker goes in the URL. The form-protection middleware refuses the
    stream with ``409`` when the session works in another tenant by then
    (a switch in another browser tab), on the first connect and on every
    reconnect. The stream route itself never reads the parameter.

    *since* is the watch checkpoint of the tenant's stream position, read
    before the preload. The stream replays every announcement stored after
    it, so a row stored between the preload and the connect reaches the
    page. On a reconnect the
    browser's ``Last-Event-Id`` wins over it.
    """
    params = {
        key: value
        for key, value in (
            ("principal", principal),
            ("target", target),
            ("since", since),
        )
        if value
    }
    params[PAGE_TENANT_FORM_FIELD] = page_tenant
    return f"{_STREAM_ENDPOINT}?{urlencode(params)}"


async def _target_names(db_session: AsyncSession, tenant_id: object) -> list[str]:
    """Return the tenant's live target names for the filter dropdown.

    Scoped to ``tenant_id`` at the SQL ``WHERE`` clause (never a query
    parameter), ordered by name for stable rendering, capped at
    :data:`_TARGET_OPTIONS_LIMIT`. The dropdown's values are matched
    against an announcement's ``target`` / ``targets`` by the stream
    filter, so the option set is the target *names*.

    Soft-deleted targets (``deleted_at IS NOT NULL``, G0.14-T4 #1145)
    are excluded so the dropdown stays in parity with
    ``GET /api/v1/targets`` and the MCP ``list_targets`` tool. Without
    this, a tombstoned target name would surface in the dropdown and
    selecting it would produce an empty filtered feed with no UI
    explanation.
    """
    stmt = (
        select(TargetORM.name)
        .where(
            TargetORM.tenant_id == tenant_id,
            TargetORM.deleted_at.is_(None),
        )
        .order_by(TargetORM.name)
        .limit(_TARGET_OPTIONS_LIMIT)
    )
    result = await db_session.execute(stmt)
    return list(result.scalars().all())


class _LiveSeed(NamedTuple):
    """The preloaded Live rows, and the tenant's stream position read before them."""

    events: list[dict[str, Any]]
    since: str | None


async def _fetch_live_seed(
    db_session: AsyncSession,
    session_ctx: UISessionContext,
    *,
    principal: str,
    target: str,
) -> _LiveSeed:
    """Preload the newest matching announcements (within retention) for the Live tab.

    Reads the session tenant's rows newest first, ordered by ``created_at``
    then ``id`` (the ``ts`` the stream sends, so the client keeps one order).
    The Principal filter is part of the query; the Target filter runs on each
    row (a row names its targets in two fields). Both run before the
    :data:`_LIVE_SEED_LIMIT` cut, so a rare target still gets its rows. A row
    that cannot be read is logged and left out. A database error gives an
    empty list, so the page still opens.

    Before the rows, it gives a number to each row an older server stored
    without one (the archive reader's own step, so the row shows here and
    the stream does not send it twice), then reads the tenant's stream
    position (the sequence number of the newest stored announcement).
    Every row read takes only
    rows up to that position, so a row stored between two reads does not
    move the list; the live stream sends it. The seed carries the watch
    checkpoint, also when no row matches or a row read fails, so the stream
    sends every announcement stored after the position. When the position
    read fails, the seed has no checkpoint; the stream then starts with its
    own recent rows.
    """
    try:
        if await number_unnumbered_rows(db_session, session_ctx.tenant_id):
            await db_session.commit()
        position = await archive_watermark(db_session, session_ctx.tenant_id)
    except (SQLAlchemyError, OSError) as exc:
        _log_seed_unavailable(session_ctx, exc)
        return _LiveSeed(events=[], since=None)
    checkpoint = encode_watch_checkpoint(session_ctx.tenant_id, position)
    since = datetime.now(UTC) - timedelta(hours=get_settings().broadcast_retention_hours)
    stmt = (
        select(AgentAnnouncement)
        .where(
            AgentAnnouncement.tenant_id == session_ctx.tenant_id,
            AgentAnnouncement.created_at >= since,
            AgentAnnouncement.seq <= position,
        )
        .order_by(AgentAnnouncement.created_at.desc(), AgentAnnouncement.id.desc())
    )
    if principal:
        stmt = stmt.where(AgentAnnouncement.principal_sub == principal)
    events: list[dict[str, Any]] = []
    offset = 0
    try:
        while len(events) < _LIVE_SEED_LIMIT:
            batch = list(
                (await db_session.execute(stmt.offset(offset).limit(_LIVE_SEED_BATCH)))
                .scalars()
                .all()
            )
            offset += len(batch)
            events.extend(_matching_events(batch, target=target))
            if len(batch) < _LIVE_SEED_BATCH:
                break
    except (SQLAlchemyError, OSError) as exc:
        _log_seed_unavailable(session_ctx, exc)
        return _LiveSeed(events=[], since=checkpoint)
    return _LiveSeed(events=events[:_LIVE_SEED_LIMIT], since=checkpoint)


def _log_seed_unavailable(session_ctx: UISessionContext, exc: Exception) -> None:
    _log.warning(
        "ui_broadcast_live_seed_unavailable",
        tenant_id=str(session_ctx.tenant_id),
        error_class=type(exc).__name__,
    )


def _matching_events(rows: list[AgentAnnouncement], *, target: str) -> list[dict[str, Any]]:
    """Turn stored rows into wire dicts, keeping only the rows that match *target*."""
    events: list[dict[str, Any]] = []
    for row in rows:
        try:
            ev = row_to_announcement(row)
        except ValidationError:
            _log.warning("ui_broadcast_live_seed_row_unreadable", announcement_id=str(row.id))
            continue
        if event_matches(ev, op_class=None, principal=None, target=target or None):
            events.append(ev.model_dump(mode="json"))
    return events


def _feed_context(
    *,
    target_names: list[str],
    principal: str,
    target: str,
    page_tenant: str,
    seed: _LiveSeed | None = None,
) -> dict[str, object]:
    """Build the context shared by the full page and the feed fragment.

    The same shape feeds ``broadcast/feed.html`` and the standalone
    ``broadcast/_feed.html`` fragment so the filter re-render and the
    initial page load render an identical feed. The two filter values
    are echoed back so the swapped fragment's filter bar keeps the
    operator's selection and the embedded ``sse-connect`` URL carries
    them.
    """
    return {
        "stream_endpoint": _stream_url(
            principal=principal or None,
            target=target or None,
            page_tenant=page_tenant,
            since=seed.since if seed else None,
        ),
        "in_dom_row_cap": IN_DOM_ROW_CAP,
        "target_options": target_names,
        "initial_events": seed.events if seed else [],
        # Echoed filter selections -- keep the <select>/<input> values
        # after an HTMX swap.
        "principal_filter": principal,
        "target_filter": target,
    }


async def _render_page(
    request: Request,
    *,
    principal: str,
    target: str,
    wall: bool,
    session_ctx: UISessionContext,
    db_session: AsyncSession,
) -> HTMLResponse:
    """Render ``GET /ui/broadcast`` -- the full page (or the wall view).

    The page subscribes to ``/ui/broadcast/stream`` (the session-gated
    SSE bridge), so the operator sees their tenant's live events with no
    further auth round-trip. The CSRF cookie is set + echoed via the
    template's ``hx-headers`` so the filter bar's ``hx-get`` (and any
    later state-changing HTMX request from this surface) passes the
    double-submit check -- mirroring the dashboard + topology surfaces.

    ``wall`` selects the wall-monitor template (work item #5): a minimal
    no-chrome layout (no sidebar, no top bar, no filter bar) that
    maximises the feed for a full-screen team-room monitor. It reuses
    the **same** ``broadcast/_feed.html`` fragment -- so the same SSE
    wiring, the same ``EventSource`` reconnect / ``Last-Event-Id``
    replay durability, the same 1000-row cap -- and only swaps the
    surrounding chrome. The preload and the live stream use the same
    Target and Principal filters from the address, on the wall too; the
    wall has no filter bar.
    """
    target_names = await _target_names(db_session, session_ctx.tenant_id)
    seed = await _fetch_live_seed(db_session, session_ctx, principal=principal, target=target)
    csrf_token = mint_csrf_token(str(session_ctx.session_id))
    context: dict[str, object] = {
        "page_title": "Broadcast",
        "active_surface": "broadcast",
        "operator_sub": session_ctx.operator_sub,
        "tenant_id": str(session_ctx.tenant_id),
        "csrf_token": csrf_token,
        **_feed_context(
            target_names=target_names,
            principal=principal,
            target=target,
            page_tenant=str(session_ctx.tenant_id),
            seed=seed,
        ),
    }
    template = "broadcast/wall.html" if wall else "broadcast/feed.html"
    response = get_templates().TemplateResponse(request, template, context)
    set_csrf_cookie(response, csrf_token)
    return response


async def _render_fragment(
    request: Request,
    *,
    principal: str,
    target: str,
    session_ctx: UISessionContext,
    db_session: AsyncSession,
) -> HTMLResponse:
    """Render ``GET /ui/broadcast/feed`` -- the filtered feed fragment.

    Returns ``broadcast/_feed.html`` only (no chrome): the SSE sink
    rewired to the filtered ``sse-connect`` URL plus the feed list. The
    filter bar swaps this fragment into ``#broadcast-feed`` via
    ``hx-swap="outerHTML"``; HTMX auto-processes the swapped content so
    the ``sse`` extension closes the prior subscription (the replaced
    node) and opens the new filtered one.
    """
    target_names = await _target_names(db_session, session_ctx.tenant_id)
    seed = await _fetch_live_seed(db_session, session_ctx, principal=principal, target=target)
    context = _feed_context(
        target_names=target_names,
        principal=principal,
        target=target,
        page_tenant=str(session_ctx.tenant_id),
        seed=seed,
    )
    response = get_templates().TemplateResponse(request, "broadcast/_feed.html", context)
    # The address bar gets the full page address with the chosen filters,
    # so a reload or the tenant probe hits ``/ui/broadcast``, not this fragment.
    response.headers["HX-Push-Url"] = _page_url(principal=principal, target=target)
    return response


def _page_url(*, principal: str, target: str) -> str:
    """The ``/ui/broadcast`` address that shows the feed with these filters."""
    query = urlencode({k: v for k, v in (("target", target), ("principal", principal)) if v})
    return f"/ui/broadcast?{query}" if query else "/ui/broadcast"


#: Module-level :class:`fastapi.Depends` closures -- ruff B008 guard
#: (a function call in a default argument position is disallowed except
#: for the FastAPI-blessed call sites in ``extend-immutable-calls``).
#: The ``operator`` floor of the REST broadcast and feed reads: a ``read_only``
#: session gets ``403 operator_required`` before the handler runs.
_require_ui_operator_dep = Depends(require_ui_operator)
_get_raw_session_dep = Depends(get_raw_session)


def build_feed_router() -> APIRouter:
    """Construct the broadcast feed :class:`APIRouter`.

    Registers ``GET /ui/broadcast`` (full page), ``HEAD /ui/broadcast``
    (the tenant probe, kept out of the API schema) and
    ``GET /ui/broadcast/feed`` (filtered fragment). Factory function
    (not a module-level constant) so a test app can construct parallel
    routers without sharing route state -- mirrors the chassis
    convention in :mod:`meho_backplane.ui.routes.topology`.
    """
    router = APIRouter(tags=["ui-broadcast"])

    async def _page_handler(
        request: Request,
        principal: str = Query(default="", max_length=256),
        target: str = Query(default="", max_length=256),
        wall: bool = Query(
            default=False,
            description=(
                "Render the minimal full-screen wall-monitor layout "
                "(no sidebar / top bar / filter bar)."
            ),
        ),
        session_ctx: UISessionContext = _require_ui_operator_dep,
        db_session: AsyncSession = _get_raw_session_dep,
    ) -> HTMLResponse:
        """``GET /ui/broadcast[?principal=&target=&wall=1]``.

        Filters are accepted on the full-page route too so a copy-pasted
        filtered URL reproduces the operator's view (the filter bar sets
        ``hx-push-url`` on the fragment route, mirroring topology).
        ``wall=1`` selects the no-chrome wall-monitor layout (work item
        #5).
        """
        return await _render_page(
            request,
            principal=principal,
            target=target,
            wall=wall,
            session_ctx=session_ctx,
            db_session=db_session,
        )

    async def _page_head_handler(
        session_ctx: UISessionContext = _require_ui_operator_dep,
    ) -> Response:
        """``HEAD /ui/broadcast[?...]`` -- the tenant probe of ``page-tenant.js``.

        The tenant check runs before the route and answers a changed tenant
        with ``409``; this route answers ``200`` with no body for the
        current tenant. It stays out of the API schema, so ``GET`` keeps its
        own operation id.
        """
        del session_ctx
        return Response(status_code=200, media_type="text/html")

    async def _fragment_handler(
        request: Request,
        principal: str = Query(default="", max_length=256),
        target: str = Query(default="", max_length=256),
        session_ctx: UISessionContext = _require_ui_operator_dep,
        db_session: AsyncSession = _get_raw_session_dep,
    ) -> HTMLResponse:
        """``GET /ui/broadcast/feed[?principal=&target=]``.

        The filter-bar submit target. Returns the feed fragment with the
        filtered ``sse-connect`` URL embedded.
        """
        return await _render_fragment(
            request,
            principal=principal,
            target=target,
            session_ctx=session_ctx,
            db_session=db_session,
        )

    router.add_api_route(
        "/ui/broadcast",
        _page_handler,
        methods=["GET"],
        name="ui_broadcast_feed",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/broadcast",
        _page_head_handler,
        methods=["HEAD"],
        name="ui_broadcast_feed_head",
        include_in_schema=False,
    )
    router.add_api_route(
        "/ui/broadcast/feed",
        _fragment_handler,
        methods=["GET"],
        name="ui_broadcast_feed_fragment",
        response_class=HTMLResponse,
    )
    return router
