# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""BFF session middleware -- load operator identity from the cookie.

Initiative #337 (G10.0 Frontend chassis), Task #865 (T4). This module
ships :class:`UISessionMiddleware` -- the pure-ASGI middleware T5
(#866) registers on the FastAPI app **before** the existing
JWT/audit middlewares for ``/ui/*`` paths.

Responsibilities
----------------

For every request whose path starts with ``/ui/`` (except the BFF
auth surfaces themselves -- those routes set or clear the cookie and
must be reachable unauthenticated):

1. Read the ``__Host-meho_session`` cookie (exactly one value, or no session).
2. Parse it as a UUID -- malformed values are treated as "no
   session" (no exception leaks; the operator just gets bounced to
   login).
3. Call :func:`meho_backplane.ui.auth.session_store.load_session` to
   load + decrypt the row. ``None`` means missing / revoked /
   expired -- all three collapse to "no session".
4. On hit, bind ``operator_sub`` / ``tenant_id`` into the
   :class:`UISessionContext` attached to ``request.state``. Route
   handlers (T5 surfaces) read it via the :func:`require_ui_session`
   dependency to render operator-scoped views.
5. On miss, 302-redirect to ``/ui/auth/login?return_to=<original
   path>`` so the operator lands back on the deep link after auth.
   An htmx request gets ``204`` + ``HX-Redirect`` instead, with
   ``return_to`` set to the page from ``HX-Current-URL``. When the
   browser still sent a session cookie, the URL also carries
   ``reason=session_ended`` and the login page says the session ended.

Static assets bypass
--------------------

The chassis (#863) mounts ``/ui/static/*`` for vendored JS + the
compiled Tailwind CSS. Those resources must NOT redirect to login
because (a) the browser would follow the redirect and load the login
page HTML in place of a CSS / JS file, breaking the rendered page,
and (b) the asset paths are deliberately reachable unauthenticated
so the operator sees a styled login surface rather than an unstyled
default-browser-render. The middleware short-circuits on the
``/ui/static/`` prefix.

Pure ASGI, not :class:`BaseHTTPMiddleware`
------------------------------------------

Mirrors the pattern in :mod:`meho_backplane.middleware`'s
:class:`RequestContextMiddleware`: Starlette 1.0+ docs recommend
pure ASGI for any middleware that needs deterministic contextvar
lifetimes or that touches the response start (the cookie set, or
the 302 location). BaseHTTPMiddleware spawns an anyio task wrapper
that has complicated streaming + contextvar interactions; the
ASGI-level pattern below is the canonical "wrap send" recipe.

Session refresh vs read-path revalidation
-----------------------------------------

The RFC-9700-compliant refresh lives in
:mod:`meho_backplane.ui.auth.refresh` (G0.25 #1694) and hooks in at
:func:`require_ui_admin` -- the dependency that actually presents
the access token to the JWT chain -- not in this middleware. Doing
the *unconditional* refresh inside the middleware would require the
middleware to know which surface needs the access token (most
``/ui/*`` page renders do not), and would inflate the hot path's DB
cost. Token-consuming dependencies refresh proactively (row near
``expires_at``) and reactively (JWT chain reports ``token_expired``)
through the refresh module's seams.

What the middleware *does* run, after every successful row load, is
the **drift-gated read-path revalidation**
(:func:`~meho_backplane.ui.auth.revalidation.revalidate_read_session`):
when the session has not been revalidated within
``ui_session_read_revalidation_seconds`` (default 300), the stored
access token is re-presented to the JWT chain (an in-memory check on
a JWKS cache hit; a refresh round-trip only once the token is past
``exp``). A failed revalidation collapses to the same
redirect-to-login as a missing session. This bounds the read path's
IdP revocation / role-demotion lag to roughly the access-token TTL
plus the drift threshold, instead of the 12 h absolute session
lifetime -- see the revalidation module docstring for the exact
accepted lag window.

References
----------

* OAuth 2.0 for Browser-Based Apps BCP § 6.1 (BFF pattern):
  https://datatracker.ietf.org/doc/draft-ietf-oauth-browser-based-apps/
* OWASP ASVS v4 §3.3.1 (session-cookie attributes):
  https://owasp.org/www-project-application-security-verification-standard/
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, cast

import structlog
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from meho_backplane.auth.client_identity import bind_request_client_block
from meho_backplane.auth.current_tenant import bind_role_from_platform_admin
from meho_backplane.auth.principal_block import (
    PRINCIPAL_BLOCKED_MESSAGE,
    PrincipalBlockUnavailableError,
    is_principal_blocked,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Tenant
from meho_backplane.health import ui_readiness_verdict
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.ui.audit import bind_ui_view_audit
from meho_backplane.ui.auth.human import ensure_ui_human
from meho_backplane.ui.auth.revalidation import (
    StoredTokenTenantRemovedError,
    revalidate_read_session,
    session_client_block,
    session_role_from_platform_admin,
)
from meho_backplane.ui.auth.routes import (
    login_location,
    page_from_htmx_current_url,
)
from meho_backplane.ui.auth.session_cookie import read_session_cookie
from meho_backplane.ui.auth.session_ref import session_ref
from meho_backplane.ui.auth.session_store import load_session
from meho_backplane.ui.auth.tenant import (
    TENANT_PICKER_PATH,
    TENANT_REMOVED_NOTICE,
    TENANT_SWITCH_PATH,
    TenantRemovedError,
)

if TYPE_CHECKING:
    from sqlalchemy import Row
    from sqlalchemy.ext.asyncio import AsyncSession

    from meho_backplane.auth.operator import Operator, TenantRole
    from meho_backplane.ui.auth.session_store import DecryptedSession

__all__ = [
    "AUTH_PREFIX",
    "STATIC_PREFIX",
    "UISessionContext",
    "UISessionMiddleware",
    "require_ui_admin",
    "require_ui_admin_person",
    "require_ui_any_role",
    "require_ui_call_role",
    "require_ui_operator",
    "require_ui_operator_read",
    "require_ui_session",
]


#: HTTP methods that only read. A Reader on any other method asks for a change.
_READ_METHODS: Final[frozenset[str]] = frozenset({"GET", "HEAD", "OPTIONS"})

#: Prefix every UI route lives under. Requests outside the prefix
#: pass through untouched; requests inside are subject to the
#: session check unless they match :data:`AUTH_PREFIX` or
#: :data:`STATIC_PREFIX`.
_UI_PREFIX: Final[str] = "/ui/"
#: Key of the request state that holds the audit role note of the request,
#: read by the session middleware right after its token check.
_ROLE_NOTE_STATE_KEY: Final[str] = "ui_role_from_platform_admin"
#: Prefix the BFF auth surfaces live under (login, callback, logout).
#: The middleware MUST let unauthenticated requests reach these so
#: the operator can complete the round-trip. Exact-match on ``/ui/auth``
#: is too narrow (``/ui/auth/login`` is the actual route).
AUTH_PREFIX: Final[str] = "/ui/auth/"
#: Prefix the chassis static-asset mount lives under (#863). The
#: middleware short-circuits on this prefix so vendored JS / compiled
#: CSS load without authentication -- otherwise the operator would
#: see an unstyled login page when their session expires.
STATIC_PREFIX: Final[str] = "/ui/static/"
#: Upper bound (seconds) handed to
#: :func:`~meho_backplane.health.ui_readiness_verdict` for the bounded
#: sweeps it runs *off* the request path — the cold-cache first-warm
#: sweep and every single-flight background refresh. The per-request path
#: itself never runs a sweep (it reads the cached verdict, stale-while-
#: revalidate), so this bound only caps how long a *cold-start* render
#: waits and how long a background refresh runs; it no longer gates a
#: per-request sweep. Kept well under
#: :data:`~meho_backplane.health.DEFAULT_READINESS_TTL_S` (2.0s) so a
#: slow/unreachable probe degrades the footer pill to "starting" within a
#: fraction of a second on the first paint rather than blocking it (#1776).
_READINESS_TIMEOUT_S: Final[float] = 1.0


@dataclass(frozen=True)
class UISessionContext:
    """Per-request session identity exposed on ``request.state``.

    Frozen so a route handler that stashes the context on a logger
    or forwards it to a service layer cannot accidentally mutate
    fields downstream. The shape mirrors :class:`Operator` for the
    fields T5 (#866) needs to render an authenticated page header;
    ``raw_jwt`` / ``tenant_role`` are intentionally absent because
    the session-cookie path does not load them today (the encrypted
    row carries only the access token, not the decoded claims).

    ``tenant_slug`` / ``tenant_name`` are populated by the middleware
    from a same-request lookup against the ``tenant`` table (keyed on
    :attr:`tenant_id`). The fields are surfaced into every UI template
    by the chassis context processor so the page header's tenant chip
    renders the operator-readable name without each route having to
    re-fetch the row (G0.15-T9 #1217). Both are ``None`` only when the
    tenant row was deleted between session-creation and the request
    (an ops anomaly; the operator still authenticates fine, the chip
    just falls back to the tenant UUID).

    ``tenant_id`` is the session's current tenant (#5240).
    ``tenant_chosen`` is ``False`` while a person with several tenants
    has not picked one; the middleware then lets the request reach only
    the tenant picker. ``can_switch_tenant`` makes the sidebar tenant box
    a switch.
    """

    session_id: uuid.UUID
    operator_sub: str
    tenant_id: uuid.UUID
    tenant_slug: str | None = None
    tenant_name: str | None = None
    tenant_chosen: bool = True
    can_switch_tenant: bool = False
    #: The ``client`` block of the session's last token check
    #: (AUDIT_CLIENT_IDENTITY), or ``None``.
    client: dict[str, Any] | None = None
    #: The person's name from the login token, or ``None`` when
    #: the token had none. Pages show it for the signed-in person in
    #: place of :attr:`operator_sub`.
    display_name: str | None = None


def _select_path(scope: Scope) -> str:
    """Return the ASGI scope's path, defaulting to ``/`` on missing values."""
    raw = scope.get("path")
    return raw if isinstance(raw, str) and raw else "/"


def _request_header(scope: Scope, name: bytes) -> bytes | None:
    """Return the first value of header *name* (lower-case) from the raw ASGI scope.

    Read straight off the raw ASGI headers (ASGI lower-cases header names
    per spec) to keep the redirect path allocation-light -- no
    :class:`Request` construction needed.
    """
    headers = scope.get("headers")
    if not isinstance(headers, list):
        return None
    for header_name, value in headers:
        if header_name != name or not isinstance(value, (bytes, bytearray)):
            continue
        return bytes(value)
    return None


def _request_is_htmx(scope: Scope) -> bool:
    """True when the request carries htmx's ``HX-Request: true`` header."""
    value = _request_header(scope, b"hx-request")
    return value is not None and value.strip().lower() == b"true"


def _htmx_current_page(scope: Scope) -> str | None:
    """The console page an htmx request came from (``HX-Current-URL``), if any."""
    value = _request_header(scope, b"hx-current-url")
    if value is None:
        return None
    try:
        return page_from_htmx_current_url(value.decode("ascii"))
    except UnicodeDecodeError:
        return None


def _redirect_to_login(
    original_path_with_query: str, *, is_htmx: bool = False, session_ended: bool = False
) -> tuple[int, list[tuple[bytes, bytes]]]:
    """Build the ASGI ``http.response.start`` shape for the login redirect.

    Returns the status code + the encoded headers list. Constructing
    the response by hand (rather than letting Starlette synthesise a
    :class:`RedirectResponse`) keeps the middleware single-allocation
    on the redirect path -- the body is empty.

    The ``return_to`` query value is the path to come back to (the
    caller passes the original path with its query string, or for an
    htmx request the page from ``HX-Current-URL``), URL-encoded so an
    operator-supplied target with reserved characters round-trips
    cleanly. The login route's
    :func:`_safe_return_to` validates the decoded value before it
    lands in any subsequent redirect.

    Two response shapes, one ``return_to`` (byte-identical between them):

    * **Non-htmx** (``is_htmx=False``) -- a plain ``302`` + ``Location``.
      A full-document navigation follows it and lands on the login page.
    * **htmx** (``is_htmx=True``) -- a ``204`` + ``HX-Redirect`` (#161).
      An htmx XHR follows a ``302`` transparently, so the browser silently
      fetches the login HTML and htmx swaps it into the target slot (or
      no-ops) -- the operator sees a dead control instead of the login
      bounce. ``HX-Redirect`` makes htmx perform a full-page navigation to
      the same login URL instead, reusing the repo's 204+``HX-Redirect``
      precedent (e.g. ``ui/routes/connectors/forms.py``).

    ``session_ended`` adds ``reason=session_ended``: the browser still
    held a session cookie, so a session existed and has ended (idle
    limit, ten-hour limit, revoked, or a failed renewal). The login
    route then shows "Your session ended. Please sign in again." first.
    """
    location = login_location(original_path_with_query, session_ended=session_ended)
    return _redirect_to(location, is_htmx=is_htmx)


def _redirect_to(location: str, *, is_htmx: bool) -> tuple[int, list[tuple[bytes, bytes]]]:
    """Build the redirect start of :func:`_redirect_to_login` for any *location*.

    A plain ``302`` for a page load, a ``204`` with ``HX-Redirect`` for an
    htmx request (see :func:`_redirect_to_login`).
    """
    if is_htmx:
        # No ``content-length`` here: RFC 9110 §8.6 forbids it on a 204,
        # and this middleware writes the raw ASGI response (no framework
        # header sanitisation), so an invalid header would reach h11 /
        # strict proxies and can raise ``LocalProtocolError``. The 302
        # branch below keeps ``content-length: 0`` -- that status permits it.
        return status.HTTP_204_NO_CONTENT, [
            (b"hx-redirect", location.encode("ascii")),
            (b"cache-control", b"no-store"),
        ]
    return status.HTTP_302_FOUND, [
        (b"location", location.encode("ascii")),
        (b"cache-control", b"no-store"),
        (b"content-length", b"0"),
    ]


async def _stash_ui_readiness(scope_state: dict[str, object], *, path: str) -> None:
    """Stash the live backplane readiness verdict on the request scope.

    The synchronous Jinja context processor
    (:func:`~meho_backplane.ui.templating._ui_session_context_processor`)
    colours ``base.html``'s sidebar-footer pill off ``request.state.ui_ready``
    but cannot itself await the probe sweep. This middleware -- which
    already runs once per ``/ui/*`` page render -- reads the verdict here
    from :func:`~meho_backplane.health.ui_readiness_verdict`, the
    *stale-while-revalidate* hot-path accessor.

    Crucially, that accessor **does not run a probe sweep on the request
    path**: it returns the cached verdict immediately (refreshing it in a
    single-flight background task when stale) and only ever sweeps inline
    on the very first request, to warm a cold cache. That decoupling is
    the #1776 fix -- the earlier design awaited the sweep on every render,
    so under a black-holed dependency each request hit the timeout bound,
    serialised through the readiness single-flight lock, and orphaned a
    probe thread; hundreds of ``/ui/*`` requests then overran the CI unit
    lane's hard job timeout. With the accessor the per-request cost is a
    dict read regardless of probe health.

    A misbehaving probe must still not stall or 500 the page. The cold-
    cache warm sweep the accessor runs is bounded by ``timeout_s`` (a hang
    is not an exception, so the ``try``/``except`` below could not catch
    one), and the ``except`` still catches any probe that raises. Either
    way the pill falls back to "starting" -- the same fail-safe default
    the processor uses when the key is unbound -- rather than letting the
    failure propagate out of the render path.
    """
    try:
        scope_state["ui_ready"] = await ui_readiness_verdict(timeout_s=_READINESS_TIMEOUT_S)
    except Exception:  # pragma: no cover -- defensive
        structlog.get_logger(__name__).warning(
            "ui_readiness_snapshot_failed", path=path, exc_info=True
        )
        scope_state["ui_ready"] = False


#: The only pages a session without a chosen tenant may open (#5240).
_TENANT_CHOICE_PATHS: Final[frozenset[str]] = frozenset({TENANT_PICKER_PATH, TENANT_SWITCH_PATH})


async def _send_redirect(
    send: Send, location: str, *, is_htmx: bool, status_code: int = status.HTTP_302_FOUND
) -> None:
    """Answer the request with a redirect to *location* (see :func:`_redirect_to`).

    *status_code* is the status of a page load; an htmx request gets ``204``.
    """
    sent_status, headers = _redirect_to(location, is_htmx=is_htmx)
    if not is_htmx:
        sent_status = status_code
    await send({"type": "http.response.start", "status": sent_status, "headers": headers})
    await send({"type": "http.response.body", "body": b"", "more_body": False})


async def _send_tenant_removed(
    scope: Scope, receive: Receive, send: Send, exc: TenantRemovedError
) -> None:
    """Answer a request whose token does not allow the session's tenant.

    The row already moved (to the only tenant left, or back to "not
    chosen"); the picker says so in plain words. A check that ran only for
    a token another route stored answers like the token check of a route
    (:func:`~meho_backplane.ui.auth.errors._handle_tenant_removed`): a
    ``303`` for a page load, ``204`` with ``HX-Redirect`` for htmx, and the
    JSON ``409`` for every other caller. Any other check sends a ``302``
    (htmx: ``204`` with ``HX-Redirect``).
    """
    location = f"{TENANT_PICKER_PATH}?notice={TENANT_REMOVED_NOTICE}"
    is_htmx = _request_is_htmx(scope)
    if not isinstance(exc, StoredTokenTenantRemovedError):
        await _send_redirect(send, location, is_htmx=is_htmx)
        return
    if is_htmx or b"text/html" in (_request_header(scope, b"accept") or b""):
        await _send_redirect(send, location, is_htmx=is_htmx, status_code=status.HTTP_303_SEE_OTHER)
        return
    await JSONResponse({"detail": exc.detail}, status_code=exc.status_code)(scope, receive, send)


class PrincipalBlockedError(Exception):
    """An admin blocked the login of this session."""


async def _send_text(send: Send, status_code: int, text: str) -> None:
    """Answer the request with a short plain-text body."""
    body = text.encode("utf-8")
    headers = [
        (b"content-type", b"text/plain; charset=utf-8"),
        (b"cache-control", b"no-store"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _tenant_row(session: AsyncSession, tenant_id: uuid.UUID) -> Row[tuple[str, str]] | None:
    """The slug and the name of the tenant, or ``None`` when the row is gone."""
    query = select(Tenant.slug, Tenant.name).where(Tenant.id == tenant_id)
    return (await session.execute(query)).one_or_none()


async def _refuse_blocked(decrypted: DecryptedSession, path: str) -> None:
    """Raise :class:`PrincipalBlockedError` when a block holds the login of the session.

    The admin block list is read on every request (a few seconds old at
    most), not only at the drift-gated token check. A block in the
    session's tenant does not hold on the tenant picker and switch, so a
    person with several tenants can move to a tenant where no block
    holds; the switch checks the tenant it moves to.
    """
    works_in_tenant = decrypted.tenant_chosen and path not in _TENANT_CHOICE_PATHS
    block_tenant = decrypted.tenant_id if works_in_tenant else None
    if await is_principal_blocked(decrypted.operator_sub, block_tenant):
        raise PrincipalBlockedError


async def _load_session_context(
    cookie_value: str | None, *, path: str
) -> tuple[UISessionContext, bool] | None:
    """Load the session row named by the cookie, or ``None`` for "no session".

    Returns the session context and the audit role note of this request:
    ``True`` when the token check showed a platform admin who works in the
    session's tenant without a role group there. The note is read right
    after the token check, so another tab of the same session cannot
    change it while this request runs.

    One transaction loads the session row AND the tenant row -- the
    tenant lookup is a PK probe on a tiny write-mostly table, so paying
    it inside the already-running ``load_session`` transaction is
    microseconds and keeps the page header from needing a separate DB
    round-trip per request (G0.15-T9 #1217). Then the drift-gated token
    revalidation runs (read-path revocation-lag bound -- see the module
    docstring). Raises
    :class:`~meho_backplane.ui.auth.tenant.TenantRemovedError` when that
    check finds the token no longer allows the session's tenant.
    """
    log = structlog.get_logger(__name__)
    if cookie_value is None:
        return None
    try:
        cookie_id = uuid.UUID(cookie_value)
    except ValueError:
        log.info("ui_session_malformed_cookie", path=path)
        return None
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session, session.begin():
        decrypted = await load_session(session, cookie_id)
        if decrypted is None:
            return None
        tenant_row = await _tenant_row(session, decrypted.tenant_id)
    await _refuse_blocked(decrypted, path)
    # ``None`` means the stored token failed the JWT chain terminally;
    # collapse to the same redirect-to-login as a missing session.
    revalidated = await revalidate_read_session(decrypted)
    if revalidated is None:
        return None
    role_from_platform_admin = session_role_from_platform_admin(
        revalidated.id, revalidated.tenant_id
    )
    if (
        revalidated.tenant_id != decrypted.tenant_id
        or revalidated.tenant_chosen != decrypted.tenant_chosen
    ):
        # A token refresh reads the row again, and another tab may have
        # switched or chosen its tenant in the meantime: name and check
        # that tenant.
        async with sessionmaker() as session:
            tenant_row = await _tenant_row(session, revalidated.tenant_id)
        await _refuse_blocked(revalidated, path)
    if tenant_row is None:
        # Session row references a tenant_id with no tenant row -- the
        # tenant was deleted out from under the operator's session.
        # Surface the anomaly so on-call sees the broken FK while still
        # letting the operator's request proceed (the page header falls
        # back to the UUID).
        log.warning(
            "ui_session_tenant_row_missing",
            session_ref=session_ref(revalidated.id),
            tenant_id=str(revalidated.tenant_id),
        )
    context = UISessionContext(
        session_id=revalidated.id,
        operator_sub=revalidated.operator_sub,
        tenant_id=revalidated.tenant_id,
        tenant_slug=tenant_row[0] if tenant_row is not None else None,
        tenant_name=tenant_row[1] if tenant_row is not None else None,
        tenant_chosen=revalidated.tenant_chosen,
        can_switch_tenant=revalidated.can_switch_tenant,
        client=session_client_block(revalidated.id),
        display_name=revalidated.display_name,
    )
    return context, role_from_platform_admin


class UISessionMiddleware:
    """Pure-ASGI middleware: load operator identity from the session cookie.

    Constructed once at app startup and bound onto the FastAPI app
    via :meth:`FastAPI.add_middleware` in T5 (#866). Per-request
    state is held in the call's local scope; the class itself is
    stateless.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    # Pre-existing 132-line / C901-13 ASGI dispatch handler (cookie-parse →
    # session-load → readiness-stash → passthrough, read top-to-bottom).
    # #1776 only adds one call to the extracted `_stash_ui_readiness`
    # helper, and the read-path revalidation hardening adds one guarded
    # call to the extracted `revalidate_read_session` helper; splitting
    # the request lifecycle stays out of scope for both.
    # code-quality-allow: pre-existing oversize handler
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        # Non-HTTP scopes (websocket, lifespan) pass through. The BFF
        # has no websocket surface in v0.2 and the lifespan must not
        # be intercepted.
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = _select_path(scope)
        # Out-of-prefix paths pass through unchanged -- the middleware
        # is /ui/-only by deliberate scoping. The chassis JWT
        # middleware handles /api/* and /mcp.
        if not path.startswith(_UI_PREFIX):
            await self.app(scope, receive, send)
            return

        # Static asset paths bypass auth -- the operator sees a
        # styled login page rather than an unstyled default render.
        if path.startswith(STATIC_PREFIX):
            await self.app(scope, receive, send)
            return

        # The BFF auth surfaces themselves -- login, callback,
        # logout -- must be reachable without a session.
        if path.startswith(AUTH_PREFIX):
            await self.app(scope, receive, send)
            return

        # Look the session up. Any failure mode (no cookie, malformed
        # UUID, missing row, revoked, expired) collapses to "redirect
        # to login".
        log = structlog.get_logger(__name__)
        cookie_value = read_session_cookie(scope)
        try:
            loaded = await _load_session_context(cookie_value, path=path)
        except TenantRemovedError as exc:
            await _send_tenant_removed(scope, receive, send, exc)
            return
        except PrincipalBlockedError:
            await _send_text(send, status.HTTP_403_FORBIDDEN, PRINCIPAL_BLOCKED_MESSAGE)
            return
        except PrincipalBlockUnavailableError as exc:
            # The answer of every route: the console's error page for a page
            # the browser opens, else 503 ``principal_block_check_unavailable``.
            # Imported here: that module imports the console's error pages,
            # which import this package.
            from meho_backplane.api.block_list_unreadable import block_list_unreadable_handler

            response = await block_list_unreadable_handler(Request(scope, receive), exc)
            await response(scope, receive, send)
            return

        if loaded is None:
            # Build the original-path-with-query for the post-login
            # round-trip. ``raw_path`` is bytes; ``query_string`` is
            # also bytes. Decode both as ASCII -- URLs are ASCII by
            # protocol; non-ASCII bytes would have been percent-encoded
            # already.
            query_string_raw = scope.get("query_string")
            query_string = (
                query_string_raw.decode("ascii")
                if isinstance(query_string_raw, (bytes, bytearray))
                else ""
            )
            full_path = f"{path}?{query_string}" if query_string else path
            is_htmx = _request_is_htmx(scope)
            # An htmx request loads a part of a page; after the login the
            # person must land on the page, not on the fragment URL.
            return_to = (_htmx_current_page(scope) if is_htmx else None) or full_path
            # A cookie means the browser had a session, so it has ended
            # (not a first visit): the login page says so first.
            had_cookie = cookie_value is not None
            status_code, headers = _redirect_to_login(
                return_to, is_htmx=is_htmx, session_ended=had_cookie
            )
            log.info(
                "ui_session_missing_or_invalid",
                path=path,
                had_cookie=had_cookie,
                is_htmx=is_htmx,
            )
            await send(
                {
                    "type": "http.response.start",
                    "status": status_code,
                    "headers": headers,
                }
            )
            await send({"type": "http.response.body", "body": b"", "more_body": False})
            return

        session_context, role_from_platform_admin = loaded
        if not session_context.tenant_chosen and path not in _TENANT_CHOICE_PATHS:
            # #5240: a person with several tenants picks one first.
            await _send_redirect(send, TENANT_PICKER_PATH, is_htmx=_request_is_htmx(scope))
            return

        # Happy path -- stash the session context on the scope so
        # downstream consumers (FastAPI dependency wrappers) can
        # reach it via ``request.state.ui_session``. ``scope["state"]``
        # is a Starlette convention for per-request state passed
        # between middlewares.
        scope_state = scope.setdefault("state", {})
        if isinstance(scope_state, dict):
            scope_state["ui_session"] = session_context
            scope_state[_ROLE_NOTE_STATE_KEY] = role_from_platform_admin
            await _stash_ui_readiness(scope_state, path=path)

        # G0.15-T7 (#1216): bind audit contextvars per-request happens
        # later, inside :func:`require_ui_session` (the FastAPI
        # dependency) -- not here. The inner
        # :class:`~meho_backplane.middleware.RequestContextMiddleware`
        # calls :func:`structlog.contextvars.clear_contextvars` at
        # request entry, which would wipe any binding made here before
        # the audit middleware sees it. The dependency runs after the
        # chassis middlewares but before the route handler, which is
        # the load-bearing time window: the audit middleware reads the
        # contextvars on the *response* side, after the handler returns
        # but before forwarding the buffered response.

        # A signed-in person in a chosen tenant reads the targets of the
        # whole tenant: a console page has no MCP profile and no agent
        # connector list. With no chosen tenant no view is bound, so such a
        # page cannot read a target.
        if not session_context.tenant_chosen:
            await self.app(scope, receive, send)
            return
        with bound_target_view(WHOLE_TENANT):
            await self.app(scope, receive, send)


async def require_ui_session(request: Request) -> UISessionContext:
    """FastAPI dependency: surface the loaded :class:`UISessionContext`.

    Route handlers under ``/ui/*`` (T5 #866) declare
    ``Depends(require_ui_session)`` instead of reaching into
    ``request.state`` directly. The middleware enforces the redirect
    on missing sessions; this dependency is the guarded read.

    Audit binding (G0.15-T7 #1216)
    ------------------------------

    For HTTP GET / HEAD requests the dependency binds the audit
    contextvars the chassis :class:`~meho_backplane.audit.AuditMiddleware`
    consumes -- ``operator_sub``, ``tenant_id``, ``audit_op_id``,
    ``audit_op_class``. This is the per-request choke-point for the
    BFF audit-thread: every ``/ui/<surface>`` GET handler declares
    this dependency (directly or transitively via
    :func:`require_ui_admin`), so binding here guarantees the audit
    middleware writes one row per page view.

    The binding cannot live in :class:`UISessionMiddleware` because
    the inner :class:`~meho_backplane.middleware.RequestContextMiddleware`
    calls :func:`structlog.contextvars.clear_contextvars` at request
    entry -- any binding made in the outer middleware would be wiped
    before the audit middleware reads it. The dependency runs after
    the chassis middlewares but before the route handler, which is
    the load-bearing time window: the audit middleware reads the
    contextvars on the response side, after the handler returns but
    before forwarding the buffered response.

    POST / PATCH / DELETE requests on ``/ui/*`` skip the ``ui_view``
    binding -- those go through service-layer functions (``create_target``,
    ``update_target``, ``forget_memory``, etc.) that audit under
    their own ``op_id`` / ``op_class`` discipline. Binding the
    ``ui_view`` op_class here would produce a duplicate audit row
    per write. ``operator_sub`` and ``tenant_id`` are still bound on
    non-GET requests so a write-path route that bypasses the
    service-layer audit writer still produces a row attributed to
    the operator (under the default ``http.<method>:<path>`` op_id),
    rather than disappearing silently.

    Returns
    -------
    UISessionContext
        The validated identity bound by the middleware.

    Raises
    ------
    HTTPException(401)
        The middleware short-circuited the request *before* this
        dependency could run -- which means a route handler escaped
        the redirect logic (a misconfiguration). The 401 is a hard
        bug signal, not a normal flow.
    """
    context = getattr(request.state, "ui_session", None)
    if context is None:
        # The middleware guarantees a session is bound before any
        # /ui/ route runs; reaching this branch means a route was
        # registered without the middleware in front. Surface as a
        # 401 so the operator's browser does not silently render a
        # half-broken page.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="ui_session_required",
        )
    # The middleware only binds ``UISessionContext`` instances onto
    # ``scope["state"]["ui_session"]``; the ``cast`` narrows the
    # ``getattr`` return so the dependency's typed return survives
    # the dynamic attribute access.
    session_context = cast(UISessionContext, context)

    # G0.15-T7 (#1216): bind audit contextvars for the chassis
    # AuditMiddleware. GET / HEAD get the full ``ui_view`` op_id +
    # op_class binding; other methods get only operator + tenant
    # identity (the route's service-layer write owns the op_id).
    method = request.method.upper() if isinstance(request.method, str) else ""
    if method in {"GET", "HEAD"}:
        bind_ui_view_audit(
            operator_sub=session_context.operator_sub,
            tenant_id=str(session_context.tenant_id),
            path=request.url.path,
        )
    else:
        structlog.contextvars.bind_contextvars(
            operator_sub=session_context.operator_sub,
            tenant_id=str(session_context.tenant_id),
        )
    # The audit middleware reset the ``client`` block after the session
    # middleware's token check; bind it again (AUDIT_CLIENT_IDENTITY).
    bind_request_client_block(session_context.client)
    # The role note for every console request, also for a route that checks
    # no role. A route that checks the role checks the token again and binds
    # the note from that check (``ui/auth/refresh.py``). The session
    # middleware read the note of this request right after its token check.
    bind_role_from_platform_admin(getattr(request.state, _ROLE_NOTE_STATE_KEY, False) is True)
    return session_context


async def require_ui_admin(
    request: Request,
    session: UISessionContext = Depends(require_ui_session),
) -> UISessionContext:
    """FastAPI dependency: assert ``tenant_admin`` role for the BFF session.

    Loads the :class:`~meho_backplane.ui.auth.session_store.DecryptedSession`
    to read the stored access token, then validates it via
    :func:`~meho_backplane.auth.jwt.verify_jwt_for_audience` to extract the
    :class:`~meho_backplane.auth.operator.TenantRole`. Raises ``403
    Forbidden`` when the role is below ``tenant_admin`` (i.e. ``operator``
    or ``read_only``). Raises ``401`` when the session is gone or the
    token fails JWT validation for any non-expiry reason.

    Token-expiry handling (G0.25 #1694): the load + verify steps run
    through :mod:`meho_backplane.ui.auth.refresh` -- the session is
    refreshed proactively when the row is within 60 s of
    ``expires_at``, and reactively when the JWT chain reports
    ``token_expired`` (the common case under the default sliding
    extension, where the row deliberately outlives the ~5-minute
    access token). A terminal refresh failure surfaces as ``401
    session_expired``, which the app-level handler in
    :mod:`meho_backplane.ui.auth.errors` maps to a login redirect for
    HTML requests instead of raw JSON.

    This is the T2 upload-RBAC gate: the :class:`UISessionContext` returned
    by :func:`require_ui_session` deliberately omits the role to keep the
    read-only surfaces free of JWT-decode overhead. State-changing upload
    routes add this dependency on top of ``require_ui_session`` to enforce
    ``tenant_admin``.

    Returns the same ``UISessionContext`` so callers can use it for
    ``tenant_id`` / ``operator_sub`` without a second dependency.
    """
    from meho_backplane.auth.operator import TenantRole

    return await _require_ui_role(
        session,
        minimum=TenantRole.TENANT_ADMIN,
        detail="tenant_admin_required",
        log_prefix="ui_admin_gate",
    )


async def require_ui_admin_person(
    session: UISessionContext = Depends(require_ui_session),
) -> UISessionContext:
    """:func:`require_ui_admin` that also needs a person, checked first.

    For the console authoring pages that only a person may use (runbook
    template writes and a run reassign). A console session of a machine
    login (agent, service or runner) gets ``403 human_principal_required``
    whatever its role; a person below ``tenant_admin`` then gets ``403
    tenant_admin_required``.
    """
    from meho_backplane.auth.operator import TenantRole

    return await _require_ui_role(
        session,
        minimum=TenantRole.TENANT_ADMIN,
        detail="tenant_admin_required",
        log_prefix="ui_admin_gate",
        person_only=True,
    )


async def require_ui_operator(
    request: Request,
    session: UISessionContext = Depends(require_ui_session),
) -> UISessionContext:
    """FastAPI dependency: assert at least the ``operator`` role for the BFF session.

    The console twin of the REST ``require_role(TenantRole.OPERATOR)``
    floor. Every console route that queues an operation, or starts,
    advances or aborts a runbook run, declares it: ``operator`` and
    ``tenant_admin`` pass, ``read_only`` gets ``403 operator_required``
    before the handler body runs. On a route that does not only read (any
    method but ``GET`` / ``HEAD`` / ``OPTIONS``) a Reader asks for a
    change, so the answer is ``403 insufficient_role`` with the plain
    sentence of
    :func:`~meho_backplane.operations.role_floors.reader_change_refusal`
    in ``message``, the same as REST.

    Same load + verify + refresh chain as :func:`require_ui_admin` (the
    role comes from the stored access token, never from the session row),
    so a same-session role change takes effect on the next request.
    Returns the same ``UISessionContext`` for ``tenant_id`` /
    ``operator_sub``.
    """
    from meho_backplane.auth.operator import TenantRole

    return await _require_ui_role(
        session,
        minimum=TenantRole.OPERATOR,
        detail="operator_required",
        log_prefix="ui_operator_gate",
        # A re-check inside a stream may pass a request without a method: a read.
        is_change=str(request.scope.get("method", "GET")).upper() not in _READ_METHODS,
    )


async def require_ui_operator_read(
    session: UISessionContext = Depends(require_ui_session),
) -> UISessionContext:
    """:func:`require_ui_operator` for a ``POST`` route that only reads (a preview).

    A Reader gets ``403 operator_required``, without the sentence about a
    change.
    """
    from meho_backplane.auth.operator import TenantRole

    return await _require_ui_role(
        session,
        minimum=TenantRole.OPERATOR,
        detail="operator_required",
        log_prefix="ui_operator_gate",
    )


async def require_ui_call_role(
    request: Request,
    session: UISessionContext = Depends(require_ui_session),
) -> UISessionContext:
    """The role check of the console call form ``POST /ui/operations/call``.

    Every role may call; the policy gate then decides. A Reader's call that
    asks for a change is refused here already, the same way as on the REST
    call route
    (:func:`~meho_backplane.operations.reader_call.reader_call_refusal`):
    ``403 insufficient_role`` with the sentence in ``message``, and MEHO
    stores nothing and runs nothing. A Reader's read, an operation that
    cannot be found and a form that names no operation go on to the call.
    """
    from meho_backplane.auth.operator import TenantRole

    return await _require_ui_role(
        session,
        minimum=TenantRole.READ_ONLY,
        detail="operator_required",
        log_prefix="ui_operator_gate",
        call_request=request,
    )


async def require_ui_any_role(
    session: UISessionContext = Depends(require_ui_session),
) -> UISessionContext:
    """Every role passes: the console preview of an operation, where the policy gate decides.

    The same load and token check as :func:`require_ui_operator`, so a
    session whose token no longer checks out gets ``401``.
    """
    from meho_backplane.auth.operator import TenantRole

    return await _require_ui_role(
        session,
        minimum=TenantRole.READ_ONLY,
        detail="operator_required",
        log_prefix="ui_operator_gate",
    )


async def _reader_call_sentence(operator: Operator, request: Request) -> str | None:
    """The Reader sentence when the call form of *request* asks for a change.

    Only a Reader's form is read; every other role gets ``None`` at once.
    FastAPI read the form before the dependencies run and the request keeps
    it. ``params`` is the JSON text of the form; an empty field counts as no
    params. Text that is not JSON, or JSON nested too deep for the parser,
    is params this check cannot read: it passes ``None``, so only what does
    not depend on the params decides
    (:func:`~meho_backplane.operations.reader_call.reader_call_refusal`).
    Never a server error.
    """
    import json

    from meho_backplane.auth.operator import TenantRole
    from meho_backplane.operations.reader_call import reader_call_refusal

    if operator.effective_tenant_role is not TenantRole.READ_ONLY:
        return None
    form = await request.form()
    params: object
    try:
        params = json.loads(str(form.get("params") or "{}"))
    except (ValueError, RecursionError):
        params = None
    arguments = {
        "connector_id": form.get("connector_id"),
        "op_id": form.get("op_id"),
        "params": params,
    }
    return await reader_call_refusal(operator, arguments)


async def _require_ui_role(
    session: UISessionContext,
    *,
    minimum: TenantRole,
    detail: str,
    log_prefix: str,
    is_change: bool = False,
    call_request: Request | None = None,
    person_only: bool = False,
) -> UISessionContext:
    """Shared body of the role-gated console dependencies.

    Loads the decrypted session row, re-verifies its access token through
    the refresh-aware JWT chain, and raises ``403 <detail>`` when the token's
    role ranks below *minimum*. With *person_only*, a machine login gets
    ``403 human_principal_required`` before the role check. Binds the
    operator identity into the audit contextvars on success.
    """
    # Deferred import avoids a circular dependency: auth.middleware →
    # auth.jwt (ok) but auth.jwt → settings → (no ui module import).
    # The lazy import is inside the async function body (not module-level)
    # so it runs once per request; the overhead is negligible compared to
    # a DB round-trip + JWT decode. The refresh-module import follows the
    # same discipline for consistency within this function.
    from meho_backplane.settings import get_settings
    from meho_backplane.ui.auth.refresh import (
        load_fresh_session,
        verify_access_token_with_refresh,
    )

    log = structlog.get_logger(__name__)
    settings = get_settings()
    decrypted = await load_fresh_session(session.session_id)

    if decrypted is None:
        # Session disappeared between middleware check and here (revoked /
        # expired in the gap). Treat as unauthenticated.
        log.info(
            f"{log_prefix}_session_gone",
            session_ref=session_ref(session.session_id),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="ui_session_required",
        )

    try:
        _refreshed, operator = await verify_access_token_with_refresh(
            decrypted,
            expected_audience=settings.keycloak_audience,
            request_tenant=session.tenant_id,
        )
    except HTTPException as exc:
        log.info(
            f"{log_prefix}_jwt_invalid",
            session_ref=session_ref(session.session_id),
            status_code=exc.status_code,
        )
        raise

    if person_only:
        ensure_ui_human(operator)

    if call_request is not None:
        sentence = await _reader_call_sentence(operator, call_request)
        if sentence is not None:
            from meho_backplane.auth.role_refusal import RoleRefusedError
            from meho_backplane.operations.role_floors import READER_CHANGE_CODE

            raise RoleRefusedError(READER_CHANGE_CODE, sentence)

    # A platform admin counts as ``tenant_admin`` in every tenant (effective_tenant_role).
    _assert_min_role(
        operator.effective_tenant_role,
        minimum=minimum,
        detail=detail,
        log_event=f"{log_prefix}_forbidden",
        session_id=session.session_id,
        is_change=is_change,
    )

    # Bind operator identity into structlog contextvars so AuditMiddleware
    # can attribute the write operation (reads operator_sub + tenant_id from
    # contextvars to decide whether to write an audit row).
    structlog.contextvars.bind_contextvars(
        operator_sub=session.operator_sub,
        tenant_id=str(session.tenant_id),
    )

    return session


def _assert_min_role(
    tenant_role: TenantRole,
    *,
    minimum: TenantRole,
    detail: str,
    log_event: str,
    session_id: uuid.UUID,
    is_change: bool = False,
) -> None:
    """Raise ``403 <detail>`` unless *tenant_role* ranks at least *minimum*.

    A Reader whose call asks for a change (*is_change*) gets ``403
    insufficient_role`` with the plain sentence in ``message`` instead.

    The rank order is the one :mod:`meho_backplane.auth.rbac` uses for the
    REST ``require_role`` floor: ``read_only`` < ``operator`` <
    ``tenant_admin``. An unknown role on either side ranks below every
    known one, so it is refused rather than let through.
    """
    from meho_backplane.auth.operator import TenantRole

    _role_order: tuple[TenantRole, ...] = (
        TenantRole.READ_ONLY,
        TenantRole.OPERATOR,
        TenantRole.TENANT_ADMIN,
    )
    try:
        actual_rank = _role_order.index(tenant_role)
        required_rank = _role_order.index(minimum)
    except ValueError:
        actual_rank = -1
        required_rank = len(_role_order)

    if actual_rank < required_rank:
        log = structlog.get_logger(__name__)
        log.info(
            log_event,
            session_ref=session_ref(session_id),
            actual_role=tenant_role.value,
            required_role=minimum.value,
        )
        from meho_backplane.auth.role_refusal import RoleRefusedError
        from meho_backplane.operations.role_floors import (
            READER_CHANGE_CODE,
            reader_change_refusal,
        )

        sentence = reader_change_refusal(
            tenant_role, is_change=is_change and minimum is TenantRole.OPERATOR
        )
        if sentence is not None:
            raise RoleRefusedError(READER_CHANGE_CODE, sentence)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail,
        )
