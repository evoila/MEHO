# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Recoverable-auth-state exception handler -- HTML gets a redirect.

FastAPI's default :class:`HTTPException` handler renders every error
as ``application/json``, regardless of the request's ``Accept``
header. For the chassis ``/api/*`` surface that is exactly right;
for a browser navigating ``/ui/*`` it is the FE-3 dogfood failure --
the operator stares at ``{"detail": "..."}`` where a login page
should be.

This module ships the app-level exception handler
:func:`ui_session_expired_exception_handler`, registered in
:mod:`meho_backplane.main` for
:class:`starlette.exceptions.HTTPException` (FastAPI routes raise
:class:`fastapi.HTTPException`, a subclass, so one registration
covers both -- the override pattern from the FastAPI handling-errors
guide). The handler intercepts exactly two recoverable shapes, for
htmx requests and for requests whose ``Accept`` header names
``text/html``:

* **Session expired** (G0.25 #1694) -- status ``401`` **and** detail
  :data:`~meho_backplane.ui.auth.refresh.SESSION_EXPIRED_DETAIL`
  **and** path under ``/ui/``. Answered with a ``302`` to
  ``/ui/auth/login?return_to=<original path+query>`` -- the same
  redirect contract
  :class:`~meho_backplane.ui.auth.middleware.UISessionMiddleware` uses
  for missing sessions -- plus a ``__Host-meho_session`` cookie clear (the row
  is terminally dead once a refresh has failed; RFC 6749 § 6 gives the
  BFF nothing left to present). An htmx request (``HX-Request: true``)
  gets the middleware's htmx answer instead: ``204`` + ``HX-Redirect``
  to the same login URL, with ``return_to`` taken from
  ``HX-Current-URL`` (the page, not the fragment). Both login URLs carry
  ``reason=session_ended``, so the person sees "Your session ended.
  Please sign in again." before the login.

* **Sign-in or touch link that cannot finish** (G0.29 #2089; B-020) --
  status ``400`` **and** detail
  :data:`~meho_backplane.ui.auth.routes.AUTHORIZATION_STATE_EXPIRED_DETAIL`
  or ``authorization_failed`` **and** path under ``/ui/``. The person
  let the sign-in or passkey-touch window lapse, so the ``state``
  expired, or the login server said no. The login callback, the
  approval sign-in callback and the "finish" step of every passkey
  touch raise these codes. A browser that opened the address as a page
  gets :data:`CALLBACK_FAILED_TEMPLATE`: one plain line that says
  nothing was approved, a **Sign in again** button and a **Back to
  Approvals** button. It is a page, not a redirect, because the
  installed console app has no address bar: a raw JSON body left the
  person with no way back, and a silent restart hid that the touch
  did not count. No cookie is touched.

Callers that are not a page load get the regular structured JSON body
(the ``session_expired`` case also drops the dead cookie).
**Everything else** -- other detail codes, other statuses, other
paths, the callback's token-endpoint ``502`` -- delegates verbatim to
:func:`fastapi.exception_handlers.http_exception_handler`, so the
chassis-wide error contract (including ``/api/*``'s structured 401
codes) is bit-for-bit unchanged.

Scoping each interception to a specific detail code -- ``session_expired``
minted only by :mod:`meho_backplane.ui.auth.refresh`,
``authorization_state_expired`` / ``authorization_failed`` minted only
by the sign-in and touch flows -- rather than to "any 401/400 with an
HTML Accept" is deliberate: a blanket rule would swallow real
diagnostics (``signature_verification_failed``) behind a generic page.

References
----------

* FastAPI -- override + reuse the default exception handlers:
  https://fastapi.tiangolo.com/tutorial/handling-errors/
"""

from __future__ import annotations

import structlog
from fastapi import Request, Response, status
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import RedirectResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from meho_backplane.ui.auth.refresh import SESSION_EXPIRED_DETAIL
from meho_backplane.ui.auth.routes import (
    AUTHORIZATION_STATE_EXPIRED_DETAIL,
    clear_session_cookie,
    login_location,
    page_from_htmx_current_url,
)
from meho_backplane.ui.auth.tenant import (
    TENANT_PICKER_PATH,
    TENANT_REMOVED_DETAIL,
    TENANT_REMOVED_NOTICE,
)
from meho_backplane.ui.fragment_guard import is_document_navigation
from meho_backplane.ui.security_headers import FRAME_ANCESTORS_CSP, X_FRAME_OPTIONS
from meho_backplane.ui.templating import get_templates

__all__ = ["CALLBACK_FAILED_TEMPLATE", "ui_session_expired_exception_handler"]


_UI_PREFIX = "/ui/"

#: The recovery page for a sign-in or touch link that cannot finish.
CALLBACK_FAILED_TEMPLATE = "auth/callback_failed.html"

#: The words of the recovery page, by detail code. Fixed here and never
#: taken from the request, so the address cannot put text on the page.
_CALLBACK_FAILED_PAGES: dict[str, tuple[str, str]] = {
    AUTHORIZATION_STATE_EXPIRED_DETAIL: (
        "Link expired",
        "This sign-in or touch link expired. Nothing was approved.",
    ),
    "authorization_failed": (
        "Sign-in did not finish",
        "The login server did not finish this sign-in. Nothing was approved.",
    ),
}


def _is_session_expired_ui_request(request: Request, exc: StarletteHTTPException) -> bool:
    """True when *exc* is the BFF refresh-failure 401 on a ``/ui/*`` path."""
    return (
        exc.status_code == status.HTTP_401_UNAUTHORIZED
        and exc.detail == SESSION_EXPIRED_DETAIL
        and request.url.path.startswith(_UI_PREFIX)
    )


def _is_callback_failed_request(request: Request, exc: StarletteHTTPException) -> bool:
    """True when *exc* is a sign-in or touch link that cannot finish, on a ``/ui/*`` path.

    Matches the ``400`` with detail ``authorization_state_expired`` (the
    ``state`` expired, was used already, or belongs to another browser)
    or ``authorization_failed`` (the login server said no). The login
    callback, the approval sign-in callback and the touch "finish" steps
    raise them. The token-endpoint-unreachable 502 is not matched.
    """
    return (
        exc.status_code == status.HTTP_400_BAD_REQUEST
        and isinstance(exc.detail, str)
        and exc.detail in _CALLBACK_FAILED_PAGES
        and request.url.path.startswith(_UI_PREFIX)
    )


def _is_tenant_removed_ui_request(request: Request, exc: StarletteHTTPException) -> bool:
    """True when *exc* says the session lost its tenant (#5240) on a ``/ui/*`` path."""
    return (
        exc.status_code == status.HTTP_409_CONFLICT
        and exc.detail == TENANT_REMOVED_DETAIL
        and request.url.path.startswith(_UI_PREFIX)
    )


async def _handle_tenant_removed(request: Request, exc: StarletteHTTPException) -> Response:
    """Send the person to the tenant picker after the session lost its tenant.

    The session row was already moved
    (:func:`~meho_backplane.ui.auth.tenant.fall_back_after_removal`). A
    page load gets a ``303``, an htmx request a ``204`` with
    ``HX-Redirect`` (htmx would swap a plain redirect into the page).
    Other callers keep the JSON body.
    """
    location = f"{TENANT_PICKER_PATH}?notice={TENANT_REMOVED_NOTICE}"
    structlog.get_logger(__name__).info("ui_session_tenant_removed_redirect", path=request.url.path)
    if request.headers.get("hx-request", "").lower() == "true":
        return Response(
            status_code=status.HTTP_204_NO_CONTENT,
            headers={"HX-Redirect": location, "cache-control": "no-store"},
        )
    if "text/html" in request.headers.get("accept", ""):
        response = RedirectResponse(url=location, status_code=status.HTTP_303_SEE_OTHER)
        response.headers["cache-control"] = "no-store"
        return response
    return await http_exception_handler(request, exc)


def _request_path_with_query(request: Request) -> str:
    """Return the request's path, plus its query string when there is one."""
    path = request.url.path
    query = request.url.query
    return f"{path}?{query}" if query else path


def _login_redirect(request: Request) -> RedirectResponse:
    """302 to login carrying the original path+query as ``return_to``.

    Mirrors the middleware's redirect shape
    (:func:`meho_backplane.ui.auth.middleware._redirect_to_login`):
    the value is percent-encoded wholesale and re-validated by the
    login route's ``_safe_return_to`` before it lands in any
    follow-up ``Location``, so a crafted path cannot become an open
    redirect here either. ``reason=session_ended`` makes the login
    route show the "Your session ended" line first.
    """
    location = login_location(_request_path_with_query(request), session_ended=True)
    response = RedirectResponse(url=location, status_code=status.HTTP_302_FOUND)
    response.headers["cache-control"] = "no-store"
    return response


def _htmx_login_redirect(request: Request) -> Response:
    """204 + ``HX-Redirect`` to login, for a failed renewal on an htmx request.

    The same answer the session middleware gives an htmx request with no
    session (#161): an htmx request follows a ``302`` silently, so the
    person would see a dead control. ``HX-Redirect`` makes htmx load the
    login page as a full page instead. ``return_to`` is the page the
    person is on (htmx's ``HX-Current-URL``), not the fragment URL; the
    request path is the fallback when the header is missing.
    """
    page = page_from_htmx_current_url(request.headers.get("hx-current-url"))
    return_to = page or _request_path_with_query(request)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    response.headers["hx-redirect"] = login_location(return_to, session_ended=True)
    response.headers["cache-control"] = "no-store"
    return response


async def _handle_session_expired(request: Request, exc: StarletteHTTPException) -> Response:
    """Map the refresh-failure 401 to a login bounce (htmx, HTML) or JSON body.

    htmx requests get ``204`` + ``HX-Redirect``, full page loads get a
    ``302``, everything else keeps the JSON body.

    The dead session cookie is dropped in both branches -- the row is
    terminally unloadable once refresh has failed, so the client has
    no further use for the id.
    """
    accept = request.headers.get("accept", "")
    response: Response
    if request.headers.get("hx-request", "").strip().lower() == "true":
        structlog.get_logger(__name__).info(
            "ui_session_expired_redirect",
            path=request.url.path,
            is_htmx=True,
        )
        response = _htmx_login_redirect(request)
    elif "text/html" in accept:
        structlog.get_logger(__name__).info(
            "ui_session_expired_redirect",
            path=request.url.path,
            is_htmx=False,
        )
        response = _login_redirect(request)
    else:
        # JSON callers (scripted probes) keep the structured body the
        # AC pins; only the dead cookie is dropped.
        response = await http_exception_handler(request, exc)
    clear_session_cookie(response)
    return response


def _render_callback_failed(request: Request, detail: str) -> Response:
    """Render the recovery page for *detail*, with the request's ``400``.

    The anti-framing headers are stamped here, as
    :mod:`meho_backplane.ui.error_pages` does for its pages, so the page
    never depends on which middleware ran.
    """
    heading, message = _CALLBACK_FAILED_PAGES[detail]
    response: Response = get_templates().TemplateResponse(
        request,
        CALLBACK_FAILED_TEMPLATE,
        {"heading": heading, "message": message, "detail": detail},
        status_code=status.HTTP_400_BAD_REQUEST,
    )
    response.headers["cache-control"] = "no-store"
    response.headers["Content-Security-Policy"] = FRAME_ANCESTORS_CSP
    response.headers["X-Frame-Options"] = X_FRAME_OPTIONS
    return response


async def _handle_callback_failed(request: Request, exc: StarletteHTTPException) -> Response:
    """Show the recovery page to a browser; keep the JSON body for everyone else.

    A page load (:func:`~meho_backplane.ui.fragment_guard.is_document_navigation`:
    ``Sec-Fetch-Dest: document``, or an ``Accept`` that asks for HTML)
    gets the page. An htmx request, ``fetch`` or a script that asks for
    ``application/json`` keeps the structured ``detail``.
    """
    if is_document_navigation(request.scope):
        structlog.get_logger(__name__).info(
            "ui_auth_callback_failed_page",
            path=request.url.path,
            detail=exc.detail,
        )
        return _render_callback_failed(request, str(exc.detail))
    return await http_exception_handler(request, exc)


async def ui_session_expired_exception_handler(
    request: Request,
    exc: Exception,
) -> Response:
    """App-level handler: map recoverable BFF auth states to a re-auth flow.

    Registered for :class:`starlette.exceptions.HTTPException` (which
    makes this the app's HTTPException handler, period -- hence the
    explicit delegation to FastAPI's stock
    :func:`~fastapi.exception_handlers.http_exception_handler` for
    every non-matching exception). The parameter is typed
    ``Exception`` to satisfy Starlette's ``ExceptionHandler``
    signature; the isinstance narrow below is the registration
    contract made explicit.

    Three recoverable shapes are intercepted, only for HTML
    navigations (JSON / scripted callers keep the structured body):

    * ``401 session_expired`` on ``/ui/*`` (G0.25 #1694) -- refresh
      failed, bounce to login carrying ``return_to``.
    * ``400 authorization_state_expired`` / ``authorization_failed`` on
      ``/ui/*`` (G0.29 #2089; B-020) -- the sign-in or touch link cannot
      finish, show the recovery page.
    * ``409 tenant_removed`` on ``/ui/*`` (#5240) -- the token no longer
      allows the session's tenant; go to the tenant picker.

    Everything else -- other detail codes, other statuses, other paths,
    including the ``/api/*`` structured 401 codes and the callback's
    token-endpoint ``502`` --
    delegates verbatim to FastAPI's stock handler.
    """
    if not isinstance(exc, StarletteHTTPException):  # pragma: no cover - registration contract
        raise exc
    if _is_session_expired_ui_request(request, exc):
        return await _handle_session_expired(request, exc)
    if _is_callback_failed_request(request, exc):
        return await _handle_callback_failed(request, exc)
    if _is_tenant_removed_ui_request(request, exc):
        return await _handle_tenant_removed(request, exc)
    return await http_exception_handler(request, exc)
