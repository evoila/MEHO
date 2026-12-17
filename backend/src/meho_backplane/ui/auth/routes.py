# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""BFF auth routes -- ``/ui/auth/{login,callback,logout}``.

Initiative #337 (G10.0 Frontend chassis), Task #865 (T4). This module
ships the FastAPI :class:`APIRouter` that handles the three BFF
auth surfaces:

* ``GET /ui/auth/login`` -- builds the PKCE-protected authorization
  URL and 302s the browser to Keycloak. The original
  ``?return_to=<path>`` query parameter (default ``/ui/``) is
  smuggled through the IdP round-trip via the PKCE verifier store
  keyed on ``state`` -- it never appears on the URL the IdP sees, so
  there is no open-redirect surface to harden.

* ``GET /ui/auth/callback`` -- Keycloak's exact-match redirect target.
  Verifies the ``state`` against the PKCE verifier store, exchanges
  ``code`` + ``code_verifier`` for access + refresh tokens at the
  token endpoint, validates the access token through the chassis
  JWT chain (so the BFF inherits the same issuer / audience /
  ``tenant_id`` / ``tenant_role`` defences as ``/api/*``), creates a
  server-side session row, sets the ``__Host-meho_session`` cookie
  (``HttpOnly; Secure; SameSite=Strict; Path=/``), and 302s to the
  originally-requested page.

* ``GET /ui/auth/logout`` -- changes nothing. It shows a small
  "Sign out" page whose button sends the ``POST`` below with the CSRF
  token, so a link on another site cannot sign a person out.
  With no session cookie it 302s to ``/ui/auth/login``.

* ``POST /ui/auth/logout`` -- the CSRF middleware checks the token
  first. Then it revokes the session row, clears the
  ``__Host-meho_session`` cookie, and 303s to Keycloak's end-session
  endpoint. The IdP-side logout is best-effort: if the discovery doc
  does not advertise an ``end_session_endpoint`` (a pre-OIDC-Session-
  Management Keycloak release, hypothetically), the route still
  drops the cookie and redirects to ``/ui/auth/login`` locally.

This module imports but **does not** register itself onto
:func:`meho_backplane.main.app` -- T5 (#866) wires the router onto
the FastAPI app and decides the mount prefix. The route paths below
are relative to ``/ui/auth`` so the mount in T5 lands the public
surface at the documented URLs.

Cookie attributes
-----------------

The session cookie is the only piece of user-controllable state the
browser holds. Its attributes are non-negotiable per the BFF threat
model (decision #11 in :file:`docs/decisions/locked-decisions.md`):

* ``HttpOnly`` -- JS cannot read the cookie. Defeats every
  XSS-to-token exfiltration vector.
* ``Secure`` -- TLS-only. The backplane terminates TLS at
  ``meho.example.test``; a downgrade to HTTP would silently fail because
  the cookie would not be sent.
* ``SameSite=Strict`` -- the cookie is omitted from cross-site
  navigations, blocking the entire CSRF class on state-changing
  routes (T5's CSRF token is belt-and-braces against same-site
  malicious sub-domains).
* ``Path=/`` -- mounted at the root so the cookie covers ``/api``
  fetches issued from the dashboard's HTMX surface as well as
  ``/ui/*`` page navigations.
* No ``Domain`` attribute -- defaults to the host-only cookie,
  which is the safest shape. Setting ``Domain=`` would expand the
  cookie to subdomains, which the deploy does not need.

Security-sensitive log discipline
---------------------------------

Every log line in this module is reviewed for token / secret /
verifier appearance. Permissible: ``state`` (per-flow CSRF token,
not a credential), ``operator_sub`` (already in the JWT chain's log
context), ``return_to`` (operator-supplied path, validated below).
Forbidden: ``code``, ``code_verifier``, ``access_token``,
``refresh_token``, the client secret. The :mod:`backend.tests.conftest`
secret-leak sweep would catch any drift; the explicit care taken
in this module is the first defence.

References
----------

* RFC 6265bis (cookies):
  https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/
* RFC 8707 (Resource Indicators):
  https://www.rfc-editor.org/rfc/rfc8707
* OIDC Session Management 1.0 (end_session_endpoint):
  https://openid.net/specs/openid-connect-session-1_0.html
* OAuth 2.0 for Browser-Based Apps BCP:
  https://datatracker.ietf.org/doc/draft-ietf-oauth-browser-based-apps/
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import timedelta
from typing import Annotated, Final
from urllib.parse import quote, unquote_to_bytes, urlencode, urlsplit

import httpx
import httpx2
import structlog
from authlib.integrations.base_client.errors import (
    MismatchingStateError,
    OAuthError,
)
from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse

from meho_backplane.auth.jwt import verify_jwt_for_audience
from meho_backplane.auth.operator import TenantRole, is_human_principal
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.settings import Settings, get_settings
from meho_backplane.tenancy import ensure_tenant
from meho_backplane.ui.auth.flow import (
    AUTHORIZATION_FLOW_TTL_SECONDS,
    MISSING_CLIENT_SECRET_DETAIL,
    OAuthFlowConfigurationError,
    OAuthFlowError,
    TokenExchangeResult,
    build_authorization_request,
    exchange_code_for_tokens,
    get_verifier_store,
    resolve_oidc_endpoints,
)
from meho_backplane.ui.auth.session_cookie import SESSION_COOKIE_NAME, read_session_cookie
from meho_backplane.ui.auth.session_ref import session_ref
from meho_backplane.ui.auth.session_store import (
    create_session,
    revoke_session,
)
from meho_backplane.ui.auth.tenant import TENANT_PICKER_PATH, can_switch_tenant
from meho_backplane.ui.templating import get_templates
from meho_backplane.web_push.store import refresh_at_sign_in

__all__ = [
    "AUTHORIZATION_STATE_EXPIRED_DETAIL",
    "FRESH_SIGN_IN_QUERY",
    "LOGIN_BINDING_COOKIE_PREFIX",
    "LOGIN_PATH",
    "SESSION_COOKIE_NAME",
    "SESSION_ENDED_REASON",
    "SESSION_TTL_MARGIN_SECONDS",
    "build_router",
    "clear_login_binding_cookie",
    "clear_session_cookie",
    "compute_redirect_uri",
    "login_binding_cookie_name",
    "login_location",
    "page_from_htmx_current_url",
    "set_login_binding_cookie",
    "set_session_cookie",
]


#: Path prefix mounted by T5 (#866) onto the FastAPI app. Kept as a
#: module-level constant so the middleware (which builds the redirect
#: URL when a session is missing) and the routes agree on the URL
#: shape.
LOGIN_PATH: Final[str] = "/ui/auth/login"
_CALLBACK_PATH: Final[str] = "/ui/auth/callback"
_LOGOUT_PATH: Final[str] = "/ui/auth/logout"

#: Clock-skew margin trimmed off the access-token TTL when computing
#: the session lifetime. Keeps the session from outliving the access
#: token it represents -- if the token expires at T, the session
#: expires no later than T - margin so a refresh round-trip can still
#: succeed. Public because the inline refresh path
#: (:mod:`meho_backplane.ui.auth.refresh`, G0.25 #1694) applies the
#: same margin when it recomputes the session lifetime from a
#: refreshed token's ``expires_in``.
SESSION_TTL_MARGIN_SECONDS: Final[int] = 60

#: Value of the login route's ``?reason=`` parameter when a session the
#: browser still holds has ended (idle limit, ten-hour limit, or a failed
#: renewal at the login server). The login route then shows one plain
#: line and a "Sign in" button instead of going straight to Keycloak.
SESSION_ENDED_REASON: Final[str] = "session_ended"

#: Name of the login route's query parameter that asks Keycloak for a new
#: sign-in with credentials (``prompt=login`` and ``max_age=0``), also in a
#: browser that Keycloak remembers. The approvals console sends a person
#: here when their sign-in is too old to approve.
FRESH_SIGN_IN_QUERY: Final[str] = "fresh_sign_in"

#: Default landing path when no ``?return_to`` is supplied on
#: ``/ui/auth/login``. T5 (#866) lands the dashboard at ``/ui/``.
_DEFAULT_RETURN_TO: Final[str] = "/ui/"

#: Longest ``return_to`` path the login accepts; a longer one becomes the
#: default landing path.
_MAX_RETURN_TO_LENGTH: Final[int] = 2048

#: A ``%`` a return address may not hold: one without two hex digits, or the
#: percent-encoding of a slash, a backslash, a dot or a percent sign.
_REFUSED_PERCENT_ENCODING: Final = re.compile(r"%(?![0-9a-f]{2})|%(2f|5c|2e|25)", re.IGNORECASE)

#: Detail code for the *recoverable* callback-state failure class --
#: an expired/mismatched ``state``, a verifier-store miss, or authlib's
#: :class:`MismatchingStateError` on ``GET /ui/auth/callback`` (G0.29
#: #2089, Leg 1). Distinct from the generic ``authorization_failed``
#: used by the genuine IdP ``?error=`` path so the app-level handler in
#: :mod:`meho_backplane.ui.auth.errors` can map *only this class* to a
#: one-click login restart for HTML navigations, without collapsing the
#: IdP-declined (:func:`_raise_idp_error`) or token-endpoint-unreachable
#: (502) paths into "start over". Like ``authorization_failed`` it
#: names a *class* of recoverable states, not the precise sub-cause --
#: the specific failure stays in structlog only (the
#: ``_exchange_or_translate`` log discipline), so the body still does
#: not telegraph what an attacker probed.
AUTHORIZATION_STATE_EXPIRED_DETAIL: Final[str] = "authorization_state_expired"

#: Name prefix of the short-lived login-binding cookie (F10, #272). The
#: full cookie name embeds a hash of the flow's ``state`` (see
#: :func:`login_binding_cookie_name`) so two concurrent logins from one
#: browser get distinct cookies and never overwrite each other's
#: binding -- a single fixed name would break legitimate concurrent
#: login attempts. ``state`` is public (it travels on the callback URL),
#: so hashing it into the name discloses nothing; the cookie *value* is
#: the per-flow secret.
LOGIN_BINDING_COOKIE_PREFIX: Final[str] = "meho_ob_"

#: Path the login-binding cookie is scoped to. Narrower than the session
#: cookie's ``/`` because the binding is written at ``/ui/auth/login``
#: and read only at ``/ui/auth/callback`` -- both under ``/ui/auth`` --
#: so there is no reason to expose it on ``/api/*`` requests.
_LOGIN_BINDING_COOKIE_PATH: Final[str] = "/ui/auth"


def login_binding_cookie_name(state: str) -> str:
    """Per-flow name of the login-binding cookie, derived from *state*.

    Hashing ``state`` into a bounded, cookie-name-safe hex suffix keeps
    concurrent logins in one browser from clobbering each other's
    binding cookie: each flow carries a distinct ``state`` and therefore
    a distinct cookie name. The callback recomputes the same name from
    the ``state`` on the callback URL, so no server-side lookup is
    needed to find the right cookie.
    """
    digest = hashlib.sha256(state.encode("utf-8")).hexdigest()[:32]
    return f"{LOGIN_BINDING_COOKIE_PREFIX}{digest}"


def set_login_binding_cookie(
    response: Response,
    state: str,
    browser_binding: str,
    *,
    path: str = _LOGIN_BINDING_COOKIE_PATH,
) -> None:
    """Attach the short-lived login-binding cookie to *response* (F10, #272).

    Sets the per-flow secret :func:`~meho_backplane.ui.auth.flow.
    build_authorization_request` minted, so the callback can prove the
    completing browser is the one that started the flow.

    ``SameSite=Lax`` -- deliberately weaker than the session cookie's
    ``Strict`` -- because the callback arrives as a top-level GET
    navigation the IdP initiates from its own origin; for a separately
    hosted Keycloak that is a cross-site navigation, and ``Strict``
    would drop the cookie there and break every login. ``Lax`` is sent
    on exactly that top-level navigation and withheld from every other
    cross-site context (image loads, fetches, form POSTs), which is the
    callback-compatible policy RFC 9700 calls for. ``HttpOnly`` +
    ``Secure`` match the session cookie's hardening (no JS read, TLS
    only). ``Max-Age`` mirrors the server-side flow TTL so an abandoned
    login's cookie self-expires rather than lingering.

    *path* is the path the cookie is sent on. A login keeps the default,
    ``/ui/auth``. The passkey touch of an approval passes a wider one,
    because its last step is a console page outside ``/ui/auth``.
    """
    response.set_cookie(
        key=login_binding_cookie_name(state),
        value=browser_binding,
        max_age=AUTHORIZATION_FLOW_TTL_SECONDS,
        httponly=True,
        secure=True,
        samesite="lax",
        path=path,
    )


def clear_login_binding_cookie(
    response: Response, state: str, *, path: str = _LOGIN_BINDING_COOKIE_PATH
) -> None:
    """Erase the login-binding cookie once its flow completes (F10, #272).

    Called on the callback success path so the single-use binding is
    consumed and cleared. The attributes match
    :func:`set_login_binding_cookie` (same name, path, ``Secure`` /
    ``HttpOnly`` / ``SameSite``) so user agents that check attribute
    parity on overwrite reliably expire it. *path* is the one the cookie
    was set with.
    """
    response.delete_cookie(
        key=login_binding_cookie_name(state),
        path=path,
        secure=True,
        httponly=True,
        samesite="lax",
    )


def compute_redirect_uri() -> str:
    """Build the callback URL exact-match Keycloak enforces.

    Derived at request time (not cached at import) so a test that
    swaps :attr:`Settings.backplane_url` between cases sees the swap
    take effect without a process restart. Production deploys pin the
    URL via the env var; the redirect URI registered on the
    ``meho-web`` Keycloak client must match this value exactly --
    Keycloak rejects ``invalid_grant`` on the token endpoint
    otherwise.
    """
    base = get_settings().backplane_url.rstrip("/")
    return f"{base}{_CALLBACK_PATH}"


def _safe_return_to(raw: str | None) -> str:
    """Coerce *raw* into a safe local path or fall back to the default.

    The login route accepts a ``?return_to=`` query parameter so an
    unauthenticated request to a deep link can land there after
    auth. The value is operator-supplied via the middleware redirect,
    so it must be sanitised before it lands as a 302 ``Location``:

    * Empty / absent → ``/ui/`` default.
    * Absolute URLs (anything starting with a scheme or ``//``) →
      ``/ui/`` default. Open-redirect guard -- a crafted phishing
      link could otherwise bounce the operator to an attacker URL
      after auth.
    * Longer than 2,048 characters → ``/ui/`` default.
    * Anything outside the ``/ui/`` subtree → ``/ui/`` default.
      Keeps the post-login redirect inside the operator-console
      surface; deep links into ``/api/*`` are not the BFF's job.
      MEHO uses the address only when its path is a plain path under
      ``/ui/`` (:func:`_is_plain_console_path`); MEHO resolves nothing.
      Nothing is trimmed. The query is kept as it is and is not
      checked; a fragment is dropped. The person is sent to the address
      as it was given.

    The trailing slash on the default matters: ``/ui`` would 308 to
    ``/ui/``, doubling the round-trip.
    """
    if not raw or len(raw) > _MAX_RETURN_TO_LENGTH:
        return _DEFAULT_RETURN_TO
    candidate = raw.split("#", 1)[0]
    if not _is_plain_console_path(candidate.split("?", 1)[0]):
        return _DEFAULT_RETURN_TO
    return candidate


def _is_console_path(path: str) -> bool:
    return path == "/ui" or path.startswith("/ui/")


def _is_plain_console_path(path: str) -> bool:
    """True when *path* is under ``/ui/`` and every part of it is a plain name.

    As sent, the path holds no backslash, no ``%`` that
    :data:`_REFUSED_PERCENT_ENCODING` names, and no character of the
    Unicode groups Other (control, format, unassigned and
    the like) or Separator, except a plain space; this is what
    :meth:`str.isprintable` checks. Each part, percent-decoded once as
    UTF-8, is not empty (only a trailing slash is allowed), not ``.`` or
    ``..``, has no space at either end and holds no character of those
    two groups except a plain space.
    """
    if not _is_console_path(path) or "\\" in path or not path.isprintable():
        return False
    if _REFUSED_PERCENT_ENCODING.search(path):
        return False
    try:
        parts = [unquote_to_bytes(part).decode() for part in path.removesuffix("/").split("/")[1:]]
    except UnicodeDecodeError:
        return False
    return all(
        part not in ("", ".", "..") and part == part.strip(" ") and part.isprintable()
        for part in parts
    )


def login_location(
    return_to: str, *, session_ended: bool = False, fresh_sign_in: bool = False
) -> str:
    """Build ``/ui/auth/login?return_to=<path>``, plus the optional flags.

    *return_to* is percent-encoded wholesale; the login route checks it
    again with :func:`_safe_return_to` before it uses it. *session_ended*
    adds ``reason=session_ended``. *fresh_sign_in* adds
    ``fresh_sign_in=1``: the login then asks for the credentials again,
    also in a remembered browser (the approvals console uses it).
    """
    location = f"{LOGIN_PATH}?return_to={quote(return_to, safe='')}"
    if session_ended:
        location = f"{location}&reason={SESSION_ENDED_REASON}"
    if fresh_sign_in:
        location = f"{location}&{FRESH_SIGN_IN_QUERY}=1"
    return location


def page_from_htmx_current_url(current_url: str | None) -> str | None:
    """Return the console page the person is on, from ``HX-Current-URL``.

    htmx sends the browser's current URL with every request. For a part
    of a page that loads in the background, the request path is the
    fragment, not the page, so the login must come back to this URL
    instead. Only the path and query are kept, and only under ``/ui``;
    anything else gives ``None`` and the caller falls back to the
    request path.
    """
    if not current_url:
        return None
    parts = urlsplit(current_url.strip())
    path = parts.path
    if path != "/ui" and not path.startswith("/ui/"):
        return None
    return f"{path}?{parts.query}" if parts.query else path


def set_session_cookie(response: RedirectResponse, session_id: uuid.UUID) -> None:
    """Attach the ``__Host-meho_session`` cookie to *response* with the BFF flags.

    Centralised so every place the BFF sets the cookie (currently the
    callback handler; logout uses :func:`clear_session_cookie`) emits
    the exact same attributes. Drift between them is a security bug.
    """
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=str(session_id),
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
        # ``max_age`` is deliberately omitted -- the cookie is a
        # session cookie (no persistence across browser quits). The
        # server-side row's ``expires_at`` is the actual TTL; a
        # browser that hangs on to the cookie past expiry simply
        # finds the session unloadable on next request and gets
        # bounced to login.
    )


def clear_session_cookie(response: Response) -> None:
    """Erase the ``__Host-meho_session`` cookie via the same attribute set.

    Setting a cookie with the same name + ``Max-Age=0`` + ``Path=/``
    expires it immediately on the browser. The other attributes must
    match the original ``set_cookie`` call (``Secure``, ``HttpOnly``,
    ``SameSite=Strict``) -- some user agents are picky about
    attribute parity on overwrite, so matching them removes the
    ambiguity.

    Public (G0.25 #1694) because the ``session_expired`` exception
    handler in :mod:`meho_backplane.ui.auth.errors` drops the cookie
    on terminal refresh failure -- the dead session id has no further
    use client-side, and clearing it here keeps every cookie-erase in
    the codebase on this one attribute set. Accepts the base
    :class:`fastapi.Response` so both redirect and JSON shapes can be
    cleared.
    """
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )


def _build_end_session_url(
    end_session_endpoint: str,
    *,
    post_logout_redirect_uri: str,
    client_id: str,
) -> str:
    """Construct the Keycloak end-session URL.

    Keycloak's end-session endpoint accepts ``post_logout_redirect_uri``
    + ``client_id`` to skip the confirmation page and land the
    operator back on the BFF login URL. We deliberately do NOT send
    ``id_token_hint`` -- it carries the operator's identity and would
    require us to keep the ID token alongside the access/refresh
    tokens (the chassis-locked decision #11 keeps only access +
    refresh for refresh-rotation; the ID token has no further use
    after the initial verify, and storing it just to drive a clean
    logout is unwarranted).
    """
    query = urlencode(
        {
            "post_logout_redirect_uri": post_logout_redirect_uri,
            "client_id": client_id,
        }
    )
    separator = "&" if "?" in end_session_endpoint else "?"
    return f"{end_session_endpoint}{separator}{query}"


async def _handle_login(
    request: Request,
    return_to: Annotated[str | None, Query()] = None,
    reason: Annotated[str | None, Query()] = None,
    fresh_sign_in: Annotated[str | None, Query()] = None,
) -> Response:
    """Mint a PKCE authorization URL and 302 the browser to Keycloak.

    ``?return_to=<path>`` is the originally-requested path the
    operator was bounced from (the middleware writes it). Declared as
    a typed FastAPI ``Query`` parameter so the OpenAPI document
    reflects the real query-string contract; the value is validated
    via :func:`_safe_return_to` to block open-redirect abuse.

    ``?reason=session_ended`` is set when a session the browser still
    held has ended. Then the route answers with a small page: one plain
    line ("Your session ended. Please sign in again.") and a "Sign in"
    button that starts the normal login with the same ``return_to``.
    Any other ``reason`` value is ignored.

    ``?fresh_sign_in=1`` asks Keycloak for a new sign-in with
    credentials (``prompt=login`` and ``max_age=0``), also in a browser
    that Keycloak remembers. An approval in the console needs such a
    recent sign-in. Any other value is ignored.
    """
    log = structlog.get_logger(__name__)
    return_to = _safe_return_to(return_to)
    force_sign_in = fresh_sign_in == "1"
    if reason == SESSION_ENDED_REASON:
        page = get_templates().TemplateResponse(
            request,
            "auth/session_ended.html",
            {"sign_in_url": login_location(return_to)},
        )
        page.headers["cache-control"] = "no-store"
        return page
    try:
        url, state, browser_binding = await build_authorization_request(
            redirect_uri=compute_redirect_uri(),
            return_to=return_to,
            fresh_sign_in=force_sign_in,
        )
    except OAuthFlowConfigurationError:
        log.warning("ui_auth_oauth_not_configured", route="login")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=MISSING_CLIENT_SECRET_DETAIL,
        ) from None
    except httpx.HTTPError as exc:
        log.warning(
            "ui_auth_discovery_failed",
            route="login",
            error_class=type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="upstream_auth_provider_unreachable",
        ) from exc
    log.info("ui_auth_login_redirect", state=state, fresh_sign_in=force_sign_in)
    response = RedirectResponse(url=url, status_code=status.HTTP_302_FOUND)
    # Hand the initiating browser its login-binding cookie so the
    # callback can prove this same browser completes the flow (F10 #272).
    set_login_binding_cookie(response, state, browser_binding)
    return response


def _raise_idp_error(idp_error: str, idp_error_description: str | None) -> None:
    """Translate an IdP-emitted ``?error=...`` callback into a 400."""
    log = structlog.get_logger(__name__)
    log.warning(
        "ui_auth_callback_idp_error",
        idp_error=idp_error,
        idp_error_description=idp_error_description,
    )
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="authorization_failed",
    )


async def _exchange_or_translate(
    *,
    state: str | None,
    authorization_response: str,
    browser_binding: str | None,
) -> TokenExchangeResult:
    """Run the token exchange and map every error class to an HTTPException.

    Encapsulates the chain of authlib / verifier-store / browser-binding
    / network failures the callback can hit so the calling handler stays
    under the 100-line code-quality cap. The token-side log discipline
    (don't surface specific failure causes in the response body, only
    in structlog) lives here.

    *browser_binding* is the value the callback replayed from the
    login-binding cookie (F10, #272); a missing / mismatched value is
    raised as an :class:`OAuthFlowError` inside
    :func:`exchange_code_for_tokens` and collapses into the same
    recoverable 400 as an expired ``state`` below.
    """
    log = structlog.get_logger(__name__)
    try:
        return await exchange_code_for_tokens(
            redirect_uri=compute_redirect_uri(),
            authorization_response=authorization_response,
            state=state,
            browser_binding=browser_binding,
        )
    except OAuthFlowConfigurationError:
        log.warning("ui_auth_oauth_not_configured", route="callback")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=MISSING_CLIENT_SECRET_DETAIL,
        ) from None
    except (OAuthFlowError, MismatchingStateError, OAuthError) as exc:
        # State mismatch / verifier-store miss / expired verifier all
        # collapse to one 400. The specific cause goes to structlog
        # only -- telegraphing it in the body helps an attacker probe.
        # This class is *recoverable*: a fresh /ui/auth/login round-trip
        # succeeds. It carries a detail distinct from the IdP-declined
        # ``authorization_failed`` (:func:`_raise_idp_error`) so the
        # app-level handler can offer a one-click restart on HTML
        # navigations (G0.29 #2089) without collapsing the genuine
        # IdP error or the token-endpoint 502 into "start over".
        log.warning(
            "ui_auth_callback_rejected",
            error_class=type(exc).__name__,
            state=state,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=AUTHORIZATION_STATE_EXPIRED_DETAIL,
        ) from exc
    except (httpx.HTTPError, httpx2.HTTPError) as exc:
        log.warning(
            "ui_auth_token_endpoint_unreachable",
            error_class=type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="upstream_auth_provider_unreachable",
        ) from exc


async def _persist_session_from_tokens(
    tokens: TokenExchangeResult,
) -> tuple[uuid.UUID, str, uuid.UUID, bool]:
    """Validate the access token + write the encrypted session row.

    Returns ``(session_id, operator_sub, tenant_id, tenant_chosen)`` --
    the values the calling handler needs to log + redirect, without
    holding the plaintext tokens any longer than necessary.

    A person with several tenants (#5240) gets a session with
    ``tenant_chosen=False``: the web interface shows the tenant picker
    first. Until then the row holds the token's first tenant.
    """
    settings = get_settings()
    # Validate the access token through the chassis JWT chain so the
    # BFF inherits the same issuer / audience / sub / tenant_id /
    # tenant_role checks ``/api/*`` already enforces.
    operator = await verify_jwt_for_audience(
        f"Bearer {tokens.access_token}",
        expected_audience=settings.keycloak_audience,
        allow_unchosen=True,
    )
    # The person signs in at the web console in this moment.
    operator = operator.model_copy(update={"in_code_kind": "person"})
    lifetime = timedelta(seconds=max(tokens.expires_in - SESSION_TTL_MARGIN_SECONDS, 60))
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session, session.begin():
        # Same as the first /api call: a fresh install has no tenant row
        # yet, and the console header reads it on every page.
        await ensure_tenant(operator.tenant_id, session)
        decrypted = await create_session(
            session,
            operator_sub=operator.sub,
            tenant_id=operator.tenant_id,
            access_token=tokens.access_token,
            refresh_token=tokens.refresh_token,
            lifetime=lifetime,
            tenant_chosen=operator.tenant_chosen,
            can_switch_tenant=can_switch_tenant(operator),
            # The console's user menu shows this, never the sub.
            display_name=operator.name,
            # The menu's admin entries: a person with ``tenant_admin``, the
            # same check as the pages (``revalidation.is_menu_admin``).
            tenant_admin=(
                operator.effective_tenant_role is TenantRole.TENANT_ADMIN
                and is_human_principal(operator)
            ),
        )
    # The push messages decide who may approve from these facts.
    await refresh_at_sign_in(operator)
    return decrypted.id, operator.sub, operator.tenant_id, operator.tenant_chosen


async def _handle_callback(
    request: Request,
    code: Annotated[str | None, Query()] = None,
    state: Annotated[str | None, Query()] = None,
    error: Annotated[str | None, Query()] = None,
    error_description: Annotated[str | None, Query()] = None,
) -> Response:
    """Finish the OAuth round-trip, create the session, set the cookie.

    ``code``, ``state``, ``error``, and ``error_description`` are all
    declared as typed FastAPI ``Query`` parameters so the OpenAPI
    document reflects the real callback-URL contract. They are
    optional because the IdP only ever populates one of the
    ``code``/``state`` pair or the ``error``/``error_description``
    pair; absent values in the wrong combination collapse to a 400
    via :func:`_exchange_or_translate`. The full callback URL (which
    authlib re-parses for token exchange) still comes from
    ``request`` -- typed extraction is for OpenAPI fidelity, not a
    behaviour change.
    """
    log = structlog.get_logger(__name__)
    # ``code`` is consumed by ``str(request.url)`` below (authlib
    # re-parses the full URL); the typed extraction here exists purely
    # so the OpenAPI document lists the parameter.
    del code
    # The passkey touch of a console approve comes back to this address
    # too: it is the one return address the console client has in Keycloak
    # (#6215). The server-side flow of the ``state`` says which of the two
    # this is. A touch never makes or replaces a console session. This
    # request saves no decision either: it answers with a page that makes
    # the browser load the step that does.
    if state and await get_verifier_store().is_touch(state):
        from meho_backplane.ui.routes.approvals.touch_return import handle_touch_callback

        return await handle_touch_callback(request, state=state, idp_error=error)
    if error:
        _raise_idp_error(error, error_description)
    # The login-binding cookie the initiating browser holds for this
    # ``state`` (F10, #272). Absent when the browser hitting this
    # callback did not start the flow -- an attacker-induced callback in
    # a victim's browser -- in which case the binding check inside
    # ``exchange_code_for_tokens`` fails the flow closed before any
    # token exchange or session creation.
    browser_binding = request.cookies.get(login_binding_cookie_name(state)) if state else None
    # ``str(request.url)`` carries the full callback URL with query
    # string -- authlib's :meth:`fetch_token` parses ``code`` and
    # ``state`` out of it.
    tokens = await _exchange_or_translate(
        state=state,
        authorization_response=str(request.url),
        browser_binding=browser_binding,
    )
    session_id, operator_sub, tenant_id, tenant_chosen = await _persist_session_from_tokens(tokens)
    log.info(
        "ui_auth_session_created",
        operator_sub=operator_sub,
        tenant_id=str(tenant_id),
        tenant_chosen=tenant_chosen,
        return_to=tokens.return_to,
        session_ref=session_ref(session_id),
    )
    # A person with several tenants picks one first (#5240).
    location = (tokens.return_to or _DEFAULT_RETURN_TO) if tenant_chosen else TENANT_PICKER_PATH
    response = RedirectResponse(url=location, status_code=status.HTTP_302_FOUND)
    set_session_cookie(response, session_id)
    # Single-use: the binding is consumed, so clear its cookie now that
    # the flow has completed (F10, #272). ``state`` is non-None on any
    # path that reaches here (a None state raises inside the exchange).
    if state:
        clear_login_binding_cookie(response, state)
    return response


async def _revoke_session_if_present(cookie_value: str | None) -> None:
    """Revoke the session row identified by *cookie_value*.

    No-op when the cookie is absent or malformed; the calling handler
    still 302s the operator at Keycloak so a half-stuck client can
    recover.
    """
    if not cookie_value:
        return
    log = structlog.get_logger(__name__)
    try:
        cookie_id = uuid.UUID(cookie_value)
    except ValueError:
        log.info("ui_auth_logout_malformed_cookie")
        return
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session, session.begin():
        await revoke_session(session, cookie_id)
    log.info("ui_auth_session_revoked", session_ref=session_ref(cookie_id))


async def _resolve_end_session_target(settings_: Settings) -> str:
    """Build the post-logout redirect URL.

    Falls back to a local ``/ui/auth/login`` redirect when the
    discovery doc is unreachable or does not advertise
    ``end_session_endpoint`` -- the session is already revoked at
    that point, so the IdP-side logout is best-effort.
    """
    log = structlog.get_logger(__name__)
    try:
        endpoints = await resolve_oidc_endpoints()
    except httpx.HTTPError as exc:
        log.warning(
            "ui_auth_logout_discovery_failed",
            error_class=type(exc).__name__,
        )
        endpoints = None
    post_logout = f"{settings_.backplane_url.rstrip('/')}{LOGIN_PATH}"
    end_session_url = endpoints.end_session_endpoint if endpoints is not None else None
    client_id = settings_.ui_keycloak_client_id
    if end_session_url and client_id:
        return _build_end_session_url(
            end_session_url,
            post_logout_redirect_uri=post_logout,
            client_id=client_id,
        )
    return post_logout if post_logout != LOGIN_PATH else LOGIN_PATH


async def _handle_logout_page(request: Request) -> Response:
    """Show the "Sign out" page. Revokes nothing and clears no cookie.

    A ``GET`` can come from a link or an image on another site, so it
    must not end the session. The page's button sends the
    ``POST`` with the CSRF token; the page also sets the matching
    ``meho_csrf`` cookie, as every console page does. With no session
    cookie there is nothing to sign out: 302 to the login page.
    """
    # Imported here: ``meho_backplane.ui.csrf`` imports this package.
    from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, mint_csrf_token

    session_id = read_session_cookie(request.scope)
    if not session_id:
        return RedirectResponse(url=LOGIN_PATH, status_code=status.HTTP_302_FOUND)
    csrf_token = mint_csrf_token(session_id)
    page = get_templates().TemplateResponse(
        request,
        "auth/sign_out.html",
        {"csrf_token": csrf_token, "sign_out_url": _LOGOUT_PATH},
    )
    page.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=True,
        samesite="strict",
        path="/ui",
    )
    page.headers["cache-control"] = "no-store"
    return page


async def _handle_logout(request: Request) -> RedirectResponse:
    """Revoke the session row, clear the cookie, 303 to the end-session URL.

    Only ``POST``: the CSRF middleware has checked the token before this
    runs. Also clears the ``meho_csrf`` cookie: its token is bound to the
    session that just ended.
    """
    # Imported here: ``meho_backplane.ui.csrf`` imports this package.
    from meho_backplane.ui.csrf import CSRF_COOKIE_NAME

    await _revoke_session_if_present(read_session_cookie(request.scope))
    target = await _resolve_end_session_target(get_settings())
    response = RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)
    clear_session_cookie(response)
    response.delete_cookie(CSRF_COOKIE_NAME, path="/ui", secure=True, samesite="strict")
    return response


def build_router() -> APIRouter:
    """Construct the ``/ui/auth/*`` :class:`APIRouter`.

    A factory function (rather than a module-level constant) so T5
    (#866) can mount the router with whatever prefix the FastAPI app
    decides to expose it under. Each invocation produces a fresh
    router -- the routes themselves are pure handlers (defined at
    module level), so multiple routers attached to different apps
    under test do not share mutable state.
    """
    router = APIRouter(prefix="/ui/auth", tags=["ui-auth"])
    # ``response_class`` + ``status_code`` on each route declare the
    # real 302-redirect contract in the OpenAPI document so the CLI's
    # generated Go client at ``cli/internal/api/client.gen.go``
    # reflects the runtime behaviour. Without these, FastAPI defaults
    # the OpenAPI response to ``200 application/json`` -- correct for
    # the typical handler, wrong for a pure-redirect surface.
    router.add_api_route(
        "/login",
        _handle_login,
        methods=["GET"],
        name="ui_auth_login",
        response_class=RedirectResponse,
        status_code=status.HTTP_302_FOUND,
    )
    router.add_api_route(
        "/callback",
        _handle_callback,
        methods=["GET"],
        name="ui_auth_callback",
        response_class=RedirectResponse,
        status_code=status.HTTP_302_FOUND,
    )
    router.add_api_route(
        "/logout",
        _handle_logout_page,
        methods=["GET"],
        name="ui_auth_logout_page",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/logout",
        _handle_logout,
        methods=["POST"],
        name="ui_auth_logout",
        response_class=RedirectResponse,
        status_code=status.HTTP_303_SEE_OTHER,
    )
    # Imported here: that module imports helpers from this one (#6282).
    from meho_backplane.ui.auth.approval_sign_in_routes import add_approval_sign_in_routes

    add_approval_sign_in_routes(router)
    return router
