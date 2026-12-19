# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""OAuth 2.1 Authorization Code + PKCE client primitives for the BFF.

Initiative #337 (G10.0 Frontend chassis), Task #865 (T4). This module
hosts the OAuth-client plumbing the ``/ui/auth/*`` route handlers in
:mod:`meho_backplane.ui.auth.routes` call into:

* :func:`build_authorization_request` -- mints a per-login
  ``(state, code_verifier)`` pair, registers the verifier in the
  database-backed :class:`PKCEVerifierStore` (see
  :mod:`meho_backplane.ui.auth.verifier_store`) keyed on ``state``,
  and asks authlib's :class:`AsyncOAuth2Client` to build the Keycloak
  authorization URL (carries ``code_challenge`` +
  ``code_challenge_method=S256`` + ``resource=<backplane_url>/api`` per
  RFC 8707).
* :func:`exchange_code_for_tokens` -- callback-side hop. Pops the
  ``code_verifier`` from the store (one-time use; absence on a second
  callback request with the same ``state`` deliberately fails-closed),
  then exchanges ``authorization_code`` + ``code_verifier`` against
  Keycloak's token endpoint and returns the OAuth2-token dict.
* :func:`resolve_oidc_endpoints` -- discovery-doc fetch that the
  routes call at login + callback + logout time to obtain the
  ``authorization_endpoint`` / ``token_endpoint`` /
  ``end_session_endpoint`` URLs. Backed by a TTL'd in-process cache
  identical in shape to :mod:`meho_backplane.auth.jwt`'s JWKS cache.
* :func:`refresh_access_token` -- RFC 6749 § 6 refresh-token grant
  (G0.25 #1694). POSTs ``grant_type=refresh_token`` with the stored
  refresh token to the discovery-resolved token endpoint and returns
  the fresh token pair. Single attempt, no retry -- the caller
  (:mod:`meho_backplane.ui.auth.refresh`) maps every failure class to
  a fail-closed 401.

Library choice (per Task #865 acceptance + ADR 0004): authlib's
:class:`authlib.integrations.httpx_client.AsyncOAuth2Client`. authlib
is already a backplane dependency (chassis JWT verification chain in
:mod:`meho_backplane.auth.jwt`); its OAuth2 client primitive ships
PKCE, state, and the RFC 8707 ``resource`` parameter as kwargs to the
two methods above. We deliberately do **not** reach for
:mod:`authlib.integrations.starlette_client` -- that integration owns
its own session/cookie machinery, which the BFF cannot delegate
(decision #11 keeps tokens server-side in
:mod:`~meho_backplane.ui.auth.session_store`).

Why PKCE on a confidential client
---------------------------------

OAuth 2.1 mandates PKCE for *every* authorization-code flow, not only
public clients. The BCP rationale (RFC 9700 §2.1.1 /
draft-ietf-oauth-browser-based-apps §6.1) is that PKCE is the only
defence against authorization-code interception when an intermediate
hop on the redirect path is not under the relying-party's control.
``code_challenge_method=S256`` is the only method accepted; plain is
not negotiable.

Security discipline (#865 is auth)
----------------------------------

* The client secret resolved from
  :attr:`Settings.ui_keycloak_client_secret` never enters a log
  line, error body, or structlog context. The only seam that touches
  it is :func:`_build_oauth_client` (writes it onto the
  :class:`AsyncOAuth2Client` instance, which sends it as
  ``client_secret_basic`` on the token endpoint Authorization header).

* ``state`` is the CSRF guard on the callback. authlib's
  :meth:`fetch_token` re-checks ``state`` when called with the
  callback URL; this module's :func:`exchange_code_for_tokens`
  delegates that check.

* ``code_verifier`` is removed from the store as soon as the
  callback consumes it (single-use semantics). A second callback
  with the same ``state`` finds no verifier and is rejected.

* ``browser_binding`` is the login-CSRF defence (F10, #272). ``state``
  and a server-side verifier map do NOT by themselves tie the flow to
  the browser that started it: an attacker can start their own login,
  capture the resulting callback URL (which carries ``state``), and
  induce a victim to follow it -- completing the flow in the victim's
  browser and logging the victim into the attacker's account. To close
  that, :func:`build_authorization_request` mints a second random
  per-flow secret, stores it in the :class:`PendingFlow`, and returns it
  so the route sets it as a short-lived ``HttpOnly`` cookie on the
  initiating browser. :func:`exchange_code_for_tokens` requires the
  callback to replay that cookie value and rejects the flow when it is
  missing or does not match -- before the token exchange or any session
  creation. The binding value is deliberately independent of ``state``
  because ``state`` is on the URL the attacker controls; the binding
  lives only in the browser cookie (RFC 9700 §2.1: bind the flow to the
  initiating user-agent).

References
----------

* RFC 6749 §4.1 (Authorization Code grant):
  https://www.rfc-editor.org/rfc/rfc6749
* RFC 7636 (PKCE):
  https://www.rfc-editor.org/rfc/rfc7636
* RFC 8707 (Resource Indicators):
  https://www.rfc-editor.org/rfc/rfc8707
* RFC 9700 (OAuth Security BCP, Jan 2025):
  https://datatracker.ietf.org/doc/rfc9700/
* authlib AsyncOAuth2Client:
  https://docs.authlib.org/en/latest/client/httpx.html
"""

from __future__ import annotations

import asyncio
import hmac
import time
import uuid
from dataclasses import dataclass
from typing import Any, Final

import httpx
import structlog
from authlib.common.security import generate_token
from authlib.integrations.httpx_client import AsyncOAuth2Client

from meho_backplane.settings import Settings, get_settings
from meho_backplane.ui.auth.verifier_store import (
    AUTHORIZATION_FLOW_TTL_SECONDS,
    PendingFlow,
    PKCEVerifierStore,
    TouchFlow,
    get_verifier_store,
    reset_verifier_store_for_testing,
)

__all__ = [
    "AUTHORIZATION_FLOW_TTL_SECONDS",
    "MISSING_CLIENT_SECRET_DETAIL",
    "OAuthFlowConfigurationError",
    "OAuthFlowError",
    "OIDCEndpoints",
    "PKCEVerifierStore",
    "PreparedAuthorizationRequest",
    "TokenExchangeResult",
    "build_authorization_request",
    "clear_discovery_cache",
    "exchange_code_for_tokens",
    "get_verifier_store",
    "prepare_authorization_request",
    "refresh_access_token",
    "reset_verifier_store_for_testing",
    "resolve_oidc_endpoints",
]


#: HTTP timeout for the OIDC discovery hit. Mirrors
#: :mod:`meho_backplane.auth.jwt`'s ``_HTTP_TIMEOUT_SECONDS`` -- a hung
#: Keycloak should fail-closed quickly rather than starving request
#: capacity. The same value applies on the token-endpoint POST that
#: :class:`AsyncOAuth2Client` issues from :func:`exchange_code_for_tokens`.
_HTTP_TIMEOUT_SECONDS: float = 5.0

#: Detail token surfaced when :attr:`Settings.ui_keycloak_client_secret`
#: is unset and the flow would otherwise silently send an empty
#: ``client_secret`` on the token-endpoint POST (which Keycloak rejects
#: as ``invalid_client`` -- a confusing error if the operator does not
#: realise the secret was never rendered into the pod environment).
MISSING_CLIENT_SECRET_DETAIL: Final[str] = (
    "ui_oauth_not_configured: UI_KEYCLOAK_CLIENT_ID / "
    "UI_KEYCLOAK_CLIENT_SECRET are unset. Render the confidential "
    "client credentials from Vault per "
    "docs/cross-repo/keycloak-web-client.md before serving /ui/auth/*."
)


class OAuthFlowError(Exception):
    """Base class for BFF OAuth-flow failures.

    Catch this when a single error-response shape is acceptable;
    subclasses carry the specific intent.
    """


class OAuthFlowConfigurationError(OAuthFlowError):
    """The BFF OAuth client is not configured.

    Raised at the top of :func:`build_authorization_request` and
    :func:`exchange_code_for_tokens` when
    :attr:`Settings.ui_keycloak_client_id` or
    :attr:`Settings.ui_keycloak_client_secret` is empty. The route
    handler maps this into an operator-facing 503 with the
    :data:`MISSING_CLIENT_SECRET_DETAIL` remediation.
    """


@dataclass(frozen=True)
class OIDCEndpoints:
    """Subset of the OIDC discovery document the BFF consumes.

    Decoupled from :class:`Settings` because the discovery doc is the
    realm's contract on which URLs the BFF posts to -- the operator
    cannot override these without breaking the IdP round-trip. Resolved
    at runtime by :func:`resolve_oidc_endpoints` and cached on a TTL.
    """

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    end_session_endpoint: str | None


@dataclass(frozen=True)
class TokenExchangeResult:
    """Outcome of a successful authorization-code exchange.

    Frozen because callers stash the access + refresh tokens in the
    encrypted session row and pass nothing else along; mutability is
    a footgun (a downstream caller mutating the access token in-place
    would silently desynchronise from the ciphertext in storage).
    """

    access_token: str
    refresh_token: str
    expires_in: int
    return_to: str


# ---------------------------------------------------------------------------
# OIDC discovery
# ---------------------------------------------------------------------------


#: Module-level discovery cache. Mirrors the shape of
#: :mod:`meho_backplane.auth.jwt`'s JWKS cache so the two surfaces
#: stay grep-compatible. The TTL borrows
#: :attr:`Settings.keycloak_jwks_cache_ttl_seconds` -- one operator
#: knob governs "how often do we hit Keycloak's metadata".
_discovery_cache: OIDCEndpoints | None = None
_discovery_fetched_at: float = 0.0
_discovery_lock: asyncio.Lock = asyncio.Lock()


def clear_discovery_cache() -> None:
    """Invalidate the discovery cache. Test-only -- never call from production."""
    global _discovery_cache, _discovery_fetched_at
    _discovery_cache = None
    _discovery_fetched_at = 0.0


async def _fetch_discovery_doc(settings: Settings) -> OIDCEndpoints:
    """Fetch ``/.well-known/openid-configuration`` and project the BFF subset.

    Network failures (DNS, TLS, read timeout, non-2xx) propagate as
    :class:`httpx.HTTPError` -- the same error class
    :mod:`meho_backplane.auth.jwt` raises on its own discovery hit, so
    the operator-facing 502 mapping in the routes module is one shape.
    """
    discovery_url = f"{settings.keycloak_discovery_base}/.well-known/openid-configuration"
    async with httpx.AsyncClient(timeout=_HTTP_TIMEOUT_SECONDS) as client:
        response = await client.get(discovery_url)
        response.raise_for_status()
        doc: Any = response.json()
    if not isinstance(doc, dict):
        raise httpx.HTTPError(
            f"expected JSON object from {discovery_url}, got {type(doc).__name__}"
        )
    authz = doc.get("authorization_endpoint")
    token = doc.get("token_endpoint")
    if not isinstance(authz, str) or not authz:
        raise httpx.HTTPError(f"discovery doc at {discovery_url} missing 'authorization_endpoint'")
    if not isinstance(token, str) or not token:
        raise httpx.HTTPError(f"discovery doc at {discovery_url} missing 'token_endpoint'")
    raw_end_session = doc.get("end_session_endpoint")
    end_session = raw_end_session if isinstance(raw_end_session, str) and raw_end_session else None
    return OIDCEndpoints(
        issuer=str(settings.keycloak_issuer_url).rstrip("/"),
        authorization_endpoint=authz,
        token_endpoint=token,
        end_session_endpoint=end_session,
    )


async def resolve_oidc_endpoints() -> OIDCEndpoints:
    """Return the cached :class:`OIDCEndpoints`, fetching on cache miss.

    The cache TTL is the same one
    :attr:`Settings.keycloak_jwks_cache_ttl_seconds` governs -- the
    discovery doc and the JWKS doc rotate on similar cadences, and
    pinning both surfaces to one operator-tunable knob keeps the
    operational story uniform.
    """
    global _discovery_cache, _discovery_fetched_at
    settings = get_settings()
    ttl = settings.keycloak_jwks_cache_ttl_seconds
    if _discovery_cache is not None and (time.monotonic() - _discovery_fetched_at) < ttl:
        return _discovery_cache
    async with _discovery_lock:
        if _discovery_cache is not None and (time.monotonic() - _discovery_fetched_at) < ttl:
            return _discovery_cache
        endpoints = await _fetch_discovery_doc(settings)
        _discovery_cache = endpoints
        _discovery_fetched_at = time.monotonic()
        return endpoints


# ---------------------------------------------------------------------------
# Authorization request + token exchange
# ---------------------------------------------------------------------------


def _ensure_client_configured(settings: Settings) -> None:
    """Raise :class:`OAuthFlowConfigurationError` when OAuth knobs are unset.

    Defence-in-depth check: the route layer also surfaces an early
    503 with the same detail, but this guard makes the failure
    deterministic even when the route is reached by a path that
    bypasses the early check (a future seam, a test that mounts the
    APIRouter directly without lifespan startup, etc.).
    """
    if (
        not settings.ui_keycloak_client_id
        or not settings.ui_keycloak_client_secret.get_secret_value()
    ):
        raise OAuthFlowConfigurationError(MISSING_CLIENT_SECRET_DETAIL)


def _build_oauth_client(
    settings: Settings,
    *,
    redirect_uri: str | None = None,
    client_id: str | None = None,
) -> AsyncOAuth2Client:
    """Construct a fresh :class:`AsyncOAuth2Client` bound to the BFF client.

    A new instance per call: authlib's client carries per-flow state
    on the instance, so reusing one across concurrent flows would
    cross-contaminate. Construction is cheap.

    ``redirect_uri`` is required for the authorization-code legs
    (Keycloak exact-matches it at the authorization endpoint and
    cross-checks it at the token endpoint) and irrelevant for the
    refresh-token grant -- RFC 6749 § 6 does not carry the parameter,
    and authlib omits it from the ``grant_type=refresh_token`` form
    body, so :func:`refresh_access_token` constructs the client
    without one.

    ``scope='openid profile email'`` is the standard OIDC set that
    yields ``sub`` / ``name`` / ``email`` / tenant claims on the
    access token.

    ``code_challenge_method='S256'`` is the only acceptable method;
    OAuth 2.1 forbids plain.

    The token-endpoint auth method defaults to
    ``client_secret_basic`` (the authlib default when a secret is
    supplied) -- carries the credentials in the ``Authorization``
    header. Keycloak accepts both this and ``client_secret_post``.

    ``client_id`` names another client with the same secret: the
    console's approval sign-in client (#6282). Default: ``meho-web``.
    """
    return AsyncOAuth2Client(
        client_id=client_id or settings.ui_keycloak_client_id,
        client_secret=settings.ui_keycloak_client_secret.get_secret_value(),
        redirect_uri=redirect_uri,
        scope="openid profile email",
        code_challenge_method="S256",
        timeout=_HTTP_TIMEOUT_SECONDS,
    )


def _resource_indicator(settings: Settings) -> str:
    """Derive the RFC 8707 ``resource`` parameter from ``Settings.backplane_url``.

    Per work-item #2 on Initiative #337, the BFF requests a token
    bound to ``<backplane_url>/api`` -- the chassis API surface,
    distinct from the MCP-bound resource URI
    (:attr:`Settings.mcp_resource_uri`). Treating the two as separate
    audiences keeps an MCP-bound token from being accepted on a
    ``/api/v1/*`` request and vice versa.

    Fails closed when :attr:`Settings.backplane_url` is empty: an
    empty ``resource=`` is forwarded by authlib verbatim and Keycloak
    silently ignores it, so the audience binding the chassis depends
    on would just not exist with no operator-visible signal. Raising
    here surfaces an operator-facing 503 via the route handlers'
    existing :class:`OAuthFlowConfigurationError` catch instead.
    """
    base = settings.backplane_url.rstrip("/")
    if not base:
        raise OAuthFlowConfigurationError(
            "backplane_url_unset_cannot_derive_resource_indicator",
        )
    return f"{base}/api"


@dataclass(frozen=True)
class PreparedAuthorizationRequest:
    """A redirect to the IdP that is ready, with its pending flow not stored yet.

    :func:`prepare_authorization_request` makes it. :meth:`register` stores
    the pending flow in :class:`PKCEVerifierStore`. A caller that may still
    refuse the redirect calls :meth:`register` only when it sends the
    browser to *url*: a refused redirect then takes no place in the store.
    """

    url: str
    state: str
    browser_binding: str
    code_verifier: str
    return_to: str
    session_id: uuid.UUID | None = None
    touch: TouchFlow | None = None

    async def register(self) -> None:
        """Store the pending flow under :attr:`state`, for the callback."""
        await get_verifier_store().put(
            self.state,
            code_verifier=self.code_verifier,
            return_to=self.return_to,
            browser_binding=self.browser_binding,
            session_id=self.session_id,
            touch=self.touch,
        )


async def build_authorization_request(
    *,
    redirect_uri: str,
    return_to: str,
    fresh_sign_in: bool = False,
    client_id: str | None = None,
    acr_values: str | None = None,
    session_id: uuid.UUID | None = None,
    nonce: str | None = None,
    touch: TouchFlow | None = None,
) -> tuple[str, str, str]:
    """Mint a PKCE-protected authorization URL and register the verifier.

    :func:`prepare_authorization_request` and then
    :meth:`PreparedAuthorizationRequest.register`, in one call. The
    parameters and the errors are those of the first.

    Returns ``(authorization_url, state, browser_binding)``.
    """
    prepared = await prepare_authorization_request(
        redirect_uri=redirect_uri,
        return_to=return_to,
        fresh_sign_in=fresh_sign_in,
        client_id=client_id,
        acr_values=acr_values,
        session_id=session_id,
        nonce=nonce,
        touch=touch,
    )
    await prepared.register()
    return prepared.url, prepared.state, prepared.browser_binding


async def prepare_authorization_request(
    *,
    redirect_uri: str,
    return_to: str,
    fresh_sign_in: bool = False,
    client_id: str | None = None,
    acr_values: str | None = None,
    session_id: uuid.UUID | None = None,
    nonce: str | None = None,
    touch: TouchFlow | None = None,
) -> PreparedAuthorizationRequest:
    """Mint a PKCE-protected authorization URL; store nothing yet.

    The route handler 302s the browser at the ``url`` of the answer, sets
    its ``browser_binding`` as a short-lived ``HttpOnly`` cookie on the
    initiating browser (the login-CSRF defence, F10 #272), and stores
    nothing else client-side -- the verifier, the *browser_binding*, and
    the originally-requested *return_to* URL all live in
    :class:`PKCEVerifierStore`, keyed on the ``state`` of the answer, once
    :meth:`PreparedAuthorizationRequest.register` ran.

    Parameters
    ----------
    redirect_uri
        Absolute URL the IdP redirects back to on completion. Must
        exactly match the redirect URI registered on the ``meho-web``
        Keycloak client (Keycloak enforces exact-match on the
        callback per OAuth 2.1).
    return_to
        The path the operator was trying to reach when the middleware
        redirected them to login. Stored alongside the verifier so
        the callback handler can finish the round-trip cleanly.
    fresh_sign_in
        Ask Keycloak for a new sign-in with credentials: the URL carries
        ``prompt=login`` and ``max_age=0`` (OIDC Core 1.0 section
        3.1.2.1). Keycloak then ignores its SSO cookie, also in a
        remembered browser, and the new token's ``auth_time`` is now.
        The approvals console uses this when the person's sign-in is too
        old to approve.
    client_id
        Another client with the same secret; the console's approval
        sign-in passes its own approval client (#6282). Default
        ``meho-web``.
    acr_values
        The ``acr_values`` to ask for, such as ``meho-approve``.
    session_id
        The console session an approval sign-in belongs to; kept with
        the pending flow for the callback.
    nonce
        The OpenID Connect ``nonce`` of the request (OIDC Core 1.0
        section 3.1.2.1). Keycloak signs it into the ID token. The
        passkey touch of an approval sends the binding hash of its
        challenge here (#6215).
    touch
        Marks the flow as the passkey touch of a console approve and
        names its challenge; kept with the pending flow for the callback.

    Raises
    ------
    OAuthFlowConfigurationError
        :attr:`Settings.ui_keycloak_client_id` /
        :attr:`Settings.ui_keycloak_client_secret` are unset.
    """
    settings = get_settings()
    _ensure_client_configured(settings)
    endpoints = await resolve_oidc_endpoints()
    # PKCE verifier: authlib's :func:`generate_token` is an RFC-7636-
    # compliant URL-safe random string. Length 48 yields ~64 chars of
    # base64 -- comfortably above the spec's 43-128 char floor.
    code_verifier = generate_token(48)
    # Browser-binding secret (F10, #272): an independent random token
    # the route hands to the initiating browser via cookie. Kept
    # separate from ``state`` because ``state`` rides the callback URL
    # an attacker can replay; the binding value must live only in the
    # browser to tie the flow to the user-agent that started it.
    browser_binding = generate_token(48)
    resource = _resource_indicator(settings)
    extra: dict[str, str] = {"prompt": "login", "max_age": "0"} if fresh_sign_in else {}
    if acr_values:
        extra["acr_values"] = acr_values
    if nonce:
        extra["nonce"] = nonce
    async with _build_oauth_client(
        settings, redirect_uri=redirect_uri, client_id=client_id
    ) as client:
        url, state = client.create_authorization_url(
            endpoints.authorization_endpoint,
            code_verifier=code_verifier,
            resource=resource,
            **extra,
        )
    return PreparedAuthorizationRequest(
        url=url,
        state=state,
        browser_binding=browser_binding,
        code_verifier=code_verifier,
        return_to=return_to,
        session_id=session_id,
        touch=touch,
    )


async def _post_to_token_endpoint(
    settings: Settings,
    endpoints: OIDCEndpoints,
    *,
    redirect_uri: str,
    authorization_response: str,
    state: str,
    pending: PendingFlow,
    client_id: str | None = None,
) -> dict[str, Any]:
    """Make the token-endpoint POST and return the raw token dict.

    Extracted from :func:`exchange_code_for_tokens` to keep the public
    entry-point under the 100-line code-quality cap. Encapsulates the
    one authlib seam that actually issues the HTTP call. *client_id* as in
    :func:`_build_oauth_client`.
    """
    async with _build_oauth_client(
        settings, redirect_uri=redirect_uri, client_id=client_id
    ) as client:
        # ``state`` is passed explicitly so authlib enforces the
        # CSRF cross-check against the response, not just the stored
        # client.state attribute. Mismatch raises authlib's own
        # ``MismatchingStateError``.
        token: Any = await client.fetch_token(
            endpoints.token_endpoint,
            authorization_response=authorization_response,
            code_verifier=pending.code_verifier,
            state=state,
            resource=_resource_indicator(settings),
        )
    if not isinstance(token, dict):
        raise OAuthFlowError("token_response_unexpected_shape")
    return token


def _project_token_response(token: dict[str, Any], return_to: str) -> TokenExchangeResult:
    """Validate the token-endpoint response and project it into the dataclass.

    Token endpoints are not infallible -- a Keycloak with
    offline_access disabled may omit ``refresh_token``, an upstream
    proxy may strip ``expires_in``. Each surface is mapped to a
    structured error so the route handler can render a stable
    operator-facing shape.

    Raises
    ------
    OAuthFlowError
        Token response missing ``access_token`` or ``refresh_token``.
        Missing ``expires_in`` is non-fatal -- defaults to 3600.
    """
    access = token.get("access_token")
    refresh = token.get("refresh_token")
    expires_in = token.get("expires_in")
    if not isinstance(access, str) or not access:
        raise OAuthFlowError("token_response_missing_access_token")
    if not isinstance(refresh, str) or not refresh:
        # Keycloak with offline_access disabled may omit refresh_token.
        # The BFF deliberately rejects that shape -- without a refresh
        # token the session cannot survive access-token expiry.
        raise OAuthFlowError("token_response_missing_refresh_token")
    # ``expires_in`` is an RFC 6749 §4.2.2 OPTIONAL field; default to
    # one hour when absent so the session lifetime calculation still
    # produces a sensible value.
    if not isinstance(expires_in, int) or expires_in <= 0:
        expires_in = 3600
    return TokenExchangeResult(
        access_token=access,
        refresh_token=refresh,
        expires_in=expires_in,
        return_to=return_to,
    )


def _verify_browser_binding(pending: PendingFlow, browser_binding: str | None) -> None:
    """Reject the flow when the callback's browser cookie does not match.

    The login-CSRF defence (F10, #272). *browser_binding* is the value
    the initiating browser replayed from its short-lived cookie; a
    genuine completion carries the same secret
    :func:`build_authorization_request` stashed in *pending*. A missing
    cookie (an attacker-induced callback in a browser that never started
    the flow) or a mismatched one fails closed here -- **before** the
    token-endpoint POST and any session creation. The comparison is
    constant-time (:func:`hmac.compare_digest`) so a timing side channel
    cannot recover the stored value.

    The ``isascii`` guard keeps a hostile cookie carrying non-ASCII
    bytes from raising ``TypeError`` inside ``compare_digest`` (which
    refuses non-ASCII ``str`` operands) -- such a value can never equal
    the stored token (an ASCII :func:`generate_token` output), so it is
    treated as a mismatch and fails closed rather than 500ing.
    """
    if (
        browser_binding is None
        or not browser_binding.isascii()
        or not hmac.compare_digest(browser_binding, pending.browser_binding)
    ):
        raise OAuthFlowError("browser_binding_mismatch")


async def exchange_code_for_tokens(
    *,
    redirect_uri: str,
    authorization_response: str,
    state: str | None,
    browser_binding: str | None,
) -> TokenExchangeResult:
    """Exchange the callback's ``code`` + stored ``code_verifier`` for tokens.

    Parameters
    ----------
    redirect_uri
        Same value passed to :func:`build_authorization_request`. The
        token endpoint cross-checks this against the redirect URI
        registered on the ``meho-web`` client.
    authorization_response
        Full callback URL including query string. authlib parses
        ``code``, ``state``, and any ``error`` query parameter out of
        this value.
    state
        Optional explicit ``state`` value. When passed, authlib
        cross-checks the response's ``state`` against this value and
        raises :class:`MismatchingStateError` on mismatch -- the
        belt-and-braces CSRF guard.
    browser_binding
        The value the initiating browser replayed from its short-lived
        login-binding cookie (F10, #272). ``None`` when the callback
        carried no such cookie. Cross-checked against the secret stashed
        at login; a missing or mismatched value fails the flow closed
        before the token exchange, defeating login CSRF.

    Returns
    -------
    TokenExchangeResult
        Access + refresh tokens, expiry (seconds), and the
        ``return_to`` URL the original login flow stashed.

    Raises
    ------
    OAuthFlowConfigurationError
        Client knobs are unset.
    OAuthFlowError
        ``state`` is unknown / expired, the browser binding is missing
        or mismatched, or the response is malformed.
    httpx.HTTPError
        Discovery resolution failed before the token exchange.
    httpx2.HTTPError
        Network failure on Authlib's token-endpoint POST.
    """
    settings = get_settings()
    _ensure_client_configured(settings)
    endpoints = await resolve_oidc_endpoints()
    if state is None:
        # No state means we cannot recover the verifier even if the
        # IdP echoed code+state back. Fail-closed.
        raise OAuthFlowError("missing_state")
    pending = await get_verifier_store().pop(state)
    if pending is None:
        raise OAuthFlowError("unknown_or_expired_state")
    # Reject a callback the initiating browser did not start BEFORE the
    # token POST / session creation (login-CSRF defence, F10 #272).
    _verify_browser_binding(pending, browser_binding)
    token = await _post_to_token_endpoint(
        settings,
        endpoints,
        redirect_uri=redirect_uri,
        authorization_response=authorization_response,
        state=state,
        pending=pending,
    )
    result = _project_token_response(token, pending.return_to)
    log = structlog.get_logger(__name__)
    # Deliberately log NO token material -- only structural facts about
    # the exchange. The state is the per-flow CSRF token, not a
    # credential; safe to surface for correlation.
    log.info(
        "ui_auth_token_exchange_succeeded",
        state=state,
        expires_in=result.expires_in,
    )
    return result


async def refresh_access_token(*, refresh_token: str) -> TokenExchangeResult:
    """Exchange *refresh_token* for a fresh token pair (RFC 6749 § 6).

    The silent-refresh leg of the BFF session lifecycle (G0.25 #1694):
    one ``grant_type=refresh_token`` POST to the discovery-resolved
    token endpoint via authlib's ``AsyncOAuth2Client.refresh_token``,
    carrying the confidential-client credentials exactly like the
    code-exchange leg and inheriting its 5 s
    :data:`_HTTP_TIMEOUT_SECONDS`. **Single attempt, no retry** -- the
    caller (:mod:`meho_backplane.ui.auth.refresh`) maps each failure
    class (:class:`OAuthFlowConfigurationError` /
    :class:`OAuthFlowError` / authlib ``OAuthError`` /
    :class:`httpx.HTTPError` for discovery or :class:`httpx2.HTTPError`
    for Authlib's token grant, all propagated raw from here) to a
    structured reason and fails the request closed.

    The returned :class:`TokenExchangeResult` reuses the callback-leg
    shape with ``return_to=""`` -- a refresh has no post-auth redirect
    target. When Keycloak is configured without refresh-token rotation
    it may echo the presented refresh token back (authlib backfills the
    presented value when the response omits the field, per RFC 6749
    § 6's "the old refresh token stays valid" branch); rotating the
    row to the same plaintext preserves the one-time-use bookkeeping
    without special-casing.
    """
    settings = get_settings()
    _ensure_client_configured(settings)
    endpoints = await resolve_oidc_endpoints()
    async with _build_oauth_client(settings) as client:
        token: Any = await client.refresh_token(
            endpoints.token_endpoint,
            refresh_token=refresh_token,
        )
    if not isinstance(token, dict):
        raise OAuthFlowError("token_response_unexpected_shape")
    # No log line here -- success/failure events with session context
    # (session_id, expires_at deltas, time cost) are owned by the
    # session-level caller. This module never sees a session id and
    # must never log token material.
    return _project_token_response(dict(token), "")
