# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the BFF OAuth + PKCE login flow (Task #865).

Exercises every acceptance criterion on issue #865:

* ``/ui/auth/login`` builds an authorization URL with
  ``code_challenge`` + ``code_challenge_method=S256`` +
  ``resource=<backplane_url>/api`` and 302s the browser to Keycloak.
* ``/ui/auth/callback`` exchanges code + verifier (respx-mocked token
  endpoint) for tokens, validates the access token through the
  chassis JWT chain, creates a ``web_session`` row, and sets the
  ``meho_session`` cookie with ``HttpOnly`` + ``Secure`` +
  ``SameSite=Strict`` + ``Path=/``.
* ``/ui/auth/logout`` revokes the session, clears the cookie, and
  302s to Keycloak's end-session endpoint.
* :class:`UISessionMiddleware`: ``/ui/*`` with no/expired session →
  302 to login; with a valid session → operator loaded.
* PKCE verifier store: server-side, one-shot, expires past the TTL.
* CSRF: ``state`` round-trip cross-check; replay of a consumed
  ``state`` rejected.
* Open-redirect: a crafted ``?return_to=`` value is sanitised.

The autouse fixtures in :mod:`backend.tests.conftest`
(``_default_database_url`` + ``_schema_template_db``) provide a fresh
file-backed SQLite DB migrated to head before every test, so the
``web_session`` table is present without any per-test
``alembic upgrade head`` replay (per PR #898's per-worker template
pattern).
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import httpx2
import pytest
import respx
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from starlette.exceptions import HTTPException as StarletteHTTPException
from structlog.testing import capture_logs

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import Tenant, WebSession
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import (
    SESSION_COOKIE_NAME,
    UISessionMiddleware,
    build_router,
)
from meho_backplane.ui.auth import flow as oauth_flow
from meho_backplane.ui.auth.errors import ui_session_expired_exception_handler
from meho_backplane.ui.auth.flow import (
    AUTHORIZATION_FLOW_TTL_SECONDS,
    PKCEVerifierStore,
    build_authorization_request,
    clear_discovery_cache,
    exchange_code_for_tokens,
    get_verifier_store,
    reset_verifier_store_for_testing,
)
from meho_backplane.ui.auth.middleware import require_ui_session
from meho_backplane.ui.auth.revalidation import (
    _last_validated,
    reset_read_revalidation_cache_for_testing,
)
from meho_backplane.ui.auth.routes import (
    AUTHORIZATION_STATE_EXPIRED_DETAIL,
    LOGIN_BINDING_COOKIE_PREFIX,
    login_binding_cookie_name,
    login_location,
)
from meho_backplane.ui.auth.session_ref import session_ref
from meho_backplane.ui.auth.session_store import (
    create_session,
    load_session,
    reset_fernet_cache_for_testing,
)
from meho_backplane.ui.auth.verifier_store import PendingFlow
from tests.conftest import (
    DEFAULT_AUDIENCE,
    DEFAULT_ISSUER,
    DEFAULT_TENANT_ID,
    make_rsa_keypair,
    mint_token,
    public_jwks,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


_BACKPLANE_URL = "https://meho.test"
_REDIRECT_URI = f"{_BACKPLANE_URL}/ui/auth/callback"
_AUTHORIZATION_ENDPOINT = f"{DEFAULT_ISSUER}/protocol/openid-connect/auth"
_TOKEN_ENDPOINT = f"{DEFAULT_ISSUER}/protocol/openid-connect/token"
_END_SESSION_ENDPOINT = f"{DEFAULT_ISSUER}/protocol/openid-connect/logout"


def _patch_oauth_token_transport(
    monkeypatch: pytest.MonkeyPatch,
    response: httpx2.Response | Exception,
) -> list[httpx2.Request]:
    """Inject an ``httpx2`` token-endpoint double into Authlib 1.8 clients.

    Authlib 1.8 moved its async OAuth client from ``httpx`` to ``httpx2``.
    ``respx`` deliberately intercepts only ``httpx``, so the prior token-route
    mocks no longer see the callback or refresh request and CI tries DNS for
    ``keycloak.test``. Discovery/JWKS retain their existing ``httpx`` + respx
    coverage; this helper covers only Authlib's separate token transport.
    """
    calls: list[httpx2.Request] = []

    async def _handle(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        assert request.method == "POST"
        assert str(request.url) == _TOKEN_ENDPOINT
        if isinstance(response, Exception):
            raise response
        return response

    class _TestOAuth2Client(oauth_flow.AsyncOAuth2Client):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            kwargs["transport"] = httpx2.MockTransport(_handle)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(oauth_flow, "AsyncOAuth2Client", _TestOAuth2Client)
    return calls


@pytest.fixture(autouse=True)
def _bff_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin chassis + BFF env vars for every test.

    The chassis-wide :class:`Settings` requires ``KEYCLOAK_ISSUER_URL``
    / ``KEYCLOAK_AUDIENCE`` / ``VAULT_ADDR``; the BFF additionally
    needs the operator-console encryption key + the confidential
    client id/secret. Every test inherits the same baseline so
    individual cases only override the knob under test.
    """
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", DEFAULT_ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", DEFAULT_AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", _BACKPLANE_URL)
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "test-client-secret")
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()
    reset_read_revalidation_cache_for_testing()
    yield
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()
    reset_read_revalidation_cache_for_testing()


def _stored_flow(location: str) -> PendingFlow:
    """The pending flow the login redirect to *location* stored, left in the store."""
    state = parse_qs(urlparse(location).query)["state"][0]
    flow = asyncio.run(get_verifier_store()._read(state))
    assert flow is not None
    return flow


def _mock_oidc_metadata(
    mock_router: respx.MockRouter,
    *,
    include_end_session: bool = True,
    jwks: dict[str, Any] | None = None,
) -> None:
    """Stub the discovery + JWKS endpoints with the BFF-relevant URLs.

    Replaces the chassis ``mock_discovery_and_jwks`` helper for the BFF
    suite -- the chassis helper writes a discovery doc with only
    ``issuer`` + ``jwks_uri``, but the BFF flow also reads
    ``authorization_endpoint`` / ``token_endpoint`` /
    ``end_session_endpoint`` from the same document. Registering the
    chassis helper alongside this one collides on the URL and the
    second mock wins -- yielding a discovery doc without the BFF
    fields. This helper writes one merged document and registers the
    JWKS endpoint when ``jwks`` is provided (the callback path needs
    it; the login path does not).
    """
    metadata: dict[str, Any] = {
        "issuer": DEFAULT_ISSUER,
        "authorization_endpoint": _AUTHORIZATION_ENDPOINT,
        "token_endpoint": _TOKEN_ENDPOINT,
        "jwks_uri": f"{DEFAULT_ISSUER}/protocol/openid-connect/certs",
    }
    if include_end_session:
        metadata["end_session_endpoint"] = _END_SESSION_ENDPOINT
    mock_router.get(f"{DEFAULT_ISSUER}/.well-known/openid-configuration").mock(
        return_value=httpx.Response(200, json=metadata),
    )
    if jwks is not None:
        mock_router.get(metadata["jwks_uri"]).mock(
            return_value=httpx.Response(200, json=jwks),
        )


def _build_app(*, include_dummy_ui_route: bool = True) -> FastAPI:
    """Construct a minimal FastAPI app with the BFF wired in.

    The BFF router lives at ``/ui/auth/*``; ``include_dummy_ui_route``
    optionally registers a ``GET /ui/sentinel`` route the middleware
    redirect tests exercise.
    """
    app = FastAPI()
    app.add_middleware(UISessionMiddleware)
    # Register the app-level HTTPException handler exactly as
    # meho_backplane.main does, so the callback's recoverable-state
    # HTML-redirect affordance (G0.29 #2089) is exercised under test
    # rather than only in the wired-up production app.
    app.add_exception_handler(StarletteHTTPException, ui_session_expired_exception_handler)
    app.include_router(build_router())
    if include_dummy_ui_route:

        @app.get("/ui/sentinel")
        async def sentinel() -> dict[str, str]:
            # Reachable only when the session middleware finds a
            # valid session and lets the request through.
            return {"ok": "true"}

    return app


def _https_client(app: FastAPI | None = None) -> TestClient:
    """A ``TestClient`` over HTTPS so ``Secure`` cookies survive the round-trip.

    The BFF cookies -- the ``meho_session`` cookie and the F10 (#272)
    login-binding cookie -- are ``Secure``, and the default
    ``http://testserver`` transport silently drops ``Secure`` cookies (a
    production deploy is HTTPS-only). Any login->callback flow that must
    replay the login-binding cookie the login response set uses this
    client instead of a plain ``TestClient``.
    """
    return TestClient(
        app if app is not None else _build_app(),
        base_url="https://testserver",
        follow_redirects=False,
    )


# ---------------------------------------------------------------------------
# /ui/auth/login -- builds the PKCE authorization URL (AC 1)
# ---------------------------------------------------------------------------


def test_login_redirects_to_keycloak_with_pkce_and_resource() -> None:
    """AC 1: ``/ui/auth/login`` 302s to Keycloak with S256 PKCE + resource."""
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/auth/login")
    assert response.status_code == 302
    location = response.headers["location"]
    parsed = urlparse(location)
    # Bound to Keycloak's auth endpoint.
    assert location.startswith(_AUTHORIZATION_ENDPOINT)
    params = parse_qs(parsed.query)
    # OAuth 2.1 + PKCE + RFC 8707 contract on the URL.
    assert params["response_type"] == ["code"]
    assert params["client_id"] == ["meho-web"]
    assert params["redirect_uri"] == [_REDIRECT_URI]
    assert params["code_challenge_method"] == ["S256"]
    assert "code_challenge" in params
    # The challenge value is the S256 of the verifier; here we only
    # check it is non-empty and base64url-ish (authlib generates the
    # value, so cryptographic strength is its responsibility).
    assert len(params["code_challenge"][0]) >= 16
    assert "state" in params
    assert len(params["state"][0]) >= 16
    # RFC 8707 resource indicator -- the BFF binds tokens to the
    # backplane API.
    assert params["resource"] == [f"{_BACKPLANE_URL}/api"]


def test_login_fresh_sign_in_asks_keycloak_for_the_credentials_again() -> None:
    """``?fresh_sign_in=1`` adds ``prompt=login`` and ``max_age=0``; a plain login sends neither.

    Keycloak then ignores its SSO cookie, also in a remembered browser, so
    the new token's ``auth_time`` is now. The approvals console sends a
    person here when their sign-in is too old to approve.
    """
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        fresh = client.get(login_location("/ui/approvals", fresh_sign_in=True))
        plain = client.get("/ui/auth/login?return_to=%2Fui%2Fapprovals")
        other_value = client.get("/ui/auth/login?fresh_sign_in=yes")
    assert fresh.status_code == 302
    fresh_params = parse_qs(urlparse(fresh.headers["location"]).query)
    assert fresh_params["prompt"] == ["login"]
    assert fresh_params["max_age"] == ["0"]
    assert fresh_params["client_id"] == ["meho-web"]
    for response in (plain, other_value):
        assert response.status_code == 302
        params = parse_qs(urlparse(response.headers["location"]).query)
        assert "prompt" not in params
        assert "max_age" not in params
    # The flag is kept out of the stored return path.
    assert asyncio.run(get_verifier_store().size()) == 3
    assert [
        _stored_flow(response.headers["location"]).return_to
        for response in (fresh, plain, other_value)
    ] == ["/ui/approvals", "/ui/approvals", "/ui/"]


def test_login_persists_verifier_in_server_side_store_not_cookie() -> None:
    """The PKCE verifier MUST NOT live in the client cookie.

    Defends decision #11's "tokens stay server-side" contract: a
    verifier in a cookie would defeat the property PKCE protects. Login
    does set the F10 (#272) login-binding cookie, but that carries a
    *separate* opaque per-flow secret -- never the ``code_verifier`` --
    so the PKCE property is intact.
    """
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/auth/login")
    # The store has exactly one pending flow now.
    assert asyncio.run(get_verifier_store().size()) == 1
    pending = _stored_flow(response.headers["location"])
    # The only cookie the login redirect sets is the login-binding
    # cookie, and it does NOT carry the session cookie or the PKCE
    # verifier -- both stay server-side.
    raw_set_cookie = response.headers["set-cookie"]
    assert LOGIN_BINDING_COOKIE_PREFIX in raw_set_cookie
    assert SESSION_COOKIE_NAME not in response.cookies
    assert pending.code_verifier not in raw_set_cookie
    # The binding cookie's value is the per-flow secret stored server
    # side -- it is what the callback cross-checks, not the verifier.
    assert pending.browser_binding in raw_set_cookie


def test_login_503s_when_client_secret_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    """AC: unset ``UI_KEYCLOAK_CLIENT_SECRET`` surfaces an actionable 503."""
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "")
    get_settings.cache_clear()
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/auth/login")
    assert response.status_code == 503
    body = response.json()
    assert "UI_KEYCLOAK_CLIENT_SECRET" in body["detail"]
    assert "keycloak-web-client.md" in body["detail"]


def test_login_502s_when_discovery_endpoint_unreachable() -> None:
    """A network failure on the discovery hit surfaces as 502, not 500."""
    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.get(f"{DEFAULT_ISSUER}/.well-known/openid-configuration").mock(
            side_effect=httpx.ConnectError("simulated")
        )
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/auth/login")
    assert response.status_code == 502
    assert response.json()["detail"] == "upstream_auth_provider_unreachable"


# ---------------------------------------------------------------------------
# return_to validation (open-redirect guard)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected_return_to"),
    [
        ("/ui/dashboard", "/ui/dashboard"),
        ("/ui/", "/ui/"),
        ("", "/ui/"),
        ("//evil.example.com/path", "/ui/"),
        ("https://evil.example.com/path", "/ui/"),
        ("/api/secret", "/ui/"),
        ("/etc/passwd", "/ui/"),
    ],
)
def test_login_sanitises_return_to_against_open_redirect(
    raw: str,
    expected_return_to: str,
) -> None:
    """An operator-supplied ``return_to`` outside ``/ui/`` falls back to ``/ui/``.

    The login route stashes ``return_to`` in the PKCE verifier store;
    the callback reads it back and 302s there on success. A crafted
    value (absolute URL, ``//host``, path outside ``/ui/``) must be
    rejected so the callback never bounces the operator off-host.
    """
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        if raw:
            response = client.get(f"/ui/auth/login?return_to={raw}")
        else:
            response = client.get("/ui/auth/login")
    # Pop the registered flow -- the stored ``return_to`` is what
    # the callback would honour. Inspecting it confirms the sanitiser
    # ran before the value reached storage.
    # There's exactly one flow; the state value is whatever authlib
    # generated, on the redirect to Keycloak.
    assert asyncio.run(get_verifier_store().size()) == 1
    pending = _stored_flow(response.headers["location"])
    assert pending.return_to == expected_return_to


# ---------------------------------------------------------------------------
# /ui/auth/callback -- code exchange + session creation (AC 2)
# ---------------------------------------------------------------------------


def _mint_access_token(
    *,
    audience: str = DEFAULT_AUDIENCE,
    sub: str = "op-42",
) -> tuple[str, dict[str, Any]]:
    """Mint a JWT signed by a fresh keypair and return ``(token, jwks)``.

    The JWKS lets respx stub the chassis JWT chain's JWKS endpoint
    so :func:`verify_jwt_for_audience` can decode the token.
    """
    key = make_rsa_keypair("test-kid")
    token = mint_token(key, sub=sub, audience=audience)
    return token, public_jwks(key)


def test_callback_creates_session_and_sets_cookie(monkeypatch: pytest.MonkeyPatch) -> None:
    """AC 2: callback exchanges code+verifier, creates session row, sets cookie."""
    access_token, jwks = _mint_access_token()
    refresh_token = "refresh-token-value"

    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router, jwks=jwks)
        # The token endpoint returns access + refresh + expires_in
        # exactly as Keycloak does.
        token_calls = _patch_oauth_token_transport(
            monkeypatch,
            httpx2.Response(
                200,
                json={
                    "access_token": access_token,
                    "refresh_token": refresh_token,
                    "expires_in": 3600,
                    "token_type": "Bearer",
                },
            ),
        )
        client = _https_client()
        # Step 1: login mints a state + verifier.
        login_response = client.get("/ui/auth/login?return_to=/ui/dashboard")
        login_location = login_response.headers["location"]
        state = parse_qs(urlparse(login_location).query)["state"][0]
        # Step 2: simulate Keycloak's redirect back to the callback.
        with capture_logs() as captured:
            callback_response = client.get(
                f"/ui/auth/callback?code=test-code&state={state}",
            )

    assert token_calls
    # Verify the token request body shape -- code, code_verifier,
    # redirect_uri, resource indicator. authlib's default
    # ``client_secret_basic`` puts the client credentials in the
    # ``Authorization`` header (RFC 6749 §2.3.1); Keycloak accepts
    # both that and ``client_secret_post``, so the body does not
    # carry ``client_id`` / ``client_secret``. The header check below
    # confirms the secret is on the wire to the IdP without ever
    # surfacing the value in the test output.
    call = token_calls[0]
    posted_body = call.content.decode("utf-8")
    assert "code=test-code" in posted_body
    assert "code_verifier=" in posted_body
    assert "grant_type=authorization_code" in posted_body
    assert "resource=https%3A%2F%2Fmeho.test%2Fapi" in posted_body
    # Keycloak enforces exact-match on ``redirect_uri`` at the token
    # endpoint (RFC 6749 §4.1.3); a regression that drops the field
    # from the body breaks the exchange but the existing substring
    # asserts above wouldn't notice. ``parse_qs`` returns
    # percent-decoded values, so we compare against the bare URI.
    posted_params = parse_qs(posted_body)
    assert posted_params["redirect_uri"] == [_REDIRECT_URI]
    # ``Authorization: Basic <base64(client_id:client_secret)>`` --
    # the header is present (length > 'Basic '), but we deliberately
    # do not unpack the value because the secret-leak sweep in
    # ``conftest`` would otherwise flag the test on any future
    # accidental print.
    auth_header = call.headers.get("authorization")
    assert auth_header is not None
    assert auth_header.startswith("Basic ")
    assert len(auth_header) > len("Basic ")

    # Step 3: callback redirects to the originally-requested return_to.
    assert callback_response.status_code == 302
    assert callback_response.headers["location"] == "/ui/dashboard"

    # Cookie attributes -- HttpOnly + Secure + SameSite=Strict + Path=/.
    # Starlette emits the directives capitalised as shown but lowercases
    # the attribute *values* (e.g. ``samesite=strict``); compare the
    # full string lowercased so the assertions are case-insensitive on
    # both directive names and values.
    set_cookie = callback_response.headers["set-cookie"].lower()
    assert f"{SESSION_COOKIE_NAME.lower()}=" in set_cookie
    assert "httponly" in set_cookie
    # respx + testclient strips Secure (the TestClient is not over
    # TLS); Starlette still emits the directive on the raw header
    # because the cookie was constructed with ``secure=True``.
    assert "secure" in set_cookie
    assert "samesite=strict" in set_cookie
    assert "path=/" in set_cookie

    # The cookie value parses as a UUID -- the session row's PK.
    cookie_value = callback_response.cookies[SESSION_COOKIE_NAME]
    session_id = uuid.UUID(cookie_value)

    # Step 4: the ``web_session`` row exists and carries ENCRYPTED
    # tokens (not plaintext).
    async def _check_row() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = await session.get(WebSession, session_id)
            assert row is not None
            assert row.operator_sub == "op-42"
            assert str(row.tenant_id) == DEFAULT_TENANT_ID
            # Stored ciphertext is bytes; never the plaintext token.
            assert isinstance(row.access_token, bytes)
            assert access_token.encode("utf-8") not in row.access_token
            assert refresh_token.encode("utf-8") not in row.refresh_token

    asyncio.run(_check_row())
    # Step 5: creating the row seeded the read-path revalidation
    # anchor, so the first reads of the new session skip the token check.
    assert session_id in _last_validated
    # Step 6: the sign-in log names the session by its ref; no log line
    # holds the session id (the cookie value).
    created = [e for e in captured if e["event"] == "ui_auth_session_created"]
    assert len(created) == 1
    assert created[0]["session_ref"] == session_ref(session_id)
    assert cookie_value not in repr(captured)


def _console_login(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    key: Any = None,
    *,
    name: str | None = "Alice",
) -> httpx.Response:
    """Run login then callback with a valid token; return the callback response.

    Pass the same ``key`` to log in twice: the key is cached by its key id.
    ``name`` is the token's ``name`` claim; ``None`` leaves the claim out.
    """
    key = key or make_rsa_keypair("test-kid")
    access_token = mint_token(key, sub="op-42", audience=DEFAULT_AUDIENCE, name=name)
    jwks = public_jwks(key)
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router, jwks=jwks)
        _patch_oauth_token_transport(
            monkeypatch,
            httpx2.Response(
                200,
                json={
                    "access_token": access_token,
                    "refresh_token": "refresh-token-value",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                },
            ),
        )
        login = client.get("/ui/auth/login?return_to=/ui/sentinel")
        state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
        return client.get(f"/ui/auth/callback?code=test-code&state={state}")


async def _tenant_rows() -> list[tuple[str, str]]:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        rows = await session.execute(
            select(Tenant.slug, Tenant.name).where(Tenant.id == uuid.UUID(DEFAULT_TENANT_ID))
        )
        return [(r.slug, r.name) for r in rows]


def test_first_console_login_creates_the_tenant_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """A fresh install has no tenant row; the login creates it, so no warning."""
    assert asyncio.run(_tenant_rows()) == []
    client = _https_client()
    callback = _console_login(client, monkeypatch)
    assert callback.status_code == 302
    assert SESSION_COOKIE_NAME in callback.cookies

    assert asyncio.run(_tenant_rows()) == [
        (f"tenant-{DEFAULT_TENANT_ID}", f"tenant-{DEFAULT_TENANT_ID}")
    ]
    with capture_logs() as captured:
        page = client.get("/ui/sentinel")
    assert page.status_code == 200
    assert not [e for e in captured if e["event"] == "ui_session_tenant_row_missing"]


def test_console_login_twice_keeps_one_tenant_row_and_its_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A second login leaves exactly one row and does not rename it."""
    key = make_rsa_keypair("test-kid")
    first = _console_login(_https_client(), monkeypatch, key)
    assert first.status_code == 302
    assert SESSION_COOKIE_NAME in first.cookies

    async def _rename() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            row = await session.get(Tenant, uuid.UUID(DEFAULT_TENANT_ID))
            assert row is not None
            row.name = "Chosen Name"

    asyncio.run(_rename())
    second = _console_login(_https_client(), monkeypatch, key)
    assert second.status_code == 302
    assert SESSION_COOKIE_NAME in second.cookies

    assert asyncio.run(_tenant_rows()) == [(f"tenant-{DEFAULT_TENANT_ID}", "Chosen Name")]


async def _stored_display_name(cookie_value: str) -> tuple[bytes | None, str | None]:
    """Return the row's ``display_name`` ciphertext and what it loads back as."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session, session.begin():
        raw = (
            await session.execute(
                select(WebSession.display_name).where(WebSession.id == uuid.UUID(cookie_value))
            )
        ).scalar_one()
        loaded = await load_session(session, uuid.UUID(cookie_value))
    assert loaded is not None
    return raw, loaded.display_name


def test_callback_stores_the_name_claim_encrypted(monkeypatch: pytest.MonkeyPatch) -> None:
    """The login keeps the token's ``name`` for the user menu, encrypted."""
    callback = _console_login(_https_client(), monkeypatch, name="Alice Example")
    assert callback.status_code == 302
    raw, loaded = asyncio.run(_stored_display_name(callback.cookies[SESSION_COOKIE_NAME]))
    assert raw is not None
    assert b"Alice" not in raw
    assert loaded == "Alice Example"


def test_callback_without_a_name_claim_stores_no_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """No ``name`` claim, no name -- never the ``sub`` in its place."""
    callback = _console_login(_https_client(), monkeypatch, name=None)
    assert callback.status_code == 302
    assert asyncio.run(_stored_display_name(callback.cookies[SESSION_COOKIE_NAME])) == (None, None)


# Non-HTML ``Accept`` -- a scripted probe / htmx fragment fetch. The
# recoverable-state class keeps its structured JSON body for these
# callers (only HTML navigations get the login-restart redirect).
_JSON_ACCEPT = {"accept": "application/json"}
# HTML ``Accept`` -- a real browser navigating the callback URL. This
# is the class that gets the one-click login-restart affordance.
_HTML_ACCEPT = {"accept": "text/html,application/xhtml+xml"}


def test_callback_rejects_unknown_state() -> None:
    """Replay of a consumed / forged ``state`` -> recoverable 400 (JSON caller)."""
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get(
            "/ui/auth/callback?code=test-code&state=not-a-real-state",
            headers=_JSON_ACCEPT,
        )
    assert response.status_code == 400
    # Non-HTML callers keep a structured body -- now the recoverable
    # ``authorization_state_expired`` code (distinct from an IdP decline).
    assert response.json()["detail"] == AUTHORIZATION_STATE_EXPIRED_DETAIL


def test_callback_rejects_missing_state() -> None:
    """Missing ``state`` -> recoverable 400 body for a JSON caller."""
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/auth/callback?code=test-code", headers=_JSON_ACCEPT)
    assert response.status_code == 400
    assert response.json()["detail"] == AUTHORIZATION_STATE_EXPIRED_DETAIL


def _assert_recovery_page(response: Any, *, detail: str, message: str) -> None:
    """The callback answered a browser with the styled recovery page, not JSON."""
    assert response.status_code == 400
    assert response.headers["content-type"].startswith("text/html")
    body = response.text
    assert f'data-error-code="{detail}"' in body
    assert message in body
    # The two ways back, for the installed app that has no address bar.
    assert 'href="/ui/auth/login"' in body
    assert "Sign in again" in body
    assert 'href="/ui/approvals"' in body
    assert "Back to Approvals" in body
    # The console theme, as on every other console page.
    assert 'data-theme="evoila-system"' in body
    # Never cached, and never shown inside another site's frame.
    assert response.headers.get("cache-control") == "no-store"
    assert response.headers.get("x-frame-options") == "DENY"
    # The callback runs before any session exists: no cookie is set.
    assert SESSION_COOKIE_NAME not in response.cookies


_EXPIRED_MESSAGE = "This sign-in or touch link expired. Nothing was approved."


def test_callback_expired_state_html_shows_the_recovery_page() -> None:
    """A browser on an expired ``state`` gets a page with a way back, not raw JSON.

    The installed console app has no address bar: a JSON body left the
    person stranded. The page says nothing was approved and offers
    "Sign in again" and "Back to Approvals".
    """
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get(
            "/ui/auth/callback?code=test-code&state=not-a-real-state",
            headers=_HTML_ACCEPT,
        )
    _assert_recovery_page(
        response, detail=AUTHORIZATION_STATE_EXPIRED_DETAIL, message=_EXPIRED_MESSAGE
    )


def test_callback_missing_state_html_shows_the_recovery_page() -> None:
    """A browser on a callback with no ``state`` gets the same page."""
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/auth/callback?code=test-code", headers=_HTML_ACCEPT)
    _assert_recovery_page(
        response, detail=AUTHORIZATION_STATE_EXPIRED_DETAIL, message=_EXPIRED_MESSAGE
    )


def test_callback_page_load_without_accept_still_shows_the_page() -> None:
    """``Sec-Fetch-Dest: document`` alone marks a page load, whatever ``Accept`` says."""
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get(
            "/ui/auth/callback?code=test-code&state=not-a-real-state",
            headers={"sec-fetch-dest": "document", "accept": "*/*"},
        )
    _assert_recovery_page(
        response, detail=AUTHORIZATION_STATE_EXPIRED_DETAIL, message=_EXPIRED_MESSAGE
    )


@pytest.mark.parametrize(
    "headers",
    [
        pytest.param({"accept": "*/*"}, id="no-html-accept"),
        pytest.param({}, id="no-accept-header"),
        pytest.param({"accept": "text/html", "hx-request": "true"}, id="htmx"),
        pytest.param({"accept": "text/html", "sec-fetch-dest": "empty"}, id="fetch"),
    ],
)
def test_callback_expired_state_is_json_when_not_a_page_load(headers: dict[str, str]) -> None:
    """Scripts, htmx and ``fetch`` keep the machine-readable body."""
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get(
            "/ui/auth/callback?code=test-code&state=not-a-real-state", headers=headers
        )
    assert response.status_code == 400
    assert response.json() == {"detail": AUTHORIZATION_STATE_EXPIRED_DETAIL}


def test_callback_recovery_page_does_not_repeat_the_link() -> None:
    """Nothing from the address reaches the page: not the code, not the state."""
    code = "made-up-secret-code-7f3a9c"
    state = "made-up-secret-state-<script>alert(1)</script>"
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get(
            "/ui/auth/callback", params={"code": code, "state": state}, headers=_HTML_ACCEPT
        )
    assert response.status_code == 400
    assert "made-up-secret" not in response.text
    assert "<script>alert(1)</script>" not in response.text


def test_callback_propagates_idp_error_to_400() -> None:
    """IdP-emitted ``?error=access_denied`` -> 400 (operator cancelled)."""
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get(
            "/ui/auth/callback?error=access_denied&error_description=user-cancelled"
        )
    assert response.status_code == 400
    assert response.json()["detail"] == "authorization_failed"


def test_callback_idp_error_html_shows_its_own_recovery_page() -> None:
    """A login-server decline shows a page in a browser, with its own words.

    The page keeps the decline apart from an expired link: it names the
    login server, and its code is ``authorization_failed``. The text the
    login server sent is not put on the page.
    """
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get(
            "/ui/auth/callback?error=access_denied&error_description=user-cancelled",
            headers=_HTML_ACCEPT,
        )
    _assert_recovery_page(
        response,
        detail="authorization_failed",
        message="The login server did not finish this sign-in. Nothing was approved.",
    )
    assert "user-cancelled" not in response.text


def test_callback_502s_when_token_endpoint_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Network failure on the token endpoint surfaces as 502 (not a login restart).

    AC 4: the unreachable-token-endpoint path stays a distinguishable
    502 even for an HTML navigation -- restarting the login flow would
    just hit the same dead token endpoint, so it must not be collapsed
    into the recoverable "start over" affordance.
    """
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        _patch_oauth_token_transport(monkeypatch, httpx2.ConnectError("boom"))
        client = _https_client()
        login_response = client.get("/ui/auth/login")
        state = parse_qs(urlparse(login_response.headers["location"]).query)["state"][0]
        response = client.get(
            f"/ui/auth/callback?code=test-code&state={state}",
            headers=_HTML_ACCEPT,
        )
    assert response.status_code == 502
    assert response.json()["detail"] == "upstream_auth_provider_unreachable"


def test_callback_rejects_replayed_state_after_first_consumption(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The verifier is single-use; a second callback with the same state fails."""
    access_token, jwks = _mint_access_token()
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router, jwks=jwks)
        _patch_oauth_token_transport(
            monkeypatch,
            httpx2.Response(
                200,
                json={
                    "access_token": access_token,
                    "refresh_token": "refresh-x",
                    "expires_in": 3600,
                },
            ),
        )
        client = _https_client()
        login_response = client.get("/ui/auth/login")
        state = parse_qs(urlparse(login_response.headers["location"]).query)["state"][0]
        first = client.get(f"/ui/auth/callback?code=code-1&state={state}")
        second = client.get(f"/ui/auth/callback?code=code-2&state={state}")
    assert first.status_code == 302
    assert second.status_code == 400


# ---------------------------------------------------------------------------
# /ui/auth login-CSRF browser binding (F10, #272)
# ---------------------------------------------------------------------------


def _token_json(access_token: str) -> dict[str, Any]:
    """Minimal Keycloak token-endpoint body for the binding tests."""
    return {
        "access_token": access_token,
        "refresh_token": "rt",
        "expires_in": 3600,
        "token_type": "Bearer",
    }


def test_login_sets_browser_binding_cookie_with_lax_httponly_secure() -> None:
    """F10 (#272): login sets a short-lived HttpOnly/Secure/SameSite=Lax cookie.

    ``SameSite=Lax`` (not ``Strict``) is the callback-compatible policy:
    the callback is a top-level GET the IdP initiates, cross-site for a
    separately hosted Keycloak, and ``Strict`` would drop the cookie.
    The cookie is scoped to ``/ui/auth`` and its value is the per-flow
    secret the store holds.
    """
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/auth/login")
    state = parse_qs(urlparse(response.headers["location"]).query)["state"][0]
    name = login_binding_cookie_name(state)
    binding_header = next(
        h for h in response.headers.get_list("set-cookie") if h.startswith(f"{name}=")
    )
    lowered = binding_header.lower()
    assert "httponly" in lowered
    assert "secure" in lowered
    assert "samesite=lax" in lowered
    assert "path=/ui/auth" in lowered
    assert f"max-age={AUTHORIZATION_FLOW_TTL_SECONDS}" in lowered
    # The cookie value is the per-flow secret the store stashed -- not
    # the PKCE verifier, and distinct from the OAuth ``state``.
    pending = _stored_flow(response.headers["location"])
    assert response.cookies[name] == pending.browser_binding
    assert pending.browser_binding != state


def test_callback_from_second_browser_without_binding_cookie_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F10 (#272): the headline attack -- A's unconsumed callback in B fails.

    Browser A starts login; browser B (a fresh client that never started
    the flow, so it holds none of A's cookies) follows A's callback URL.
    No session is created and the token endpoint is never reached -- the
    binding is checked before token exchange.
    """
    access_token, jwks = _mint_access_token()
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router, jwks=jwks)
        token_calls = _patch_oauth_token_transport(
            monkeypatch, httpx2.Response(200, json=_token_json(access_token))
        )
        browser_a = TestClient(_build_app(), follow_redirects=False)
        login = browser_a.get("/ui/auth/login")
        state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
        # Browser B: separate cookie jar -> no binding cookie for `state`.
        browser_b = TestClient(_build_app(), follow_redirects=False)
        response = browser_b.get(
            f"/ui/auth/callback?code=attacker-code&state={state}",
            headers=_JSON_ACCEPT,
        )
    assert response.status_code == 400
    assert response.json()["detail"] == AUTHORIZATION_STATE_EXPIRED_DETAIL
    # Rejected before the token exchange -- no session, no token POST.
    assert not token_calls
    assert SESSION_COOKIE_NAME not in response.cookies


def test_callback_same_browser_succeeds_and_clears_binding_cookie(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F10 (#272): the initiating browser completes login; the cookie is cleared.

    Same-browser success is the legitimate path -- it must still work --
    and the single-use binding cookie is expired on the success response.
    """
    access_token, jwks = _mint_access_token()
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router, jwks=jwks)
        _patch_oauth_token_transport(
            monkeypatch, httpx2.Response(200, json=_token_json(access_token))
        )
        client = _https_client()
        login = client.get("/ui/auth/login?return_to=/ui/dashboard")
        state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
        callback = client.get(f"/ui/auth/callback?code=test-code&state={state}")
    assert callback.status_code == 302
    assert callback.headers["location"] == "/ui/dashboard"
    assert SESSION_COOKIE_NAME in callback.cookies
    # The binding cookie is expired (Max-Age=0) on the success response.
    name = login_binding_cookie_name(state)
    binding_header = next(
        h for h in callback.headers.get_list("set-cookie") if h.startswith(f"{name}=")
    )
    assert "max-age=0" in binding_header.lower()


def test_concurrent_logins_bind_independently_and_both_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F10 (#272): concurrent logins in one browser must not break binding.

    Two logins from one browser get distinct per-``state`` cookie names,
    so the second does not clobber the first's binding, and both
    callbacks complete.
    """
    access_token, jwks = _mint_access_token()
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router, jwks=jwks)
        _patch_oauth_token_transport(
            monkeypatch, httpx2.Response(200, json=_token_json(access_token))
        )
        client = _https_client()
        login1 = client.get("/ui/auth/login?return_to=/ui/one")
        state1 = parse_qs(urlparse(login1.headers["location"]).query)["state"][0]
        login2 = client.get("/ui/auth/login?return_to=/ui/two")
        state2 = parse_qs(urlparse(login2.headers["location"]).query)["state"][0]
        # Distinct per-flow cookie names -- login2 did not overwrite the
        # login1 binding cookie.
        assert login_binding_cookie_name(state1) != login_binding_cookie_name(state2)
        cb1 = client.get(f"/ui/auth/callback?code=c1&state={state1}")
        cb2 = client.get(f"/ui/auth/callback?code=c2&state={state2}")
    assert cb1.status_code == 302
    assert cb1.headers["location"] == "/ui/one"
    assert cb2.status_code == 302
    assert cb2.headers["location"] == "/ui/two"


def test_exchange_code_rejects_missing_browser_binding() -> None:
    """F10 (#272): the flow primitive fails closed when no binding is presented."""
    from meho_backplane.ui.auth.flow import OAuthFlowError

    async def _go() -> None:
        with respx.mock(assert_all_called=False) as mock_router:
            _mock_oidc_metadata(mock_router)
            _url, state, _binding = await build_authorization_request(
                redirect_uri=_REDIRECT_URI,
                return_to="/ui/",
            )
            with pytest.raises(OAuthFlowError):
                await exchange_code_for_tokens(
                    redirect_uri=_REDIRECT_URI,
                    authorization_response=f"{_REDIRECT_URI}?code=c&state={state}",
                    state=state,
                    browser_binding=None,
                )

    asyncio.run(_go())


def test_exchange_code_rejects_mismatched_browser_binding() -> None:
    """F10 (#272): a binding value that is not the stored secret fails closed.

    No token-endpoint mock is registered, so a regression that let the
    exchange proceed past the mismatch would raise a respx "not mocked"
    error rather than silently pass.
    """
    from meho_backplane.ui.auth.flow import OAuthFlowError

    async def _go() -> None:
        with respx.mock(assert_all_called=False) as mock_router:
            _mock_oidc_metadata(mock_router)
            _url, state, binding = await build_authorization_request(
                redirect_uri=_REDIRECT_URI,
                return_to="/ui/",
            )
            with pytest.raises(OAuthFlowError):
                await exchange_code_for_tokens(
                    redirect_uri=_REDIRECT_URI,
                    authorization_response=f"{_REDIRECT_URI}?code=c&state={state}",
                    state=state,
                    browser_binding=f"{binding}-tampered",
                )

    asyncio.run(_go())


def test_exchange_code_rejects_non_ascii_browser_binding() -> None:
    """F10 (#272): a hostile non-ASCII binding fails closed, not 500.

    ``hmac.compare_digest`` refuses non-ASCII ``str`` operands; the
    guard must map that to the recoverable ``OAuthFlowError`` rather
    than let a ``TypeError`` escape as a 500.
    """
    from meho_backplane.ui.auth.flow import OAuthFlowError

    async def _go() -> None:
        with respx.mock(assert_all_called=False) as mock_router:
            _mock_oidc_metadata(mock_router)
            _url, state, _binding = await build_authorization_request(
                redirect_uri=_REDIRECT_URI,
                return_to="/ui/",
            )
            with pytest.raises(OAuthFlowError):
                await exchange_code_for_tokens(
                    redirect_uri=_REDIRECT_URI,
                    authorization_response=f"{_REDIRECT_URI}?code=c&state={state}",
                    state=state,
                    browser_binding="bindïng-with-nön-ascii",
                )

    asyncio.run(_go())


# ---------------------------------------------------------------------------
# POST /ui/auth/logout -- revoke + clear + Keycloak end-session redirect (AC 3)
# ---------------------------------------------------------------------------


def test_logout_revokes_session_and_clears_cookie_and_redirects_to_end_session() -> None:
    """AC 3: logout revokes the row, clears the cookie, redirects to Keycloak."""

    # Seed a session row directly so the logout test does not
    # double-pay for the full callback round-trip.
    async def _seed_session() -> uuid.UUID:
        from datetime import timedelta

        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            decrypted = await create_session(
                session,
                operator_sub="op-99",
                tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
                access_token="access-token-plaintext",
                refresh_token="refresh-token-plaintext",
                lifetime=timedelta(hours=1),
            )
            return decrypted.id

    session_id = asyncio.run(_seed_session())

    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
        response = client.post("/ui/auth/logout")

    assert response.status_code == 303
    location = response.headers["location"]
    # End-session endpoint with the BFF's two parameters.
    assert location.startswith(_END_SESSION_ENDPOINT)
    params = parse_qs(urlparse(location).query)
    assert params["client_id"] == ["meho-web"]
    assert params["post_logout_redirect_uri"] == [f"{_BACKPLANE_URL}/ui/auth/login"]

    # Cookie cleared via Max-Age=0 (or expires in the past) on the
    # same name+path -- TestClient surfaces this as the cookie
    # being absent on the next request.
    set_cookie = response.headers["set-cookie"]
    assert f'{SESSION_COOKIE_NAME}=""' in set_cookie or f"{SESSION_COOKIE_NAME}=;" in set_cookie

    # The session row's ``revoked_at`` is now set.
    async def _check_revoked() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = await session.get(WebSession, session_id)
            assert row is not None
            assert row.revoked_at is not None

    asyncio.run(_check_revoked())


def test_logout_redirects_to_login_when_end_session_endpoint_absent() -> None:
    """A discovery doc without ``end_session_endpoint`` -> local login redirect."""
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router, include_end_session=False)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.post("/ui/auth/logout")
    assert response.status_code == 303
    assert response.headers["location"] == f"{_BACKPLANE_URL}/ui/auth/login"


def test_logout_without_cookie_still_redirects_and_clears() -> None:
    """An anonymous ``POST /ui/auth/logout`` drops nothing but still redirects.

    This app has no CSRF middleware; the handler alone is under test.
    """
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.post("/ui/auth/logout")
    assert response.status_code == 303
    # Still bounces to the end-session URL so an IdP-side session
    # the operator may have under a different tab also gets a
    # clean termination.
    assert response.headers["location"].startswith(_END_SESSION_ENDPOINT)
    # The "and clears" part of the test name -- a stale browser
    # cookie under the same name MUST be emitted with an expiry
    # in the past so the next request lands without a cookie. A
    # regression where ``_handle_logout`` skips the clear on the
    # no-cookie path would leave a phantom cookie alive.
    set_cookie = response.headers.get("set-cookie", "").lower()
    assert f"{SESSION_COOKIE_NAME.lower()}=" in set_cookie
    assert "max-age=0" in set_cookie or "expires=" in set_cookie


# ---------------------------------------------------------------------------
# Session middleware -- redirect on missing session, load on hit (AC 4)
# ---------------------------------------------------------------------------


def test_middleware_redirects_unauthenticated_ui_request_to_login() -> None:
    """AC 4: a ``/ui/*`` page with no session 302s to login with return_to."""
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/sentinel")
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("/ui/auth/login?return_to=")
    # The encoded return_to round-trips the original path.
    return_to = parse_qs(urlparse(location).query)["return_to"][0]
    assert return_to == "/ui/sentinel"


def test_middleware_first_visit_has_no_session_ended_reason() -> None:
    """#5518: no cookie means a first visit -- the login starts straight away."""
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/sentinel")
    assert "reason" not in parse_qs(urlparse(response.headers["location"]).query)


def test_middleware_ended_session_adds_session_ended_reason() -> None:
    """#5518: a cookie whose session is gone means the session ended.

    The login URL carries ``reason=session_ended`` so the person sees
    the plain message before the login.
    """
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        client.cookies.set(SESSION_COOKIE_NAME, str(uuid.uuid4()))
        response = client.get("/ui/sentinel?tab=2")
    assert response.status_code == 302
    query = parse_qs(urlparse(response.headers["location"]).query)
    assert query["return_to"] == ["/ui/sentinel?tab=2"]
    assert query["reason"] == ["session_ended"]


def test_middleware_ended_session_on_htmx_returns_to_the_page() -> None:
    """#5518: an htmx fragment request comes back to the page, not the fragment."""
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        client.cookies.set(SESSION_COOKIE_NAME, str(uuid.uuid4()))
        response = client.get(
            "/ui/sentinel",
            headers={
                "HX-Request": "true",
                "HX-Current-URL": "https://console.example/ui/approvals?state=pending",
            },
        )
    assert response.status_code == 204
    query = parse_qs(urlparse(response.headers["hx-redirect"]).query)
    assert query["return_to"] == ["/ui/approvals?state=pending"]
    assert query["reason"] == ["session_ended"]


# ---------------------------------------------------------------------------
# Session-ended page (#5518)
# ---------------------------------------------------------------------------


def test_login_with_session_ended_reason_shows_the_message() -> None:
    """``reason=session_ended`` answers with one plain line and a sign-in button.

    The page does not contact the login server. The button starts the
    normal login with the same ``return_to``, so the person comes back
    to the page they were on.
    """
    with respx.mock(assert_all_called=False) as mock_router:
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get(
            "/ui/auth/login",
            params={"return_to": "/ui/approvals?state=pending", "reason": "session_ended"},
        )
        assert not mock_router.calls
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    assert "Your session ended. Please sign in again." in response.text
    assert 'href="/ui/auth/login?return_to=%2Fui%2Fapprovals%3Fstate%3Dpending"' in response.text


def test_session_ended_page_checks_return_to() -> None:
    """A ``return_to`` outside ``/ui/`` falls back to ``/ui/`` on the page too."""
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get(
            "/ui/auth/login",
            params={"return_to": "https://evil.example.com/", "reason": "session_ended"},
        )
    assert response.status_code == 200
    assert 'href="/ui/auth/login?return_to=%2Fui%2F"' in response.text


def test_login_ignores_an_unknown_reason() -> None:
    """Any other ``reason`` value starts the normal login."""
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/auth/login", params={"return_to": "/ui/", "reason": "other"})
    assert response.status_code == 302
    assert response.headers["location"].startswith(_AUTHORIZATION_ENDPOINT)


def test_middleware_lets_authenticated_ui_request_through() -> None:
    """AC 4: with a valid session, the middleware lets the request through."""

    async def _seed_session() -> uuid.UUID:
        from datetime import timedelta

        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            decrypted = await create_session(
                session,
                operator_sub="op-77",
                tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
                access_token="a",
                refresh_token="r",
                lifetime=timedelta(hours=1),
            )
            return decrypted.id

    session_id = asyncio.run(_seed_session())

    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
        response = client.get("/ui/sentinel")

    assert response.status_code == 200
    assert response.json() == {"ok": "true"}


def test_middleware_redirects_when_session_is_expired() -> None:
    """A session past ``expires_at`` is treated as no session."""

    async def _seed_expired_session() -> uuid.UUID:
        from datetime import timedelta

        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            decrypted = await create_session(
                session,
                operator_sub="op-77",
                tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
                access_token="a",
                refresh_token="r",
                # Negative lifetime -- the row's expires_at is in
                # the past at insertion time, so load_session returns
                # None.
                lifetime=timedelta(seconds=-1),
            )
            return decrypted.id

    session_id = asyncio.run(_seed_expired_session())

    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
        response = client.get("/ui/sentinel")

    assert response.status_code == 302
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")


def test_middleware_redirects_when_cookie_is_malformed() -> None:
    """A non-UUID cookie value is treated as no session, never an exception."""
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        client.cookies.set(SESSION_COOKIE_NAME, "not-a-uuid")
        response = client.get("/ui/sentinel")
    assert response.status_code == 302
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")


def test_middleware_bypasses_static_assets() -> None:
    """``/ui/static/*`` bypasses the session check (chassis CSS / JS)."""
    # No sentinel registered for /ui/static; FastAPI's 404 still
    # surfaces because the middleware lets the request through.
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/static/tailwind.css")
    assert response.status_code == 404
    # Crucially: not 302. The bypass worked.


def test_middleware_lets_auth_routes_through_without_session() -> None:
    """The BFF auth surfaces themselves bypass the session check."""
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/auth/login")
    # Login route runs, not bounced to itself.
    assert response.status_code == 302
    assert response.headers["location"].startswith(_AUTHORIZATION_ENDPOINT)


def test_middleware_does_not_touch_non_ui_paths() -> None:
    """Out-of-prefix paths pass through untouched."""
    app = _build_app(include_dummy_ui_route=False)

    @app.get("/api/probe")
    async def probe() -> dict[str, str]:
        return {"out": "of-scope"}

    with respx.mock(assert_all_called=False):
        client = TestClient(app, follow_redirects=False)
        response = client.get("/api/probe")
    assert response.status_code == 200
    assert response.json() == {"out": "of-scope"}


# ---------------------------------------------------------------------------
# Read-path token revalidation -- drift-gated revocation-lag bound
# ---------------------------------------------------------------------------


_TOKEN_ENDPOINT_URL = f"{DEFAULT_ISSUER}/protocol/openid-connect/token"
_JWKS_URL = f"{DEFAULT_ISSUER}/protocol/openid-connect/certs"


def _seed_session_with_token(access_token: str) -> uuid.UUID:
    """Insert a live ``web_session`` row holding *access_token*."""

    async def _seed() -> uuid.UUID:
        from datetime import timedelta

        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            decrypted = await create_session(
                session,
                operator_sub="op-77",
                tenant_id=uuid.UUID(DEFAULT_TENANT_ID),
                access_token=access_token,
                refresh_token="refresh-token-1",
                lifetime=timedelta(hours=1),
            )
            return decrypted.id

    return asyncio.run(_seed())


def _build_read_probe_app() -> FastAPI:
    """The BFF app plus a read probe gated exactly like production reads.

    The probe declares ``Depends(require_ui_session)`` -- the dependency
    every read-render ``/ui/*`` GET handler uses -- so the revalidation
    tests exercise the same middleware + dependency chain as the real
    read surfaces, not just the bare middleware passthrough.
    """
    from fastapi import Depends

    from meho_backplane.ui.auth import UISessionContext

    app = _build_app(include_dummy_ui_route=False)

    @app.get("/ui/read-probe")
    async def read_probe(
        ctx: UISessionContext = Depends(require_ui_session),
    ) -> dict[str, str]:
        return {"operator": ctx.operator_sub}

    return app


def _pin_revalidation_threshold(monkeypatch: pytest.MonkeyPatch, seconds: str) -> None:
    monkeypatch.setenv("UI_SESSION_READ_REVALIDATION_SECONDS", seconds)
    get_settings.cache_clear()


def test_read_path_redirects_when_stored_token_fails_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stored token that fails the JWT chain bounces the read to login.

    Threshold 0 = strict revalidate-every-request mode, so the very
    first GET past the middleware presents the (structurally invalid)
    stored token to the chain and must redirect -- not render.
    """
    _pin_revalidation_threshold(monkeypatch, "0")
    session_id = _seed_session_with_token("not-a-jwt")

    with respx.mock(assert_all_called=False) as mock_router:
        # The JWT chain warms the JWKS cache before classifying the
        # malformed token, so discovery + JWKS must resolve.
        _mock_oidc_metadata(mock_router, jwks=public_jwks(make_rsa_keypair("kid-reval-0")))
        client = TestClient(_build_read_probe_app(), follow_redirects=False)
        client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
        response = client.get("/ui/read-probe")

    assert response.status_code == 302
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")


def test_read_path_revoked_grant_bounces_to_login_after_token_expiry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IdP-side revocation surfaces within the documented lag window.

    A revoked-but-unexpired JWT still verifies (revocation does not
    invalidate an issued signature), so the read path notices at the
    first revalidation past the token's ``exp``: the reactive refresh
    presents the refresh grant, Keycloak answers ``invalid_grant``,
    and the operator is redirected to login instead of getting the
    previous behaviour -- authorized renders until the 12 h absolute
    session lifetime.
    """

    _pin_revalidation_threshold(monkeypatch, "0")
    key = make_rsa_keypair("kid-reval-1")
    expired = mint_token(key, sub="op-77", expires_in=-120)
    session_id = _seed_session_with_token(expired)

    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router, jwks=public_jwks(key))
        token_calls = _patch_oauth_token_transport(
            monkeypatch, httpx2.Response(400, json={"error": "invalid_grant"})
        )
        with capture_logs() as captured:
            client = TestClient(_build_read_probe_app(), follow_redirects=False)
            client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
            response = client.get("/ui/read-probe")

    assert response.status_code == 302
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")
    assert len(token_calls) == 1
    failed = [e for e in captured if e["event"] == "ui_read_session_revalidation_failed"]
    assert len(failed) == 1
    assert failed[0]["session_ref"] == session_ref(session_id)
    # No token material and no session id in any captured event.
    assert expired not in repr(captured)
    assert str(session_id) not in repr(captured)


def test_read_path_expired_token_refreshes_silently_and_serves(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A merely-expired token refreshes through the reactive leg -> 200.

    The revalidation must not log active operators out every token
    TTL: an expired-but-refreshable token rotates silently (RFC 9700
    one-time-use pair) and the read renders.
    """
    _pin_revalidation_threshold(monkeypatch, "0")
    key = make_rsa_keypair("kid-reval-2")
    expired = mint_token(key, sub="op-77", expires_in=-120)
    fresh = mint_token(key, sub="op-77")
    session_id = _seed_session_with_token(expired)

    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router, jwks=public_jwks(key))
        token_calls = _patch_oauth_token_transport(
            monkeypatch,
            httpx2.Response(
                200,
                json={
                    "access_token": fresh,
                    "refresh_token": "refresh-token-2",
                    "expires_in": 300,
                    "token_type": "Bearer",
                },
            ),
        )
        client = TestClient(_build_read_probe_app(), follow_redirects=False)
        client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
        response = client.get("/ui/read-probe")

    assert response.status_code == 200
    assert response.json() == {"operator": "op-77"}
    assert len(token_calls) == 1

    async def _check_rotated() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            rotated = await load_session(session, session_id)
            assert rotated is not None
            assert rotated.access_token == fresh
            assert rotated.refresh_token == "refresh-token-2"

    asyncio.run(_check_rotated())


def test_read_path_revalidation_hits_cached_jwks_no_outbound_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A valid token revalidates against the cached JWKS -- zero IdP calls.

    Even in strict revalidate-every-request mode, per-request cost is
    one in-memory signature check: the JWKS document is fetched once
    (cache warm-up) and the token endpoint is never contacted while
    the access token is unexpired.
    """
    _pin_revalidation_threshold(monkeypatch, "0")
    key = make_rsa_keypair("kid-reval-3")
    valid = mint_token(key, sub="op-77")
    session_id = _seed_session_with_token(valid)

    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        jwks_route = mock_router.get(_JWKS_URL).mock(
            return_value=httpx.Response(200, json=public_jwks(key)),
        )
        token_calls = _patch_oauth_token_transport(
            monkeypatch, httpx2.Response(400, json={"error": "invalid_grant"})
        )
        client = TestClient(_build_read_probe_app(), follow_redirects=False)
        client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
        first = client.get("/ui/read-probe")
        second = client.get("/ui/read-probe")

    assert first.status_code == 200
    assert second.status_code == 200
    # One JWKS warm-up fetch, then cache hits; no refresh round-trips.
    assert jwks_route.call_count == 1
    assert not token_calls


def test_read_path_within_drift_window_skips_revalidation() -> None:
    """Inside the drift window the read path never touches the token.

    Under the default threshold (300 s) creating the row seeds the
    anchor -- the callback validated the token before it created the
    row -- and the follow-up reads render without a JWT decode. This
    pins the amortisation contract: the per-request hot path inside
    the window stays token-free, and the documented lag window (token
    TTL + threshold) is the trade for it. The stored token is not a
    JWT, so any check of it would redirect to login.
    """
    session_id = _seed_session_with_token("not-a-jwt")

    with respx.mock(assert_all_called=False):
        client = TestClient(_build_read_probe_app(), follow_redirects=False)
        client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
        first = client.get("/ui/read-probe")
        second = client.get("/ui/read-probe")

    assert first.status_code == 200
    assert second.status_code == 200


# ---------------------------------------------------------------------------
# PKCE verifier store -- one-time take and expiry
# ---------------------------------------------------------------------------


def test_pkce_verifier_store_pop_is_single_use() -> None:
    """A second pop on the same state yields ``None``."""

    async def _go() -> None:
        store = PKCEVerifierStore()
        await store.put("state-1", code_verifier="v", return_to="/ui/", browser_binding="b1")
        first = await store.pop("state-1")
        second = await store.pop("state-1")
        assert first is not None
        assert first.code_verifier == "v"
        assert second is None

    asyncio.run(_go())


def test_pkce_verifier_store_expires_past_ttl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stale entry is reaped on the next ``put`` call."""

    async def _go() -> None:
        store = PKCEVerifierStore()
        # First put -- normal.
        await store.put("state-stale", code_verifier="v1", return_to="/ui/", browser_binding="bs")
        assert await store.size() == 1
        # Move the store's clock past the TTL.
        import meho_backplane.ui.auth.verifier_store as store_mod

        later = store_mod._now() + timedelta(seconds=AUTHORIZATION_FLOW_TTL_SECONDS + 1)
        monkeypatch.setattr(store_mod, "_now", lambda: later)
        # A fresh put triggers the reap and drops the stale entry.
        await store.put("state-fresh", code_verifier="v2", return_to="/ui/", browser_binding="bf")
        assert await store.size() == 1
        assert await store.pop("state-stale") is None
        fresh = await store.pop("state-fresh")
        assert fresh is not None and fresh.code_verifier == "v2"

    asyncio.run(_go())


# ---------------------------------------------------------------------------
# Direct flow-module tests (not via TestClient)
# ---------------------------------------------------------------------------


def test_build_authorization_request_carries_state_and_resource() -> None:
    """The flow-level primitive emits a valid PKCE URL on its own."""

    async def _go() -> None:
        with respx.mock(assert_all_called=False) as mock_router:
            _mock_oidc_metadata(mock_router)
            url, state, _binding = await build_authorization_request(
                redirect_uri=_REDIRECT_URI,
                return_to="/ui/dashboard",
            )
        params = parse_qs(urlparse(url).query)
        assert params["state"] == [state]
        assert params["resource"] == [f"{_BACKPLANE_URL}/api"]
        assert params["code_challenge_method"] == ["S256"]

    asyncio.run(_go())


def test_exchange_code_rejects_unknown_state() -> None:
    """The flow-level primitive raises on a state the store does not know."""
    from meho_backplane.ui.auth.flow import OAuthFlowError

    async def _go() -> None:
        with respx.mock(assert_all_called=False) as mock_router:
            _mock_oidc_metadata(mock_router)
            with pytest.raises(OAuthFlowError):
                await exchange_code_for_tokens(
                    redirect_uri=_REDIRECT_URI,
                    authorization_response=(f"{_REDIRECT_URI}?code=c&state=forged"),
                    state="forged",
                    browser_binding=None,
                )

    asyncio.run(_go())


# ---------------------------------------------------------------------------
# Round-trip: login → callback → middleware lets request through
# ---------------------------------------------------------------------------


def test_full_login_round_trip_lets_authenticated_page_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end: log in, then the session cookie reaches the sentinel route."""
    access_token, jwks = _mint_access_token(sub="op-roundtrip")

    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router, jwks=jwks)
        _patch_oauth_token_transport(
            monkeypatch,
            httpx2.Response(
                200,
                json={
                    "access_token": access_token,
                    "refresh_token": "rt",
                    "expires_in": 3600,
                },
            ),
        )
        client = _https_client()
        # 1. Unauthenticated -> redirect to login.
        deep_link = client.get("/ui/sentinel")
        assert deep_link.status_code == 302
        # 2. Follow login -> Keycloak.
        login_response = client.get(
            deep_link.headers["location"].replace("https://testserver", ""),
        )
        state = parse_qs(urlparse(login_response.headers["location"]).query)["state"][0]
        # 3. Callback creates the session + sets the cookie.
        callback_response = client.get(
            f"/ui/auth/callback?code=test-code&state={state}",
        )
        assert callback_response.status_code == 302
        # Final return_to is /ui/sentinel via the original deep link.
        assert callback_response.headers["location"] == "/ui/sentinel"
        # 4. Now the sentinel is reachable. The HTTPS client keeps the
        # session cookie from the callback and sends it once.
        cookie_value = callback_response.cookies[SESSION_COOKIE_NAME]
        page = client.get("/ui/sentinel")

    assert page.status_code == 200
    assert page.json() == {"ok": "true"}

    # And the session row's identity matches the token's ``sub``.
    session_id = uuid.UUID(cookie_value)

    async def _check_loaded() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            decrypted = await load_session(session, session_id)
            assert decrypted is not None
            assert decrypted.operator_sub == "op-roundtrip"

    asyncio.run(_check_loaded())


# ---------------------------------------------------------------------------
# RFC 8707 resource indicator -- fail-closed on unset BACKPLANE_URL (#964)
# ---------------------------------------------------------------------------


def test_resource_indicator_fails_closed_when_backplane_url_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``_resource_indicator`` raises when ``BACKPLANE_URL`` is empty.

    Regression for #964 M1. Previously the helper returned ``""`` on an
    unset ``backplane_url``; authlib forwarded ``resource=`` verbatim
    and Keycloak silently dropped it, so the OAuth flow proceeded
    without the RFC 8707 audience binding. The fail-closed shape
    surfaces the misconfig via the route handlers' existing
    :class:`OAuthFlowConfigurationError` catch (503 with remediation).
    """
    from meho_backplane.ui.auth.flow import (
        OAuthFlowConfigurationError,
        _resource_indicator,
    )

    monkeypatch.setenv("BACKPLANE_URL", "")
    get_settings.cache_clear()
    settings = get_settings()
    assert settings.backplane_url == ""

    with pytest.raises(OAuthFlowConfigurationError) as exc_info:
        _resource_indicator(settings)
    assert "backplane_url_unset_cannot_derive_resource_indicator" in str(exc_info.value)


def test_build_authorization_request_503s_when_backplane_url_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty ``BACKPLANE_URL`` propagates to a 503 on ``/ui/auth/login``.

    The new :class:`OAuthFlowConfigurationError` raised from
    ``_resource_indicator`` reaches the route handler via
    :func:`build_authorization_request`; the existing
    ``except OAuthFlowConfigurationError`` block at
    ``routes.py:288`` maps it to a 503. This confirms the call-chain
    plumbing the task body's AC #2 calls out -- no new route plumbing
    needed.
    """
    monkeypatch.setenv("BACKPLANE_URL", "")
    get_settings.cache_clear()
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_oidc_metadata(mock_router)
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/auth/login")
    assert response.status_code == 503
