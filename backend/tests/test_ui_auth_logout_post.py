# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Console sign-out needs a CSRF-checked POST.

* ``GET /ui/auth/logout`` changes nothing: it revokes no session and
  clears no ``__Host-meho_session`` cookie. With a session cookie it shows
  a "Sign out" page whose form posts the CSRF token; without one it sends
  the browser to the login page.
* ``POST /ui/auth/logout`` with the right token revokes the session,
  clears the cookie and sends the browser to Keycloak's end-session page.
* A POST with no token, an empty token, a token of another session (also
  of another tenant), or from another site is refused with ``403`` and
  changes nothing.

The app wires the session and CSRF middlewares in production order.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import Iterator
from datetime import timedelta

import httpx
import pytest
import respx
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient

from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import WebSession
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import SESSION_COOKIE_NAME, UISessionMiddleware
from meho_backplane.ui.auth.flow import clear_discovery_cache
from meho_backplane.ui.auth.routes import build_router
from meho_backplane.ui.auth.session_store import (
    create_session,
    reset_fernet_cache_for_testing,
)
from meho_backplane.ui.csrf import (
    CSRF_COOKIE_NAME,
    CSRF_FORM_FIELD,
    CSRFMiddleware,
    mint_csrf_token,
)
from meho_backplane.ui.templating import reset_templating_for_testing
from tests.conftest import DEFAULT_AUDIENCE, DEFAULT_ISSUER, DEFAULT_TENANT_ID

_BACKPLANE_URL = "https://meho.test"
_END_SESSION_ENDPOINT = f"{DEFAULT_ISSUER}/protocol/openid-connect/logout"
_OTHER_TENANT_ID = "00000000-0000-0000-0000-00000000b0b0"
_LOGOUT = "/ui/auth/logout"


@pytest.fixture(autouse=True)
def _console_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", DEFAULT_ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", DEFAULT_AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", _BACKPLANE_URL)
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "test-client-secret")
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    reset_engine_for_testing()
    yield
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    reset_engine_for_testing()


def _app() -> FastAPI:
    app = FastAPI()
    # Same order as main.py: the session middleware ends up outermost.
    app.add_middleware(CSRFMiddleware)
    app.add_middleware(UISessionMiddleware)
    app.include_router(build_router())
    return app


def _client() -> TestClient:
    return TestClient(_app(), base_url="https://testserver", follow_redirects=False)


def _mock_discovery(mock_router: respx.MockRouter) -> None:
    mock_router.get(f"{DEFAULT_ISSUER}/.well-known/openid-configuration").mock(
        return_value=httpx.Response(
            200,
            json={
                "issuer": DEFAULT_ISSUER,
                "authorization_endpoint": f"{DEFAULT_ISSUER}/protocol/openid-connect/auth",
                "token_endpoint": f"{DEFAULT_ISSUER}/protocol/openid-connect/token",
                "end_session_endpoint": _END_SESSION_ENDPOINT,
                "jwks_uri": f"{DEFAULT_ISSUER}/protocol/openid-connect/certs",
            },
        )
    )


def _seed_session(tenant_id: str = DEFAULT_TENANT_ID) -> uuid.UUID:
    async def _seed() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            row = await create_session(
                session,
                operator_sub=f"op-{tenant_id[-4:]}",
                tenant_id=uuid.UUID(tenant_id),
                access_token="a",
                refresh_token="r",
                lifetime=timedelta(hours=1),
            )
            return row.id

    return asyncio.run(_seed())


def _is_revoked(session_id: uuid.UUID) -> bool:
    async def _check() -> bool:
        async with get_sessionmaker()() as session:
            row = await session.get(WebSession, session_id)
            assert row is not None
            return row.revoked_at is not None

    return asyncio.run(_check())


def _clears_cookie(response: httpx.Response, name: str) -> bool:
    for header in response.headers.get_list("set-cookie"):
        lowered = header.lower()
        if lowered.startswith(f"{name.lower()}="):
            return "max-age=0" in lowered or "expires=" in lowered
    return False


def _clears_session_cookie(response: httpx.Response) -> bool:
    return _clears_cookie(response, SESSION_COOKIE_NAME)


def _post(
    client: TestClient,
    session_id: uuid.UUID,
    *,
    cookie_token: str | None,
    form_token: str | None,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    cookie = f"{SESSION_COOKIE_NAME}={session_id}"
    if cookie_token is not None:
        cookie += f"; {CSRF_COOKIE_NAME}={cookie_token}"
    data = {} if form_token is None else {CSRF_FORM_FIELD: form_token}
    return client.post(_LOGOUT, data=data, headers={"cookie": cookie, **(headers or {})})


# ---------------------------------------------------------------------------
# GET changes nothing
# ---------------------------------------------------------------------------


def test_get_with_a_session_shows_the_sign_out_form_and_keeps_the_session() -> None:
    session_id = _seed_session()
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_discovery(mock_router)
        response = _client().get(_LOGOUT, headers={"cookie": f"{SESSION_COOKIE_NAME}={session_id}"})
        # The page asks Keycloak nothing.
        assert not mock_router.calls
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert not _clears_session_cookie(response)
    assert not _is_revoked(session_id)
    token = mint_csrf_token(str(session_id))
    assert re.search(r'<form method="post" action="/ui/auth/logout"', response.text)
    assert f'name="{CSRF_FORM_FIELD}" value="{token}"' in response.text
    # The page sets the matching CSRF cookie for the form's POST.
    csrf_cookie = next(
        h for h in response.headers.get_list("set-cookie") if h.startswith(f"{CSRF_COOKIE_NAME}=")
    )
    assert csrf_cookie.startswith(f"{CSRF_COOKIE_NAME}={token};")
    assert "path=/ui" in csrf_cookie.lower()


def test_get_from_another_site_keeps_the_session() -> None:
    """A cross-site link or image hits the GET: nothing changes."""
    session_id = _seed_session()
    response = _client().get(
        _LOGOUT,
        headers={
            "cookie": f"{SESSION_COOKIE_NAME}={session_id}",
            "sec-fetch-site": "cross-site",
            "origin": "https://evil.example",
        },
    )
    assert response.status_code == 200
    assert not _clears_session_cookie(response)
    assert not _is_revoked(session_id)


@pytest.mark.parametrize(
    "cookie_header",
    [
        pytest.param(None, id="no-cookie"),
        pytest.param(f"{SESSION_COOKIE_NAME}=", id="empty-value"),
        pytest.param(f"{SESSION_COOKIE_NAME}=a; {SESSION_COOKIE_NAME}=b", id="cookie-twice"),
    ],
)
def test_get_without_one_session_cookie_sends_to_login_and_clears_nothing(
    cookie_header: str | None,
) -> None:
    headers = {"cookie": cookie_header} if cookie_header is not None else {}
    response = _client().get(_LOGOUT, headers=headers)
    assert response.status_code == 302
    assert response.headers["location"] == "/ui/auth/login"
    assert not _clears_session_cookie(response)


# ---------------------------------------------------------------------------
# POST with the right token signs out
# ---------------------------------------------------------------------------


def test_post_with_the_token_revokes_and_clears() -> None:
    session_id = _seed_session()
    token = mint_csrf_token(str(session_id))
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_discovery(mock_router)
        response = _post(_client(), session_id, cookie_token=token, form_token=token)
    assert response.status_code == 303
    assert response.headers["location"].startswith(_END_SESSION_ENDPOINT)
    assert _clears_session_cookie(response)
    assert _clears_cookie(response, CSRF_COOKIE_NAME)
    assert _is_revoked(session_id)


def test_the_page_form_signs_out() -> None:
    """The token the GET page puts in its form is the one the POST accepts."""
    session_id = _seed_session()
    client = _client()
    cookie = f"{SESSION_COOKIE_NAME}={session_id}"
    page = client.get(_LOGOUT, headers={"cookie": cookie})
    match = re.search(rf'name="{CSRF_FORM_FIELD}" value="([^"]+)"', page.text)
    assert match is not None
    token = match.group(1)
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_discovery(mock_router)
        response = _post(client, session_id, cookie_token=token, form_token=token)
    assert response.status_code == 303
    assert _is_revoked(session_id)


def test_post_ends_only_the_callers_session_not_one_of_another_tenant() -> None:
    mine = _seed_session()
    other_tenant = _seed_session(_OTHER_TENANT_ID)
    token = mint_csrf_token(str(mine))
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_discovery(mock_router)
        response = _post(_client(), mine, cookie_token=token, form_token=token)
    assert response.status_code == 303
    assert _is_revoked(mine)
    assert not _is_revoked(other_tenant)


# ---------------------------------------------------------------------------
# POST without the right token is refused and changes nothing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cookie_token", "form_token", "reason"),
    [
        pytest.param(None, None, "missing_token", id="no-token-at-all"),
        pytest.param("SELF", None, "missing_token", id="no-form-token"),
        pytest.param("SELF", "", "missing_token", id="empty-form-token"),
        pytest.param("SELF", "not-a-token", "value_mismatch", id="wrong-form-token"),
        pytest.param("garbage", "garbage", "signature_invalid", id="made-up-token"),
    ],
)
def test_post_without_a_valid_token_is_refused(
    cookie_token: str | None, form_token: str | None, reason: str
) -> None:
    session_id = _seed_session()
    token = mint_csrf_token(str(session_id))
    response = _post(
        _client(),
        session_id,
        cookie_token=token if cookie_token == "SELF" else cookie_token,
        form_token=form_token,
    )
    assert response.status_code == 403
    assert response.headers.get("x-csrf-rejection-reason") == reason
    assert not _clears_session_cookie(response)
    assert not _is_revoked(session_id)


def test_post_with_the_token_of_another_tenants_session_is_refused() -> None:
    mine = _seed_session()
    theirs = _seed_session(_OTHER_TENANT_ID)
    their_token = mint_csrf_token(str(theirs))
    response = _post(_client(), mine, cookie_token=their_token, form_token=their_token)
    assert response.status_code == 403
    assert response.headers.get("x-csrf-rejection-reason") == "signature_invalid"
    assert not _is_revoked(mine)
    assert not _is_revoked(theirs)


def test_post_from_another_site_is_refused_even_with_the_token() -> None:
    session_id = _seed_session()
    token = mint_csrf_token(str(session_id))
    response = _post(
        _client(),
        session_id,
        cookie_token=token,
        form_token=token,
        headers={"sec-fetch-site": "cross-site"},
    )
    assert response.status_code == 403
    assert response.headers.get("x-csrf-rejection-reason") == "other_origin"
    assert not _clears_session_cookie(response)
    assert not _is_revoked(session_id)


def test_post_without_a_session_cookie_is_refused() -> None:
    response = _client().post(_LOGOUT, data={CSRF_FORM_FIELD: "x"})
    assert response.status_code == 403
    assert response.headers.get("x-csrf-rejection-reason") == "no_session"
    assert not _clears_session_cookie(response)
