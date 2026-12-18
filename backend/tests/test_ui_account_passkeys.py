# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The "Approval passkeys" card on the account page, end to end over HTTP.

* The page shows the card and loads ``passkey-register.js``; with
  ``BACKPLANE_URL`` empty it shows a note and no script, and the routes
  answer 503.
* Options, register, list and remove work for the signed-in person in the
  session's tenant.
* A person in a second tenant, or a second person, neither sees nor
  removes the passkey (404).
* A malformed body is 422 with one plain sentence; a missing CSRF token is
  403; the label is shown escaped.
* A database failure is 503 with one plain sentence, and neither the answer
  nor a log line holds the database text.
* The options answer is never cached; the routes are not in OpenAPI.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import CapturingLogger

from meho_backplane.auth import webauthn_service as svc
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.webauthn_models import WebAuthnCredential
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import AuditLog, Tenant
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import SESSION_COOKIE_NAME, UISessionMiddleware
from meho_backplane.ui.auth import build_router as build_ui_auth_router
from meho_backplane.ui.auth.flow import clear_discovery_cache, reset_verifier_store_for_testing
from meho_backplane.ui.auth.session_store import create_session, reset_fernet_cache_for_testing
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRFMiddleware, mint_csrf_token
from meho_backplane.ui.routes import build_router as build_ui_router
from meho_backplane.ui.templating import reset_templating_for_testing
from tests._oidc_jwt_helpers import AUDIENCE, ISSUER
from tests._webauthn_soft_authenticator import SoftAuthenticator

_ORIGIN = "https://meho.test"
_TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
_TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")
_ME = "op-self"
_OTHER = "op-other"

_LIST = "/ui/account/passkeys"
_OPTIONS = "/ui/account/passkeys/register/options"
_REGISTER = "/ui/account/passkeys/register"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", _ORIGIN)
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "test-client-secret")
    resets = (
        get_settings.cache_clear,
        reset_fernet_cache_for_testing,
        reset_verifier_store_for_testing,
        reset_templating_for_testing,
        clear_discovery_cache,
        clear_jwks_cache,
        reset_engine_for_testing,
    )
    for reset in resets:
        reset()
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    yield
    for reset in resets:
        reset()


def _seed_tenant(tenant_id: uuid.UUID, slug: str) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(Tenant(id=tenant_id, slug=slug, name=f"Tenant {slug}"))

    asyncio.run(_do())


def _app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(CSRFMiddleware)
    app.add_middleware(UISessionMiddleware)
    app.include_router(build_ui_auth_router())
    app.include_router(build_ui_router())
    return app


def _client(
    *, sub: str = _ME, tenant_id: uuid.UUID = _TENANT_A
) -> tuple[TestClient, respx.MockRouter]:
    """A signed-in client. The token cannot be verified, so the role lift fails soft."""
    mock = respx.mock(assert_all_called=False)
    mock.start()

    async def _do() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            made = await create_session(
                session,
                operator_sub=sub,
                tenant_id=tenant_id,
                access_token="not-a-real-jwt",
                refresh_token="refresh-token-plaintext",
                lifetime=timedelta(hours=1),
            )
            return made.id

    session_id = asyncio.run(_do())
    client = TestClient(_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    token = mint_csrf_token(str(session_id))
    client.cookies.set(CSRF_COOKIE_NAME, token)
    client.headers.update({"X-CSRF-Token": token, "HX-Request": "true"})
    return client, mock


def _rows() -> list[WebAuthnCredential]:
    async def _do() -> list[WebAuthnCredential]:
        async with get_sessionmaker()() as session:
            return list((await session.execute(select(WebAuthnCredential))).scalars())

    return asyncio.run(_do())


def _audit_paths() -> list[str]:
    async def _do() -> list[str]:
        async with get_sessionmaker()() as session:
            result = await session.execute(
                select(AuditLog.path).where(AuditLog.path.like("passkey.%"))
            )
            return sorted(result.scalars())

    return asyncio.run(_do())


def _add(client: TestClient, device: SoftAuthenticator, label: str = "MacBook Touch ID") -> str:
    options = client.post(_OPTIONS)
    assert options.status_code == 200, options.text
    assert options.headers["content-type"].startswith("application/json")
    answer = device.register(options.text, origin=_ORIGIN)
    response = client.post(_REGISTER, json={"credential": answer, "label": label})
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------


def test_page_shows_the_card_and_the_script() -> None:
    client, mock = _client()
    try:
        response = client.get("/ui/account")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    assert "Approval passkeys" in response.text
    assert "data-passkey-add" in response.text
    assert '<script src="/ui/static/src/app/passkey-register.js" defer></script>' in response.text


def test_without_backplane_url_the_page_shows_a_note_and_routes_answer_503(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BACKPLANE_URL", "")
    get_settings.cache_clear()
    client, mock = _client()
    try:
        page = client.get("/ui/account").text
        options = client.post(_OPTIONS)
        register = client.post(_REGISTER, json={"credential": {}, "label": ""})
    finally:
        mock.stop()
    assert "passkeys-not-ready" in page
    assert "passkey-register.js" not in page
    assert "data-passkey-add" not in page
    assert options.status_code == 503
    assert "BACKPLANE_URL" in options.text
    assert register.status_code == 503
    assert _rows() == []


# ---------------------------------------------------------------------------
# Add, list, remove
# ---------------------------------------------------------------------------


def test_add_list_and_remove() -> None:
    client, mock = _client()
    try:
        passkey_id = _add(client, SoftAuthenticator())
        listed = client.get(_LIST)
        removed = client.delete(f"{_LIST}/{passkey_id}")
        again = client.delete(f"{_LIST}/{passkey_id}")
    finally:
        mock.stop()
    assert listed.status_code == 200
    assert "MacBook Touch ID" in listed.text
    assert f'data-passkey-row="{passkey_id}"' in listed.text
    assert "never used" in listed.text
    assert removed.status_code == 200
    assert "You have no passkey in this tenant yet." in removed.text
    assert again.status_code == 404
    assert _audit_paths() == ["passkey.register", "passkey.revoke"]


def test_second_tenant_and_second_person_neither_see_nor_remove_it() -> None:
    mine, mock = _client()
    try:
        passkey_id = _add(mine, SoftAuthenticator())
    finally:
        mock.stop()
    for sub, tenant_id in ((_ME, _TENANT_B), (_OTHER, _TENANT_A)):
        other, mock = _client(sub=sub, tenant_id=tenant_id)
        try:
            listed = other.get(_LIST)
            removed = other.delete(f"{_LIST}/{passkey_id}")
        finally:
            mock.stop()
        assert passkey_id not in listed.text
        assert removed.status_code == 404
    assert [r.revoked_at for r in _rows()] == [None]
    assert _audit_paths() == ["passkey.register"]


@pytest.mark.parametrize("passkey_id", ["not-a-uuid", "1", "00000000-0000-0000-0000-000000000000"])
def test_remove_of_an_unknown_id_is_404(passkey_id: str) -> None:
    client, mock = _client()
    try:
        response = client.delete(f"{_LIST}/{passkey_id}")
    finally:
        mock.stop()
    assert response.status_code == 404


def test_label_is_shown_escaped() -> None:
    client, mock = _client()
    try:
        _add(client, SoftAuthenticator(), label="<script>alert(1)</script>")
        listed = client.get(_LIST).text
    finally:
        mock.stop()
    assert "<script>alert(1)</script>" not in listed
    assert "&lt;script&gt;" in listed


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        b"null",
        b'{"credential": "text", "label": ""}',
        b'{"credential": {}, "label": 5}',
        b'{"label": "x"}',
        b'{"credential": {"id": "x"}, "label": "x"}',
        b'{"credential": {"pad": "' + b"x" * (70 * 1024) + b'"}}',
    ],
)
def test_malformed_register_body_is_422(body: bytes) -> None:
    client, mock = _client()
    try:
        client.post(_OPTIONS)
        response = client.post(
            _REGISTER, content=body, headers={"Content-Type": "application/json"}
        )
    finally:
        mock.stop()
    assert response.status_code == 422
    assert response.text == "MEHO did not accept this passkey answer. Start again."
    assert _rows() == []


def test_register_without_user_verification_is_422() -> None:
    client, mock = _client()
    try:
        options = client.post(_OPTIONS).text
        answer = SoftAuthenticator().register(options, origin=_ORIGIN, uv=False)
        response = client.post(_REGISTER, json={"credential": answer, "label": ""})
    finally:
        mock.stop()
    assert response.status_code == 422
    assert _rows() == []


def test_register_without_csrf_token_is_403() -> None:
    client, mock = _client()
    try:
        options = client.post(_OPTIONS).text
        answer = SoftAuthenticator().register(options, origin=_ORIGIN)
        del client.headers["X-CSRF-Token"]
        response = client.post(
            _REGISTER,
            content=json.dumps({"credential": answer}),
            headers={"Content-Type": "application/json"},
        )
    finally:
        mock.stop()
    assert response.status_code == 403
    assert _rows() == []


def test_options_are_never_cached_and_routes_stay_out_of_openapi() -> None:
    client, mock = _client()
    try:
        options = client.post(_OPTIONS)
    finally:
        mock.stop()
    assert options.headers["cache-control"] == "no-store"
    assert not [path for path in _app().openapi()["paths"] if "passkeys" in path]


# ---------------------------------------------------------------------------
# The database fails
# ---------------------------------------------------------------------------

_DB_SECRET = "MADE-UP-SECRET-CHALLENGE-IN-A-DB-ERROR"


def _fail_passkey_tables(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every statement on a passkey table fail; the session table still works."""
    for name in ("execute", "scalar"):
        real = getattr(AsyncSession, name)

        async def _call(
            self: AsyncSession, statement: Any, *a: Any, _real: Any = real, **k: Any
        ) -> Any:
            if "webauthn_" in str(statement):
                raise OperationalError(
                    str(statement), {"challenge_bytes": _DB_SECRET}, Exception("database down")
                )
            return await _real(self, statement, *a, **k)

        monkeypatch.setattr(AsyncSession, name, _call)


@pytest.mark.parametrize("step", ["list", "options", "register", "remove"])
def test_database_failure_is_503_without_the_database_text(
    monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    capturing = CapturingLogger()
    monkeypatch.setattr(svc, "_log", capturing)
    client, mock = _client()
    try:
        device = SoftAuthenticator()
        passkey_id = _add(client, device)
        answer = device.register(client.post(_OPTIONS).text, origin=_ORIGIN)
        _fail_passkey_tables(monkeypatch)
        if step == "list":
            response = client.get(_LIST)
        elif step == "options":
            response = client.post(_OPTIONS)
        elif step == "register":
            response = client.post(_REGISTER, json={"credential": answer, "label": ""})
        else:
            response = client.delete(f"{_LIST}/{passkey_id}")
    finally:
        mock.stop()
    assert response.status_code == 503
    assert response.text.startswith("MEHO could not")
    logs = json.dumps([{"args": c.args, **c.kwargs} for c in capturing.calls], default=str)
    for text in (response.text, logs):
        assert _DB_SECRET not in text
        assert "webauthn_" not in text
