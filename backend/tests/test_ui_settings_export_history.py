# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The settings file page of the console: first login, export, history, the diff.

The upload, the preview and the apply have their tests in
:mod:`tests.test_ui_settings_file`. This file tests what the page adds for the
command line's twin verbs: the first login lands on the page, the export
downloads the file of ``meho settings export``, the history lists the applied
files, and the preview's rows are the rows ``meho settings import`` prints.

The harness: a minimal app with the UI session and CSRF middlewares and a
``web_session`` row holding a real minted token, so the role gates check it.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import uuid
import warnings
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from html import unescape
from pathlib import Path
from typing import Any

import pytest
import respx
import yaml
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import InstanceSettingsRevision, Tenant
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import SESSION_COOKIE_NAME, UISessionMiddleware
from meho_backplane.ui.auth import build_router as build_ui_auth_router
from meho_backplane.ui.auth.flow import clear_discovery_cache, reset_verifier_store_for_testing
from meho_backplane.ui.auth.session_store import create_session, reset_fernet_cache_for_testing
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRFMiddleware, mint_csrf_token
from meho_backplane.ui.paths import static_root_dir
from meho_backplane.ui.routes import build_router as build_ui_router
from meho_backplane.ui.routes.settings import diff_rows
from meho_backplane.ui.templating import reset_templating_for_testing
from tests._oidc_jwt_helpers import AUDIENCE as _DEFAULT_AUDIENCE
from tests._oidc_jwt_helpers import ISSUER as _DEFAULT_ISSUER
from tests._oidc_jwt_helpers import make_rsa_keypair as _make_rsa_keypair
from tests._oidc_jwt_helpers import mint_token as _mint_token
from tests._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from tests._oidc_jwt_helpers import public_jwks as _public_jwks

_TENANT = uuid.UUID("11111111-1111-1111-1111-111111111111")
_ADMIN = "op-admin"
_PRODUCT = "fakeprod"

#: The fixture the CLI's render test reads too, so both give the same rows.
_CLI_TESTDATA = (
    Path(__file__).resolve().parents[2] / "cli" / "internal" / "cmd" / "settings" / "testdata"
)


def _file(*targets: dict[str, Any]) -> bytes:
    return yaml.safe_dump(
        {
            "apiVersion": "meho.evoila.com/v1",
            "kind": "Settings",
            "spec": {"tenants": [{"id": str(_TENANT), "targets": list(targets)}]},
        }
    ).encode()


_ONE_TARGET = _file({"name": "alpha", "product": _PRODUCT, "host": "a.example.test"})


class _FakeConnector(Connector):
    product = _PRODUCT
    version = "1.0"
    impl_id = _PRODUCT
    supported_version_range = None

    async def fingerprint(self, target: Any, operator: Any = None) -> Any:  # pragma: no cover
        raise NotImplementedError

    async def probe(self, target: Any) -> Any:  # pragma: no cover
        raise NotImplementedError

    async def execute(  # pragma: no cover
        self, target: Any, op_id: str, params: dict[str, Any]
    ) -> Any:
        raise NotImplementedError


def _reset() -> None:
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()


@pytest.fixture(autouse=True)
def _bff_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _DEFAULT_ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _DEFAULT_AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.test")
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "test-client-secret")
    _reset()
    clear_registry()
    register_connector_v2(product=_PRODUCT, version="1.0", impl_id=_PRODUCT, cls=_FakeConnector)
    yield
    clear_registry()
    _reset()


def _build_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(CSRFMiddleware)
    app.add_middleware(UISessionMiddleware)
    app.mount(
        "/ui/static",
        StaticFiles(directory=str(static_root_dir()), check_dir=False),
        name="ui_static",
    )
    app.include_router(build_ui_auth_router())
    app.include_router(build_ui_router())
    return app


async def _in_session(*rows: Any) -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add_all(rows)


def _seed_tenant() -> None:
    asyncio.run(_in_session(Tenant(id=_TENANT, slug="a", name="Tenant a")))


def _seed_target(name: str = "existing") -> None:
    now = datetime.now(UTC)
    asyncio.run(
        _in_session(
            TargetORM(
                id=uuid.uuid4(),
                tenant_id=_TENANT,
                name=name,
                aliases=[],
                product=_PRODUCT,
                host="old.example.test",
                auth_model="shared_service_account",
                vpn_required=False,
                extras={},
                created_at=now,
                updated_at=now,
            )
        )
    )


def _client(
    role: TenantRole = TenantRole.TENANT_ADMIN, *, platform_admin: bool | None = None
) -> tuple[TestClient, respx.MockRouter, str]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        keypair = _make_rsa_keypair("ui-settings-test-kid")
    token = _mint_token(
        keypair,
        sub=_ADMIN,
        tenant_id=str(_TENANT),
        tenant_role=role.value,
        platform_admin=platform_admin,
    )

    async def _session() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            row = await create_session(
                session,
                operator_sub=_ADMIN,
                tenant_id=_TENANT,
                access_token=token,
                refresh_token="refresh",
                lifetime=timedelta(hours=1),
            )
            return row.id

    session_id = asyncio.run(_session())
    mock = respx.mock(assert_all_called=False)
    mock.start()
    _mock_discovery_and_jwks(mock, _public_jwks(keypair))
    client = TestClient(_build_app(), follow_redirects=False, base_url="https://testserver")
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    csrf = mint_csrf_token(str(session_id))
    client.cookies.set(CSRF_COOKIE_NAME, csrf)
    return client, mock, csrf


def _headers(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf, "HX-Request": "true"}


def _preview(client: TestClient, csrf: str, content: bytes) -> Any:
    return client.post(
        "/ui/settings/preview",
        files={"file": ("meho-settings.yaml", content, "application/yaml")},
        headers=_headers(csrf),
    )


def _apply(client: TestClient, csrf: str, content: bytes) -> Any:
    return client.post(
        "/ui/settings/apply",
        files={"file_b64": (None, base64.b64encode(content).decode())},
        headers=_headers(csrf),
    )


def _revisions() -> list[InstanceSettingsRevision]:
    async def _do() -> list[InstanceSettingsRevision]:
        async with get_sessionmaker()() as session:
            return list((await session.execute(select(InstanceSettingsRevision))).scalars())

    return asyncio.run(_do())


def _target_names() -> set[str]:
    async def _do() -> set[str]:
        async with get_sessionmaker()() as session:
            return set((await session.execute(select(TargetORM.name))).scalars())

    return asyncio.run(_do())


def _rendered_rows(html: str) -> list[list[str]]:
    rows = []
    for row in re.findall(r"<tr data-settings-row.*?</tr>", html, re.DOTALL):
        cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.DOTALL)
        rows.append([unescape(re.sub(r"<[^>]+>", "", cell)).strip() for cell in cells])
    return rows


# --- The first login -------------------------------------------------------


def test_first_login_lands_on_settings_with_two_choices() -> None:
    client, mock, _csrf = _client()
    try:
        landing = client.get("/ui/")
        assert landing.status_code == 303
        assert landing.headers["location"] == "/ui/settings"

        page = client.get("/ui/settings")
        assert page.status_code == 200
        assert "data-settings-first-run" in page.text
        assert 'data-action="first-run-form"' in page.text
        assert 'href="/ui/connectors"' in page.text
        assert 'data-action="first-run-import"' in page.text
    finally:
        mock.stop()


@pytest.mark.parametrize("role", [TenantRole.READ_ONLY, TenantRole.OPERATOR])
def test_a_platform_admin_below_admin_gets_both_choices_and_the_target_form(
    role: TenantRole,
) -> None:
    """The target form is open to an Admin of the tenant; a platform admin counts as one."""
    client, mock, _csrf = _client(role, platform_admin=True)
    try:
        assert client.get("/ui/").headers.get("location") == "/ui/settings"
        page = client.get("/ui/settings")
        form = client.get("/ui/connectors/create")
    finally:
        mock.stop()
    assert page.status_code == 200
    assert "data-settings-first-run" in page.text
    assert 'data-action="first-run-import"' in page.text
    assert 'data-action="first-run-form"' in page.text
    assert form.status_code == 200, form.text


def test_once_a_target_exists_login_lands_on_the_dashboard() -> None:
    _seed_tenant()
    _seed_target()
    client, mock, _csrf = _client()
    try:
        assert client.get("/ui/").status_code == 200
        assert "data-settings-first-run" not in client.get("/ui/settings").text
    finally:
        mock.stop()


def test_once_a_file_was_applied_login_lands_on_the_dashboard() -> None:
    _seed_tenant()
    client, mock, csrf = _client()
    try:
        assert "data-settings-applied" in _apply(client, csrf, _ONE_TARGET).text
        assert len(_revisions()) == 1
        assert client.get("/ui/").status_code == 200
    finally:
        mock.stop()


def test_a_non_admin_is_not_sent_to_a_page_they_cannot_open() -> None:
    client, mock, _csrf = _client(TenantRole.OPERATOR)
    try:
        assert client.get("/ui/").status_code == 200
        assert client.get("/ui/settings").status_code == 403
        assert client.get("/ui/settings/export").status_code == 403
    finally:
        mock.stop()


# --- History ---------------------------------------------------------------


def test_the_page_lists_the_applied_files() -> None:
    _seed_tenant()
    client, mock, csrf = _client()
    try:
        assert "data-settings-history-empty" in client.get("/ui/settings").text
        _apply(client, csrf, _ONE_TARGET)
        page = client.get("/ui/settings")
    finally:
        mock.stop()
    revisions = _revisions()
    assert len(revisions) == 1
    assert revisions[0].file_sha256 == hashlib.sha256(_ONE_TARGET).hexdigest()
    assert f'data-settings-revision="{revisions[0].id}"' in page.text
    assert "Target +1 ~0" in page.text
    assert "data-settings-history-empty" not in page.text


def test_an_apply_refreshes_the_history_and_the_first_login_card() -> None:
    """The page shows the new revision without a reload, and no first-login choices."""
    _seed_tenant()
    client, mock, csrf = _client()
    try:
        assert "data-settings-first-run" in client.get("/ui/settings").text
        answer = _apply(client, csrf, _ONE_TARGET).text
    finally:
        mock.stop()
    revisions = _revisions()
    assert len(revisions) == 1
    history = answer[answer.index('<div id="settings-history"') :]
    assert history.startswith('<div id="settings-history" hx-swap-oob="true"')
    assert f'data-settings-revision="{revisions[0].id}"' in history
    assert "data-settings-history-empty" not in answer
    assert '<div id="settings-first-run" hx-swap-oob="true"></div>' in answer
    assert "data-settings-first-run" not in answer


def test_an_apply_that_changes_nothing_swaps_nothing_out_of_band() -> None:
    _seed_tenant()
    client, mock, csrf = _client()
    try:
        _apply(client, csrf, _ONE_TARGET)
        answer = _apply(client, csrf, _ONE_TARGET).text
    finally:
        mock.stop()
    assert len(_revisions()) == 1
    assert "data-settings-no-change" in answer
    assert "hx-swap-oob" not in answer


def test_a_failed_history_read_after_an_apply_keeps_the_confirmation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The apply is saved, so a failed history read still shows its result."""

    async def _fail(*_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
        raise OperationalError("SELECT 1", {}, Exception("the database went away"))

    _seed_tenant()
    client, mock, csrf = _client()
    monkeypatch.setattr("meho_backplane.ui.routes.settings.list_history", _fail)
    try:
        response = _apply(client, csrf, _ONE_TARGET)
    finally:
        mock.stop()
    assert response.status_code == 200
    assert "data-settings-applied" in response.text
    assert "hx-swap-oob" not in response.text
    assert len(_revisions()) == 1


# --- The preview shows the rows of the CLI ---------------------------------


def test_the_preview_shows_the_rows_of_the_api_diff() -> None:
    _seed_tenant()
    _seed_target()
    client, mock, csrf = _client()
    try:
        response = _preview(client, csrf, _ONE_TARGET)
    finally:
        mock.stop()
    assert response.status_code == 200
    rendered = _rendered_rows(response.text)
    # The table's columns: change, part, tenant, name, details.
    assert ["added", "Target", str(_TENANT), "alpha"] == rendered[0][:4]
    assert ["not in file", "Target", str(_TENANT), "existing", ""] in rendered
    assert _target_names() == {"existing"}


def test_rows_match_the_fixture_the_cli_reads() -> None:
    """``meho settings import`` prints these rows for the same diff (render_test in the CLI)."""
    diff = json.loads((_CLI_TESTDATA / "preview_diff.json").read_text())
    rows = json.loads((_CLI_TESTDATA / "preview_rows.json").read_text())
    assert diff_rows(diff) == rows


# --- Export ----------------------------------------------------------------


def test_export_downloads_the_file() -> None:
    _seed_tenant()
    _seed_target()
    client, mock, _csrf = _client()
    try:
        page = client.get("/ui/settings")
        response = client.get("/ui/settings/export")
    finally:
        mock.stop()
    assert 'href="/ui/settings/export"' in page.text
    assert response.status_code == 200
    assert response.headers["content-disposition"] == 'attachment; filename="meho-settings.yaml"'
    assert yaml.safe_load(response.text)["spec"]["tenants"][0]["targets"][0]["name"] == "existing"


def test_a_refused_export_shows_the_sentences() -> None:
    _seed_tenant()
    now = datetime.now(UTC)
    asyncio.run(
        _in_session(
            TargetORM(
                id=uuid.uuid4(),
                tenant_id=_TENANT,
                name="leaky",
                aliases=[],
                product=_PRODUCT,
                host="h.example.test",
                auth_model="shared_service_account",
                vpn_required=False,
                extras={"password": "hunter2"},
                created_at=now,
                updated_at=now,
            )
        )
    )
    client, mock, _csrf = _client()
    try:
        response = client.get("/ui/settings/export")
    finally:
        mock.stop()
    assert response.status_code == 409
    assert "data-settings-export-refused" in response.text
    assert "hunter2" not in response.text
