# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the Connectors UI surface.

Initiative #340 (G10.3 Connectors + Targets UI), Task #873 (G10.3-T1).
The acceptance criteria on issue #873 are:

* ``/ui/connectors`` lists tenant targets (name, aliases, product,
  host, auth_model, vpn icon, last_probed_at relative, status); HTMX
  column-sort + product filter re-render the table.
* ``/ui/connectors/<name>`` shows the full row + fingerprint card +
  recent-ops + the available-operations matrix grouped by
  ``operation_group`` (collapsed; expandable) with ``when_to_use``
  subtitles + per-op ``safety_level`` + ``requires_approval``.
* Re-probe (tenant_admin) POSTs ``/api/v1/targets/{name}/probe`` and
  swaps the updated fingerprint card in place; failure shows the
  probe ``reason`` in an alert.
* Recent-ops card live-updates via the SSE feed filtered to
  ``target=<name>``.
* Cross-tenant isolation: a target/op from another tenant never
  renders.
* ``ruff`` + ``mypy`` clean; ``pytest -n auto
  backend/tests/test_ui_connectors_view.py`` passes.

Suite shape:

* :func:`_build_app` constructs a minimal FastAPI app wired the
  same way :mod:`backend.tests.test_ui_topology_table._build_app`
  does (UI session + CSRF middlewares, BFF auth router, UI router).
* :func:`_seed_session_sync` writes a ``web_session`` row with a
  real Keycloak-minted access token (signed by the test JWKS) so
  the role-probe / re-probe deps can re-verify the token and pick
  up the right :class:`TenantRole`.
* :func:`_FakeConnector` is a minimal :class:`Connector` subclass
  registered via :func:`register_connector_v2` so the re-probe
  path resolves a known impl and returns a deterministic
  :class:`FingerprintResult`.
"""

from __future__ import annotations

import asyncio
import html
import json
import os
import re
import shutil
import subprocess
import threading
import uuid
import warnings
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import hvac.exceptions
import pytest
import requests.exceptions
import respx
import structlog.testing
from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException, status
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from sqlalchemy import select
from starlette.exceptions import HTTPException as StarletteHTTPException

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.auth.store_errors import log_holds_store_text
from meho_backplane.connectors._shared import credential_backend
from meho_backplane.connectors._shared.fingerprint import (
    SECRET_READ_CAUGHT_MESSAGE,
    CaughtSecretReadError,
    unreachable_fingerprint,
)
from meho_backplane.connectors._shared.vault_creds import (
    VaultCredentialsReadError,
    load_basic_credentials,
    load_vault_secret_data,
)
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import (
    clear_registry,
    register_connector_v2,
)
from meho_backplane.connectors.schemas import FingerprintResult
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import (
    AuditEventClass,
    AuditLog,
    EndpointDescriptor,
    OperationGroup,
    Tenant,
    TenantOperationSetting,
)
from meho_backplane.db.models import (
    Target as TargetORM,
)
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.settings import get_settings
from meho_backplane.targets.high_risk import HIGH_RISK_SOURCE_DESCRIPTION
from meho_backplane.ui.auth import SESSION_COOKIE_NAME, UISessionMiddleware
from meho_backplane.ui.auth import build_router as build_ui_auth_router
from meho_backplane.ui.auth.errors import ui_session_expired_exception_handler
from meho_backplane.ui.auth.flow import (
    clear_discovery_cache,
    reset_verifier_store_for_testing,
)
from meho_backplane.ui.auth.middleware import UISessionContext
from meho_backplane.ui.auth.refresh import SESSION_EXPIRED_DETAIL
from meho_backplane.ui.auth.session_store import (
    create_session,
    reset_fernet_cache_for_testing,
)
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRFMiddleware, mint_csrf_token
from meho_backplane.ui.error_pages import web_http_exception_handler, web_server_error_handler
from meho_backplane.ui.paths import static_root_dir
from meho_backplane.ui.routes import build_router as build_ui_router
from meho_backplane.ui.routes.connectors.probe import TargetProbeFailedError
from meho_backplane.ui.templating import reset_templating_for_testing
from tests._log_marker import SYSTEM_TEXT, as_uvicorn_serves, marker_check, system_text_error
from tests._oidc_jwt_helpers import (
    AUDIENCE as _DEFAULT_AUDIENCE,
)
from tests._oidc_jwt_helpers import (
    ISSUER as _DEFAULT_ISSUER,
)
from tests._oidc_jwt_helpers import (
    make_rsa_keypair as _make_rsa_keypair,
)
from tests._oidc_jwt_helpers import (
    mint_token as _mint_token,
)
from tests._oidc_jwt_helpers import (
    mock_discovery_and_jwks as _mock_discovery_and_jwks,
)
from tests._oidc_jwt_helpers import (
    public_jwks as _public_jwks,
)
from tests._ui_role_helpers import allow_ui_operator_role
from tests._vault_fakes import install_fake_client


@pytest.fixture(autouse=True)
def _ui_operator_role(monkeypatch: pytest.MonkeyPatch) -> None:
    """The console pages under test sit behind the ``operator`` role check."""
    allow_ui_operator_role(monkeypatch)


# ---------------------------------------------------------------------------
# Fixtures + helpers
# ---------------------------------------------------------------------------

_BACKPLANE_URL = "https://meho.test"

# Two stable tenant ids -- shape matches the topology suite so the
# cross-tenant isolation assertion has concrete state to lean on.
_TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
_TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")

# Stable operator subs.
_OP_OPERATOR = "op-operator"
_OP_ADMIN = "op-admin"


@pytest.fixture(autouse=True)
def _bff_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin chassis + BFF env vars for every test.

    Mirrors :func:`backend.tests.test_ui_memory_list._bff_env` /
    :func:`backend.tests.test_ui_topology_table._bff_env` so the
    chassis Keycloak / Vault / DB / encryption-key baseline is
    identical across the UI test surface. Cache + global-state
    resets on both setup + teardown so a failing test cannot leak
    ``_TEMPLATES`` / session-engine state into the next case.
    """
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _DEFAULT_ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _DEFAULT_AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", _BACKPLANE_URL)
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "test-client-secret")
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()
    yield
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()


@pytest.fixture(autouse=True)
def _empty_connector_registry() -> Iterator[None]:
    """Reset the v2 connector registry between tests.

    The detail + probe paths consult the v2 registry to pick a
    connector class. A test that registers a fake connector must not
    leak that registration into the next test.
    """
    clear_registry()
    yield
    clear_registry()


def _build_app() -> FastAPI:
    """Construct a minimal FastAPI app wired for the connectors UI tests."""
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


def _seed_tenant(tenant_id: uuid.UUID, slug: str) -> None:
    """Insert one ``tenant`` row so the target FK resolves."""

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(Tenant(id=tenant_id, slug=slug, name=f"Tenant {slug}"))

    asyncio.run(_do())


def _seed_target(
    *,
    tenant_id: uuid.UUID,
    name: str,
    product: str = "vmware",
    host: str = "host.example.test",
    aliases: list[str] | None = None,
    fingerprint: dict[str, Any] | None = None,
    vpn_required: bool = False,
    updated_at: datetime | None = None,
    deleted_at: datetime | None = None,
) -> uuid.UUID:
    """Insert one ``targets`` row and return its id.

    Pass ``deleted_at`` to seed a soft-deleted tombstone (the state a
    ``DELETE /api/v1/targets/{name}`` leaves behind).
    """
    target_id = uuid.uuid4()
    now = updated_at if updated_at is not None else datetime.now(UTC)

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                TargetORM(
                    id=target_id,
                    tenant_id=tenant_id,
                    name=name,
                    aliases=aliases or [],
                    product=product,
                    host=host,
                    port=None,
                    fqdn=None,
                    secret_ref=None,
                    auth_model="shared_service_account",
                    vpn_required=vpn_required,
                    extras={},
                    notes=None,
                    fingerprint=fingerprint,
                    preferred_impl_id=None,
                    created_at=now,
                    updated_at=now,
                    deleted_at=deleted_at,
                ),
            )

    asyncio.run(_do())
    return target_id


def _seed_audit_row(
    *,
    tenant_id: uuid.UUID,
    target_id: uuid.UUID,
    method: str = "GET",
    path: str = "/api/v1/example",
    status_code: int = 200,
    occurred_at: datetime | None = None,
    event_class: AuditEventClass = AuditEventClass.OPERATION_EXECUTION,
    payload: dict[str, Any] | None = None,
) -> None:
    """Insert one ``audit_log`` row associated with *target_id*."""

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                AuditLog(
                    id=uuid.uuid4(),
                    occurred_at=occurred_at or datetime.now(UTC),
                    operator_sub="op-1",
                    method=method,
                    path=path,
                    status_code=status_code,
                    request_id=uuid.uuid4(),
                    duration_ms=Decimal("12.50"),
                    payload=payload or {},
                    tenant_id=tenant_id,
                    target_id=target_id,
                    event_class=event_class.value,
                ),
            )

    asyncio.run(_do())


def _seed_group_and_op(
    *,
    tenant_id: uuid.UUID | None,
    product: str,
    version: str,
    impl_id: str,
    group_key: str,
    group_name: str,
    when_to_use: str,
    op_id: str,
    summary: str = "test op",
    safety_level: str = "safe",
    requires_approval: bool = False,
    review_status: str = "enabled",
    is_enabled: bool = True,
) -> tuple[uuid.UUID, uuid.UUID]:
    """Seed one ``operation_group`` row + one ``endpoint_descriptor`` row."""
    group_id = uuid.uuid4()
    desc_id = uuid.uuid4()

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                OperationGroup(
                    id=group_id,
                    tenant_id=tenant_id,
                    product=product,
                    version=version,
                    impl_id=impl_id,
                    group_key=group_key,
                    name=group_name,
                    when_to_use=when_to_use,
                    review_status=review_status,
                ),
            )
            session.add(
                EndpointDescriptor(
                    id=desc_id,
                    tenant_id=tenant_id,
                    product=product,
                    version=version,
                    impl_id=impl_id,
                    op_id=op_id,
                    source_kind="typed",
                    summary=summary,
                    group_id=group_id,
                    safety_level=safety_level,
                    requires_approval=requires_approval,
                    is_enabled=is_enabled,
                ),
            )

    asyncio.run(_do())
    return group_id, desc_id


def _seed_tenant_operation_setting(
    *,
    tenant_id: uuid.UUID,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
    enabled: bool,
) -> None:
    """Seed one tenant's own on/off choice for one built-in operation (#5029)."""

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                TenantOperationSetting(
                    tenant_id=tenant_id,
                    product=product,
                    version=version,
                    impl_id=impl_id,
                    op_id=op_id,
                    enabled=enabled,
                    set_by_sub="test-operator",
                    set_at=datetime.now(UTC),
                ),
            )

    asyncio.run(_do())


def _seed_session_sync(
    *,
    tenant_id: uuid.UUID,
    access_token: str = "unused",
    operator_sub: str = _OP_OPERATOR,
    lifetime: timedelta = timedelta(hours=1),
) -> uuid.UUID:
    """Create a ``web_session`` row carrying *access_token* and return its UUID."""

    async def _do() -> uuid.UUID:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            decrypted = await create_session(
                session,
                operator_sub=operator_sub,
                tenant_id=tenant_id,
                access_token=access_token,
                refresh_token="refresh-token-plaintext",
                lifetime=lifetime,
            )
            return decrypted.id

    return asyncio.run(_do())


def _make_keypair_and_jwks() -> tuple[Any, dict[str, Any]]:
    """Mint a stable RSA-2048 keypair + the matching JWKS document."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        keypair = _make_rsa_keypair("ui-connectors-test-kid")
    return keypair, _public_jwks(keypair)


def _authenticated_client(session_id: uuid.UUID) -> TestClient:
    """Return a TestClient with the session cookie pre-set (no JWKS mock)."""
    client = TestClient(_build_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    return client


def _operator_client() -> tuple[TestClient, respx.MockRouter]:
    """Client whose session lifts to the ``operator`` role (JWKS mocked).

    The recent-ops card and its fragment need ``operator`` or higher
    (#3758), so tests that read them use this client. The caller stops
    ``mock`` when done.
    """
    client, mock, _csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
    )
    return client, mock


def _authenticated_client_with_role_jwks(
    *,
    tenant_id: uuid.UUID,
    operator_sub: str,
    role: TenantRole,
) -> tuple[TestClient, respx.MockRouter, str]:
    """Return a TestClient + respx mock + csrf token for the role-gated routes.

    The role probe + ``resolve_operator_or_403`` deps re-validate the
    BFF session's access token through the JWT chain; the chain needs
    the JWKS endpoint mocked for the test to resolve cleanly. The
    caller enters ``mock`` as a context manager.
    """
    keypair, jwks = _make_keypair_and_jwks()
    access_token = _mint_token(
        keypair,
        sub=operator_sub,
        tenant_id=str(tenant_id),
        tenant_role=role.value,
    )
    session_id = _seed_session_sync(
        tenant_id=tenant_id,
        access_token=access_token,
        operator_sub=operator_sub,
    )
    mock = respx.mock(assert_all_called=False)
    mock.start()
    _mock_discovery_and_jwks(mock, jwks)
    client = TestClient(_build_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    csrf_token = mint_csrf_token(str(session_id))
    client.cookies.set(CSRF_COOKIE_NAME, csrf_token)
    return client, mock, csrf_token


def _csrf_headers(token: str) -> dict[str, str]:
    """Headers for an HTMX state-changing request -- CSRF + HX-Request."""
    return {"X-CSRF-Token": token, "HX-Request": "true"}


# ---------------------------------------------------------------------------
# Fake connector for re-probe path resolution
# ---------------------------------------------------------------------------


class _FakeConnector(Connector):
    """Deterministic :class:`Connector` subclass for the re-probe tests.

    Returns a stable :class:`FingerprintResult` so assertions can check
    that the re-probe persisted the expected shape. Registered via
    :func:`register_connector_v2` in the tests that exercise the probe
    path; the autouse ``_empty_connector_registry`` fixture clears
    every registration between tests.

    ``supported_version_range = None`` makes the connector advertise
    "any version" so the resolver's specificity ladder picks it for
    every target carrying ``product == 'fakeprod'`` regardless of the
    target's cached fingerprint shape -- crucial for the re-probe
    happy-path test that exercises the never-probed branch (the
    target has no fingerprint yet; the resolver must still match).
    """

    product = "fakeprod"
    version = "1.0"
    impl_id = "fakeprod"
    supported_version_range = None

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        return FingerprintResult(
            vendor="FakeVendor",
            product="fakeprod",
            version="1.0",
            build="fake-build-42",
            reachable=True,
            probed_at=datetime.now(UTC),
            probe_method="test",
        )

    async def probe(self, target: Any) -> Any:  # pragma: no cover - unused
        raise NotImplementedError

    async def execute(  # pragma: no cover - unused
        self,
        target: Any,
        op_id: str,
        params: dict[str, Any],
    ) -> Any:
        raise NotImplementedError


class _NoConnectorMatchTarget:  # pragma: no cover - never instantiated
    """Sentinel for the no_connector branch -- we register no class."""


# ---------------------------------------------------------------------------
# Authentication boundary
# ---------------------------------------------------------------------------


def test_list_unauthenticated_redirects_to_login() -> None:
    """``GET /ui/connectors`` without a session 302s to the BFF login."""
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/connectors")
    assert response.status_code == 302
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")


def test_detail_unauthenticated_redirects_to_login() -> None:
    """``GET /ui/connectors/<name>`` without a session 302s to login."""
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/connectors/some-target")
    assert response.status_code == 302
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")


# ---------------------------------------------------------------------------
# List view -- full page + HTMX fragment + empty state
# ---------------------------------------------------------------------------


def test_list_full_page_renders_seeded_targets() -> None:
    """``GET /ui/connectors`` with a session renders the full page + rows."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="vmware-prod", product="vmware")
    _seed_target(tenant_id=_TENANT_A, name="vmware-dev", product="vmware")

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors")
    assert response.status_code == 200, response.text
    body = response.text
    # G0.15-T10 #1218 -- page title uses the backend taxonomy "Targets"
    # so the noun on the page matches the row's underlying table; the
    # sidebar label also says "Targets"; the web address stays
    # /ui/connectors.
    assert "<title>Targets" in body
    # Menu: "Targets" links to /ui/connectors, "Connectors" to the registry.
    assert re.search(r'href="/ui/connectors"[^>]*>(?:(?!</a>).)*?Targets', body, re.S)
    assert re.search(r'href="/ui/connectors/registry"[^>]*>(?:(?!</a>).)*?Connectors', body, re.S)
    assert "Connector Registry" not in body
    assert 'aria-label="Filter targets"' in body
    assert 'aria-label="Filter connectors"' not in body
    assert "vmware-prod" in body
    assert "vmware-dev" in body
    # Sidebar link to /ui/connectors carries the active highlight.
    assert 'href="/ui/connectors"' in body
    # Product filter dropdown contains the seeded product.
    assert "All products" in body
    assert ">vmware<" in body
    # CSRF cookie set by the route.
    assert CSRF_COOKIE_NAME in response.cookies


def test_list_row_identity_cell_is_visible_link() -> None:
    """The target-name cell links to the detail with visible styling (#2463).

    The identity cell uses ``link link-primary`` (not the hover-only
    ``link link-hover`` that rendered as plain text), matching the trailing
    View button's target -- the page-nav list-surface convention.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="vmware-prod", product="vmware")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors")
    assert response.status_code == 200, response.text
    body = response.text
    # Visible identity link on the target-name cell (the row's identity
    # cell no longer uses the hover-only style; the sort-header controls
    # keep link-hover and are out of scope).
    assert 'class="link link-primary font-mono"' in body
    # Both the identity link and the trailing View button hit the detail URL.
    assert body.count('href="/ui/connectors/vmware-prod"') == 2


def test_list_shows_the_high_risk_mark() -> None:
    """A secret-store target is MEHO's own: its row has the "high risk" badge."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="store", product="vault")
    _seed_target(tenant_id=_TENANT_A, name="vmware-prod", product="vmware")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors")
    assert response.status_code == 200, response.text
    rows = re.findall(r"<tr data-target-name=\"([^\"]+)\">(.*?)</tr>", response.text, re.S)
    marked = {name for name, row in rows if "high risk" in row}
    assert marked == {"store"}
    assert "Set by MEHO" in dict(rows)["store"]


def test_list_badge_of_a_keycloak_target_says_meho_applied_a_default() -> None:
    """A Keycloak target that is not MEHO's login system has MEHO's default mark.

    Its badge says that MEHO set the mark or applied a high-risk default, in the
    words of the source field, and not that the target is MEHO's own component.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="idp", product="keycloak", host="idp.example.test")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors")
    assert response.status_code == 200, response.text
    rows = dict(re.findall(r"<tr data-target-name=\"([^\"]+)\">(.*?)</tr>", response.text, re.S))
    row = html.unescape(rows["idp"])
    title = "Set by MEHO: MEHO set the mark itself or applied a high-risk default"
    assert "high risk" in row
    assert f'title="{title}"' in row
    assert "own components" not in row
    assert title.removeprefix("Set by MEHO: ") in HIGH_RISK_SOURCE_DESCRIPTION


_FAILED_PROBE: dict[str, Any] = {
    "vendor": "unknown",
    "product": "ssh",
    "reachable": False,
    "probed_at": "2026-01-01T00:00:00+00:00",
    "probe_method": "test",
    "reason": "connect_failed",
}


def _seed_call(
    *,
    tenant_id: uuid.UUID,
    target_id: uuid.UUID,
    result_status: str = "ok",
    event_class: AuditEventClass = AuditEventClass.OPERATION_EXECUTION,
) -> None:
    """One audit row of a run operation (``DISPATCH``) on *target_id*."""
    _seed_audit_row(
        tenant_id=tenant_id,
        target_id=target_id,
        method="DISPATCH",
        path="op.read",
        status_code=200 if result_status == "ok" else 500,
        event_class=event_class,
        payload={"result_status": result_status},
    )


def _never_answered_rows() -> dict[str, str]:
    """The target list's rows, by target name."""
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors")
    assert response.status_code == 200, response.text
    rows = re.findall(r"<tr data-target-name=\"([^\"]+)\">(.*?)</tr>", response.text, re.S)
    return dict(rows)


def test_list_marks_a_target_that_has_never_answered() -> None:
    """A failed probe and no good call: the row has the "never answered" badge.

    A target that was never probed, a target whose probe worked, and a target
    with one good call have no badge. These are no answer: a failed call, a
    good call of another tenant on the same id, a request row, and a change
    that stays inside MEHO (an annotation on the map) whose row names the
    target with the status 200.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    silent = _seed_target(tenant_id=_TENANT_A, name="silent", fingerprint=_FAILED_PROBE)
    _seed_call(tenant_id=_TENANT_A, target_id=silent, result_status="error")
    _seed_call(tenant_id=_TENANT_B, target_id=silent)
    _seed_audit_row(
        tenant_id=_TENANT_A,
        target_id=silent,
        status_code=200,
        event_class=AuditEventClass.LEGACY_REQUEST,
    )
    _seed_audit_row(
        tenant_id=_TENANT_A,
        target_id=silent,
        method="ANNOTATE",
        path="topology.annotate",
        status_code=200,
        payload={"result_status": "ok"},
    )
    answered = _seed_target(tenant_id=_TENANT_A, name="answered", fingerprint=_FAILED_PROBE)
    _seed_call(tenant_id=_TENANT_A, target_id=answered)
    _seed_target(tenant_id=_TENANT_A, name="never-probed")
    _seed_target(
        tenant_id=_TENANT_A,
        name="probed-ok",
        fingerprint={**_FAILED_PROBE, "reachable": True, "reason": None},
    )

    rows = _never_answered_rows()
    marked = {name for name, row in rows.items() if "data-never-answered" in row}
    assert marked == {"silent"}
    assert "never answered" in rows["silent"]
    assert "This target has never answered." in rows["silent"]


def test_a_good_call_from_before_the_audit_classes_counts() -> None:
    """A good call written before migration 0106 has the class ``legacy_request``."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="old", fingerprint=_FAILED_PROBE)
    _seed_call(tenant_id=_TENANT_A, target_id=target_id, event_class=AuditEventClass.LEGACY_REQUEST)

    assert "data-never-answered" not in _never_answered_rows()["old"]


def test_list_drops_the_mark_after_the_first_good_call() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="silent", fingerprint=_FAILED_PROBE)
    assert "data-never-answered" in _never_answered_rows()["silent"]

    _seed_call(tenant_id=_TENANT_A, target_id=target_id)

    assert "data-never-answered" not in _never_answered_rows()["silent"]


def test_detail_warns_for_a_target_that_has_never_answered() -> None:
    """The target page shows the warning until the first good call."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="silent", fingerprint=_FAILED_PROBE)
    _seed_call(tenant_id=_TENANT_A, target_id=target_id, result_status="error")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        before = client.get("/ui/connectors/silent")
    assert before.status_code == 200, before.text
    assert "data-never-answered" in before.text
    assert "This target has never answered." in before.text

    _seed_call(tenant_id=_TENANT_A, target_id=target_id)

    with respx.mock(assert_all_called=False):
        after = client.get("/ui/connectors/silent")
    assert after.status_code == 200, after.text
    assert "data-never-answered" not in after.text
    assert "This target has never answered." not in after.text


def _never_answered_slot(body: str) -> str:
    """The warning slot of the target page, up to the cards after it."""
    start = body.index('<div\n    id="never-answered-slot"')
    return body[start : body.index('<div class="grid gap-4', start)]


def test_reprobe_that_works_removes_the_warning_without_a_reload() -> None:
    """The warning reads itself again from the page after the card swap.

    The slot asks the target page again when the re-probe swaps the
    fingerprint card, and keeps only its own part of the answer. After a
    probe that works, that part has no warning.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod", cls=_FakeConnector)
    _seed_target(
        tenant_id=_TENANT_A,
        name="silent",
        product="fakeprod",
        fingerprint={**_FAILED_PROBE, "product": "fakeprod"},
    )
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        before = client.get("/ui/connectors/silent")
        probe = client.post("/ui/connectors/silent/probe", headers=_csrf_headers(csrf))
        after = client.get("/ui/connectors/silent", headers={"HX-Request": "true"})
    finally:
        mock.stop()
    assert before.status_code == 200, before.text
    slot = _never_answered_slot(before.text)
    assert "data-never-answered" in slot
    assert 'hx-get="/ui/connectors/silent"' in slot
    assert 'hx-trigger="htmx:afterSwap from:#fingerprint-card-slot"' in slot
    assert 'hx-select="#never-answered-slot"' in slot
    assert 'hx-swap="outerHTML"' in slot
    # The re-probe button sits in the card inside that slot, so the swap of
    # its answer fires the event there.
    card_slot = re.search(r'<div id="fingerprint-card-slot".*?</article>', before.text, re.S)
    assert card_slot is not None
    assert 'hx-post="/ui/connectors/silent/probe"' in card_slot.group(0)

    assert probe.status_code == 200, probe.text
    assert after.status_code == 200, after.text
    slot_after = _never_answered_slot(after.text)
    assert "data-never-answered" not in slot_after
    assert "This target has never answered." not in after.text


def test_list_handles_empty_inventory() -> None:
    """An empty tenant renders the "no targets" empty-state row."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors")
    assert response.status_code == 200, response.text
    assert "No targets match the current filter." in response.text


def test_list_excludes_soft_deleted_targets() -> None:
    """A soft-deleted target is absent from the console list (#2874).

    The list read filters ``deleted_at IS NULL`` — the same filter the
    resolver and the ``/api/v1/targets`` route apply — so a tombstone the
    API surfaces already hide never renders in the console either.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="live-target", product="vmware")
    _seed_target(
        tenant_id=_TENANT_A,
        name="deleted-target",
        product="vmware",
        deleted_at=datetime.now(UTC),
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors")
    assert response.status_code == 200, response.text
    body = response.text
    assert "live-target" in body
    assert "deleted-target" not in body


def test_list_product_dropdown_excludes_soft_deleted_only_product() -> None:
    """The product filter omits a product whose only carrier is a tombstone.

    ``_distinct_products`` filters ``deleted_at IS NULL`` too, so a
    product present solely on a soft-deleted target never appears as a
    selectable option (#2874).
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="live-vmware", product="vmware")
    _seed_target(
        tenant_id=_TENANT_A,
        name="dead-ssh",
        product="ssh",
        deleted_at=datetime.now(UTC),
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors")
    assert response.status_code == 200, response.text
    body = response.text
    assert ">vmware<" in body
    assert ">ssh<" not in body


def test_list_htmx_request_returns_fragment_only() -> None:
    """``HX-Request: true`` returns the ``_table_rows.html`` partial only."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="fragment-target", product="ssh")

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors", headers={"HX-Request": "true"})
    assert response.status_code == 200, response.text
    body = response.text
    # Fragment starts with <tbody> and has no <html>/<body> chrome.
    assert "<tbody" in body
    assert "<html" not in body.lower()
    assert "<title>" not in body.lower()
    assert "fragment-target" in body


# ---------------------------------------------------------------------------
# List view -- sort
# ---------------------------------------------------------------------------


def test_list_sort_by_name_ascending_is_default() -> None:
    """Default sort is name ascending -- ``apple`` before ``banana``."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="banana", product="p")
    _seed_target(tenant_id=_TENANT_A, name="apple", product="p")

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors")
    # Only the page body: the head names "apple-touch-icon".
    body = response.text.split("</head>", 1)[1]
    assert body.index("apple") < body.index("banana"), (
        "expected ascending name sort to place 'apple' before 'banana'"
    )


def test_list_sort_by_name_descending_inverts_order() -> None:
    """``dir=desc`` flips the order -- ``banana`` before ``apple``."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="apple", product="p")
    _seed_target(tenant_id=_TENANT_A, name="banana", product="p")

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors?sort=name&dir=desc")
    # Only the page body: the head names "apple-touch-icon".
    body = response.text.split("</head>", 1)[1]
    assert body.index("banana") < body.index("apple")


def test_list_sort_by_unknown_column_returns_422() -> None:
    """An out-of-enum ``sort`` value 422s at the HTTP boundary."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors?sort=bogus")
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# List view -- product filter
# ---------------------------------------------------------------------------


def test_list_filter_by_product_narrows_results() -> None:
    """``?product=ssh`` returns only ``ssh`` rows."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="ssh-keep", product="ssh")
    _seed_target(tenant_id=_TENANT_A, name="vmware-hide", product="vmware")

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors?product=ssh")
    body = response.text
    assert "ssh-keep" in body
    assert "vmware-hide" not in body


# ---------------------------------------------------------------------------
# List view -- cross-tenant isolation
# ---------------------------------------------------------------------------


def test_list_isolates_other_tenants_targets() -> None:
    """Tenant A's session never sees tenant B's targets in the table."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_target(tenant_id=_TENANT_A, name="tenant-a-only", product="ssh")
    _seed_target(tenant_id=_TENANT_B, name="tenant-b-secret", product="ssh")

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors")
    body = response.text
    assert "tenant-a-only" in body
    assert "tenant-b-secret" not in body


# ---------------------------------------------------------------------------
# Detail view -- properties + recent ops + ops matrix
# ---------------------------------------------------------------------------


def test_detail_renders_target_properties_and_aliases() -> None:
    """The detail page surfaces the full target row."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(
        tenant_id=_TENANT_A,
        name="vmware-prod",
        product="vmware",
        host="vcenter.example.test",
        aliases=["vc-prod", "vsphere-prod"],
        vpn_required=True,
    )

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/vmware-prod")
    assert response.status_code == 200, response.text
    body = response.text
    assert "vmware-prod" in body
    assert "vcenter.example.test" in body
    assert "vc-prod" in body
    assert "vsphere-prod" in body
    # VPN icon (lock) renders.
    assert "&#x1F512;" in body or "\U0001f512" in body
    # Breadcrumb back to the list.
    assert 'href="/ui/connectors"' in body


def test_detail_resolves_target_by_alias() -> None:
    """Looking up the target by an alias resolves the same row."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(
        tenant_id=_TENANT_A,
        name="canonical-name",
        product="ssh",
        aliases=["alias-1"],
    )

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/alias-1")
    assert response.status_code == 200, response.text
    assert "canonical-name" in response.text


def test_detail_returns_404_for_unknown_target() -> None:
    """An unknown target name returns 404."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/nonexistent")
    assert response.status_code == 404


def test_detail_isolates_other_tenants_target() -> None:
    """A target belonging to tenant B is invisible to tenant A's session."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_target(tenant_id=_TENANT_B, name="tenant-b-target", product="ssh")

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/tenant-b-target")
    # Cross-tenant target name surfaces as 404 with the resolver's
    # ``no_target`` shape, never as a successful 200 rendering the
    # other tenant's row contents (host, fingerprint, ops, ...).
    assert response.status_code == 404
    # Negative: the rendered body must NOT contain the target's host
    # or product specifics from tenant B -- the only echo of the
    # name is the resolver's diagnostic detail (``"query": "tenant-b-target"``),
    # which is acceptable (the operator typed the name; the resolver
    # is allowed to echo it back).
    assert "host.example.test" not in response.text


def test_detail_renders_recent_ops_for_target() -> None:
    """The detail page surfaces the last 10 audit_log rows for the target."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="audited-target", product="ssh")
    _seed_audit_row(
        tenant_id=_TENANT_A,
        target_id=target_id,
        method="POST",
        path="/api/v1/operations/call",
        status_code=200,
    )

    client, mock = _operator_client()
    try:
        response = client.get("/ui/connectors/audited-target")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    body = response.text
    assert "Recent operations" in body
    # The card is server-rendered: the row's method and path are in the HTML.
    assert "POST" in body
    assert "/api/v1/operations/call" in body


def test_detail_loads_recent_ops_refresh_script() -> None:
    """The detail page loads the shared refresh script, not a live-feed controller (#3758)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="ordered-target", product="ssh")

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/ordered-target")
    assert response.status_code == 200, response.text
    body = response.text
    assert '<script src="/ui/static/src/app/recent-ops-refresh.js" defer></script>' in body
    assert "connectors-feed.js" not in body
    assert "connectorsRecentOps" not in body


def test_detail_recent_ops_lists_only_operation_rows() -> None:
    """Decision and request wrapper rows stay off the card (class filter, #3758)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="class-target", product="ssh")
    _seed_audit_row(tenant_id=_TENANT_A, target_id=target_id, path="vsphere.vm.list")
    _seed_audit_row(
        tenant_id=_TENANT_A,
        target_id=target_id,
        path="/api/v1/wrapper-row",
        event_class=AuditEventClass.LEGACY_REQUEST,
    )
    _seed_audit_row(
        tenant_id=_TENANT_A,
        target_id=target_id,
        path="approval.decision",
        event_class=AuditEventClass.APPROVAL_DECISION,
    )

    client, mock = _operator_client()
    try:
        response = client.get("/ui/connectors/class-target/recent-operations")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    body = response.text
    assert "vsphere.vm.list" in body
    assert "/api/v1/wrapper-row" not in body
    assert "approval.decision" not in body


def test_recent_ops_fragment_renders_card_bounded_to_ten() -> None:
    """The refresh fragment is the card alone, newest first, at most 10 rows."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="busy-target", product="ssh")
    base = datetime.now(UTC)
    for index in range(12):
        _seed_audit_row(
            tenant_id=_TENANT_A,
            target_id=target_id,
            path=f"op.number.{index:02d}",
            occurred_at=base + timedelta(seconds=index),
        )

    client, mock = _operator_client()
    try:
        response = client.get("/ui/connectors/busy-target/recent-operations")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    body = response.text
    assert "<html" not in body
    assert 'id="recent-ops-card"' in body
    assert 'data-refresh-url="/ui/connectors/busy-target/recent-operations"' in body
    assert "Updated" in body
    assert "live" not in body
    assert body.count("<li ") == 10
    assert "op.number.11" in body
    assert "op.number.01" not in body
    assert body.index("op.number.11") < body.index("op.number.02")


def test_recent_ops_fragment_404s_for_another_tenants_target() -> None:
    """The fragment resolves the target in the session tenant only."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    target_id = _seed_target(tenant_id=_TENANT_B, name="b-only", product="ssh")
    _seed_audit_row(tenant_id=_TENANT_B, target_id=target_id, path="tenant.b.secret.op")

    client, mock = _operator_client()
    try:
        response = client.get("/ui/connectors/b-only/recent-operations")
    finally:
        mock.stop()
    assert response.status_code == 404
    assert "tenant.b.secret.op" not in response.text


def test_recent_ops_fragment_requires_a_session() -> None:
    """Without a console session the fragment is not served."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="anon-target", product="ssh")

    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get("/ui/connectors/anon-target/recent-operations")
    assert response.status_code in (302, 401)


def test_recent_ops_fragment_403s_for_read_only_role() -> None:
    """A ``read_only`` session gets the notice card at 403, never the rows (#3758).

    Audit rows need the ``operator`` role, the same minimum the audit
    API applies. The notice carries no refresh URL, so the page script
    does not keep polling a fragment that would 403.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="ro-target", product="ssh")
    _seed_audit_row(tenant_id=_TENANT_A, target_id=target_id, path="op.hidden.from.read.only")

    client, mock, _csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub="op-read-only",
        role=TenantRole.READ_ONLY,
    )
    try:
        response = client.get("/ui/connectors/ro-target/recent-operations")
    finally:
        mock.stop()
    assert response.status_code == 403, response.text
    body = response.text
    assert 'id="recent-ops-card"' in body
    assert "data-recent-ops-forbidden" in body
    assert "data-refresh-url" not in body
    assert "op.hidden.from.read.only" not in body


def test_detail_hides_recent_ops_for_read_only_role() -> None:
    """The detail page renders for ``read_only``, with the notice instead of rows."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="ro-page", product="ssh")
    _seed_audit_row(tenant_id=_TENANT_A, target_id=target_id, path="op.hidden.from.read.only")

    client, mock, _csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub="op-read-only",
        role=TenantRole.READ_ONLY,
    )
    try:
        response = client.get("/ui/connectors/ro-page")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    body = response.text
    assert "Recent operations" in body
    assert "data-recent-ops-forbidden" in body
    assert "data-refresh-url" not in body
    assert "op.hidden.from.read.only" not in body


def test_detail_ignores_a_session_supplied_in_the_request_body() -> None:
    """The role check uses the cookie session only, never one sent in the body.

    The cookie session is ``read_only`` in tenant A. The request body
    carries an ``operator`` session from tenant B. The page must still
    render the notice and no audit rows.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    target_id = _seed_target(tenant_id=_TENANT_A, name="body-target", product="ssh")
    _seed_audit_row(tenant_id=_TENANT_A, target_id=target_id, path="op.hidden.from.read.only")

    keypair, jwks = _make_keypair_and_jwks()
    read_only_session = _seed_session_sync(
        tenant_id=_TENANT_A,
        access_token=_mint_token(
            keypair,
            sub="op-read-only",
            tenant_id=str(_TENANT_A),
            tenant_role=TenantRole.READ_ONLY.value,
        ),
        operator_sub="op-read-only",
    )
    other_session = _seed_session_sync(
        tenant_id=_TENANT_B,
        access_token=_mint_token(
            keypair,
            sub="op-other-tenant",
            tenant_id=str(_TENANT_B),
            tenant_role=TenantRole.OPERATOR.value,
        ),
        operator_sub="op-other-tenant",
    )
    with respx.mock(assert_all_called=False) as mock:
        _mock_discovery_and_jwks(mock, jwks)
        client = _authenticated_client(read_only_session)
        response = client.request(
            "GET",
            "/ui/connectors/body-target",
            json={
                "session_id": str(other_session),
                "operator_sub": "op-other-tenant",
                "tenant_id": str(_TENANT_B),
            },
        )
    assert response.status_code == 200, response.text
    body = response.text
    assert "data-recent-ops-forbidden" in body
    assert "data-refresh-url" not in body
    assert "op.hidden.from.read.only" not in body


def test_recent_ops_fragment_renders_for_tenant_admin_role() -> None:
    """``tenant_admin`` is above the minimum and sees the rows."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="admin-target", product="ssh")
    _seed_audit_row(tenant_id=_TENANT_A, target_id=target_id, path="op.admin.sees")

    client, mock, _csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get("/ui/connectors/admin-target/recent-operations")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    assert "op.admin.sees" in response.text
    assert 'data-refresh-url="/ui/connectors/admin-target/recent-operations"' in response.text


def test_recent_ops_fragment_403s_when_the_role_lift_fails() -> None:
    """A session whose token cannot be verified is treated as below ``operator``."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="nolift-target", product="ssh")
    _seed_audit_row(tenant_id=_TENANT_A, target_id=target_id, path="op.hidden.without.lift")

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/nolift-target/recent-operations")
    assert response.status_code == 403
    assert "op.hidden.without.lift" not in response.text


def test_detail_isolates_recent_ops_from_other_tenants() -> None:
    """Audit rows under another tenant's target id never seed into the card."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    target_id = _seed_target(tenant_id=_TENANT_A, name="shared-name", product="ssh")
    # An audit row carrying a target_id from tenant B but bound to
    # tenant_id=tenant_B should never surface on tenant A's detail page
    # even though tenant A has its own target with the same name.
    _seed_audit_row(
        tenant_id=_TENANT_B,
        target_id=target_id,  # same id, wrong tenant on the audit row
        method="DELETE",
        path="/api/v1/secret-action",
    )

    client, mock = _operator_client()
    try:
        response = client.get("/ui/connectors/shared-name")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    assert "/api/v1/secret-action" not in response.text


def test_detail_renders_ops_matrix_when_connector_resolves() -> None:
    """A target whose fingerprint resolves to a connector shows the ops matrix."""
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(
        product="fakeprod",
        version="1.0",
        impl_id="fakeprod",
        cls=_FakeConnector,
    )
    _seed_target(
        tenant_id=_TENANT_A,
        name="fp-target",
        product="fakeprod",
        fingerprint={"version": "1.0"},
    )
    _seed_group_and_op(
        tenant_id=None,  # global / built-in
        product="fakeprod",
        version="1.0",
        impl_id="fakeprod",
        group_key="vm-lifecycle",
        group_name="VM lifecycle",
        when_to_use="When you need to start, stop, or query VM state.",
        op_id="fakeprod.vm.start",
        summary="Start a VM",
        safety_level="dangerous",
        requires_approval=True,
    )

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/fp-target")
    assert response.status_code == 200, response.text
    body = response.text
    # Group name surfaces.
    assert "VM lifecycle" in body
    # when_to_use subtitle surfaces.
    assert "When you need to start" in body
    # The per-op row surfaces op_id + safety_level badge + approval flag.
    assert "fakeprod.vm.start" in body
    assert "dangerous" in body
    assert "approval" in body
    # Resolved connector_id rendered.
    assert "fakeprod-1.0" in body


def _seed_fakeprod_target_with_group(*, review_status: str, is_enabled: bool) -> None:
    """One resolvable target plus one built-in group with one operation."""
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod", cls=_FakeConnector)
    _seed_target(
        tenant_id=_TENANT_A,
        name="fp-target",
        product="fakeprod",
        fingerprint={"version": "1.0"},
    )
    _seed_group_and_op(
        tenant_id=None,
        product="fakeprod",
        version="1.0",
        impl_id="fakeprod",
        group_key="vm-lifecycle",
        group_name="VM lifecycle",
        when_to_use="When you need to start, stop, or query VM state.",
        op_id="fakeprod.vm.start",
        review_status=review_status,
        is_enabled=is_enabled,
    )


def test_detail_ops_matrix_shows_a_tenant_enabled_op_in_a_disabled_group() -> None:
    """#5029 -- a tenant turned an operation on inside a group that is off
    install-wide. Discovery lists the group for that tenant, so the console
    operations table must show it too."""
    _seed_fakeprod_target_with_group(review_status="disabled", is_enabled=False)
    _seed_tenant_operation_setting(
        tenant_id=_TENANT_A,
        product="fakeprod",
        version="1.0",
        impl_id="fakeprod",
        op_id="fakeprod.vm.start",
        enabled=True,
    )

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/fp-target")
    assert response.status_code == 200, response.text
    assert "VM lifecycle" in response.text
    assert "fakeprod.vm.start" in response.text


def test_detail_ops_matrix_hides_a_group_the_tenant_turned_off() -> None:
    """#5029 -- a tenant turned the only operation of an enabled group off
    for itself. The group and the operation leave that tenant's console
    operations table; the install default is unchanged."""
    _seed_fakeprod_target_with_group(review_status="enabled", is_enabled=True)
    _seed_tenant_operation_setting(
        tenant_id=_TENANT_A,
        product="fakeprod",
        version="1.0",
        impl_id="fakeprod",
        op_id="fakeprod.vm.start",
        enabled=False,
    )

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/fp-target")
    assert response.status_code == 200, response.text
    assert "VM lifecycle" not in response.text
    assert "fakeprod.vm.start" not in response.text


def test_detail_renders_ambiguous_connector_alert_when_resolver_returns_ambiguous() -> None:
    """The matrix slot shows an alert when two impls tie on tie-break."""
    _seed_tenant(_TENANT_A, "tenant-a")

    # Two connectors registered for the same (product, version) with no
    # tie-breaker -- the resolver returns ambiguous_connector.
    class _FakeAlt(Connector):
        product = "fakeprod"
        version = "1.0"
        impl_id = "fakeprod-alt"
        supported_version_range = None

        async def fingerprint(
            self, target: Any, operator: Any = None
        ) -> FingerprintResult:  # pragma: no cover
            raise NotImplementedError

        async def probe(self, target: Any) -> Any:  # pragma: no cover
            raise NotImplementedError

        async def execute(  # pragma: no cover
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> Any:
            raise NotImplementedError

    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod", cls=_FakeConnector)
    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod-alt", cls=_FakeAlt)
    _seed_target(
        tenant_id=_TENANT_A,
        name="ambig",
        product="fakeprod",
        fingerprint={"version": "1.0"},
    )

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/ambig")
    assert response.status_code == 200, response.text
    body = response.text
    assert "Ambiguous connector resolution" in body


def test_detail_renders_no_connector_alert_when_no_match() -> None:
    """The matrix slot shows the no-connector alert when registry is empty."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(
        tenant_id=_TENANT_A,
        name="no-fp",
        product="unknown-product",
        fingerprint={"version": "1.0"},
    )

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/no-fp")
    assert response.status_code == 200, response.text
    body = response.text
    assert "No matching connector" in body


def test_detail_no_connector_product_mismatch_surfaces_edit_delete_hint() -> None:
    """G0.15-T10 #1218 -- the ``product_mismatch`` branch surfaces the
    Edit / Delete remediation + the valid-products enum.

    Target's product slug (``unknown-product``) doesn't match any
    registered connector, so re-probing would re-dispatch through the
    same resolver with the same tuple and fail the same way. The
    remediation message must name Edit / Delete (not Re-probe) and
    surface the registered-product enum so the operator knows what
    values are acceptable for a PATCH.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    # Register one connector so ``registered_product_tokens()`` is
    # non-empty; ``unknown-product`` is intentionally NOT in the set.
    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod", cls=_FakeConnector)
    _seed_target(
        tenant_id=_TENANT_A,
        name="mis-registered",
        product="unknown-product",
        fingerprint={"version": "1.0"},
    )
    client, mock, _csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get("/ui/connectors/mis-registered")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    body = response.text
    assert "No matching connector" in body
    # The product_mismatch hint names the Edit + Delete remediation; the
    # Re-probe verb must not be the only call to action in this branch.
    assert 'data-no-connector-cause="product_mismatch"' in body
    # Apostrophe may render escaped (``&#39;``) or raw depending on the
    # Jinja autoescape settings -- accept either.
    assert (
        "doesn&#39;t match any registered connector" in body
        or "doesn't match any registered connector" in body
    )
    assert "Edit" in body
    assert "Delete" in body
    # Valid-products enum is surfaced so the operator knows what to PATCH to.
    assert "Valid products:" in body
    assert "<code>fakeprod</code>" in body


def test_detail_no_connector_missing_fingerprint_surfaces_reprobe_hint() -> None:
    """G0.15-T10 #1218 -- the ``missing_fingerprint`` branch keeps the
    Re-probe remediation (and does NOT surface Edit / Delete copy).

    Target's product slug IS in the registered set, but the only
    matching connector advertises a versioned ``supported_version_range``;
    without ``fingerprint.version`` the resolver returns ``no_connector``
    on the versioned-match ladder. Re-probe is the correct verb here.
    """
    _seed_tenant(_TENANT_A, "tenant-a")

    class _VersionedFake(Connector):
        product = "fakeprod"
        version = "1.0"
        impl_id = "fakeprod"
        # Versioned advertisement -- requires a target version (fingerprint)
        # before the resolver can match. Without ``fingerprint.version``,
        # the resolver returns ``no_connector`` -- the missing_fingerprint
        # case.
        supported_version_range = ">=1.0"

        async def fingerprint(
            self, target: Any, operator: Any = None
        ) -> FingerprintResult:  # pragma: no cover
            raise NotImplementedError

        async def probe(self, target: Any) -> Any:  # pragma: no cover
            raise NotImplementedError

        async def execute(  # pragma: no cover
            self, target: Any, op_id: str, params: dict[str, Any]
        ) -> Any:
            raise NotImplementedError

    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod", cls=_VersionedFake)
    _seed_target(tenant_id=_TENANT_A, name="never-probed", product="fakeprod")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/never-probed")
    assert response.status_code == 200, response.text
    body = response.text
    assert "No matching connector" in body
    # missing_fingerprint cause -- Re-probe is the right verb, no Edit /
    # Delete remediation copy + no valid-products enum.
    assert 'data-no-connector-cause="missing_fingerprint"' in body
    assert "Re-probe" in body
    assert "doesn&#39;t match any registered connector" not in body
    assert "doesn't match any registered connector" not in body
    assert "Valid products:" not in body


# ---------------------------------------------------------------------------
# Detail view -- Delete button visibility (G0.15-T10 #1218)
# ---------------------------------------------------------------------------


def test_detail_renders_delete_button_for_tenant_admin() -> None:
    """G0.15-T10 #1218 -- the Delete button is visible to tenant_admin.

    Same RBAC gate as the Edit + Re-probe buttons: the server-side
    authority is :func:`resolve_operator_or_403` on the POST handler;
    the template hide is the UX affordance. Asserts the aria-label
    naming the target so a renderer typo can't silently break the
    affordance.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="del-me", product="ssh")
    client, mock, _csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get("/ui/connectors/del-me")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    body = response.text
    # The aria-label names the target -- present only on tenant_admin
    # renders. Also assert the HTMX hx-get points at the delete modal
    # route so a re-binding to a stale URL would fail visibly.
    assert 'aria-label="Delete del-me"' in body
    assert 'hx-get="/ui/connectors/del-me/delete"' in body


def test_detail_hides_delete_button_for_operator_role() -> None:
    """G0.15-T10 #1218 -- an operator (not tenant_admin) does NOT see Delete."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="op-no-del", product="ssh")
    client, mock, _csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
    )
    try:
        response = client.get("/ui/connectors/op-no-del")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    # Same aria-label discipline as the re-probe button gate test.
    assert "Delete op-no-del" not in response.text


# ---------------------------------------------------------------------------
# Detail view -- fingerprint card + status + re-probe button visibility
# ---------------------------------------------------------------------------


def test_detail_fingerprint_card_renders_when_fingerprint_present() -> None:
    """The fingerprint card surfaces the cached fingerprint fields."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(
        tenant_id=_TENANT_A,
        name="fp-present",
        product="fakeprod",
        fingerprint={
            "version": "1.2.3",
            "build": "build-001",
            "vendor": "FakeVendor",
            "product": "fakeprod",
            "reachable": True,
            "probed_at": "2026-05-25T10:00:00+00:00",
            "probe_method": "test",
            "extras": {},
        },
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/fp-present")
    body = response.text
    assert "Fingerprint" in body
    assert "1.2.3" in body
    assert "build-001" in body


def test_detail_fingerprint_card_shows_never_state_when_no_fingerprint() -> None:
    """A target with no fingerprint yet shows the explanatory empty state."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="no-fp-yet", product="ssh")

    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors/no-fp-yet")
    body = response.text
    assert "No fingerprint captured yet" in body


def test_detail_hides_reprobe_button_for_operator_role() -> None:
    """An operator (not tenant_admin) does NOT see the re-probe button."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="op-view", product="ssh")
    client, mock, _csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
    )
    try:
        response = client.get("/ui/connectors/op-view")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    # The button carries an aria-label naming the target -- present on
    # tenant_admin renders, absent on operator renders. Assert on the
    # specific aria-label so the assertion fails if the gate breaks
    # silently.
    assert "Re-probe op-view" not in response.text


def test_detail_shows_reprobe_button_for_tenant_admin_role() -> None:
    """A tenant_admin sees the re-probe button."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="admin-view", product="ssh")
    client, mock, _csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get("/ui/connectors/admin-view")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    body = response.text
    assert "Re-probe admin-view" in body
    # The button uses ``hx-post`` to the probe endpoint.
    assert 'hx-post="/ui/connectors/admin-view/probe"' in body


# A synthetic ``htmx:beforeSwap`` event per status, run through the slot's
# inline handler the way htmx 2.0.9 calls ``hx-on`` (``this`` is the element,
# ``event`` is the event). Prints what the handler left in ``event.detail``.
_SWAP_DRIVER = """
const handler = new Function("event", process.argv[1]);
const out = {};
for (const status of [200, 409, 422, 501, 500]) {
  const detail = { xhr: { status }, shouldSwap: status < 400, isError: status >= 400 };
  handler.call({}, { detail });
  out[status] = { shouldSwap: detail.shouldSwap, isError: detail.isError };
}
process.stdout.write(JSON.stringify(out));
"""


def _fingerprint_slot_handler() -> str:
    """Return the ``hx-on::before-swap`` code of the slot on the detail page."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="slot-view", product="ssh")
    client, mock, _csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.get("/ui/connectors/slot-view")
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    body = response.text
    slot = re.search(
        r'<div\s+id="fingerprint-card-slot"[^>]*>\s*<article\s+id="fingerprint-card"', body
    )
    assert slot is not None, body
    override = re.search(r'hx-on::before-swap="([^"]*)"', slot.group(0))
    assert override is not None, slot.group(0)
    return override.group(1)


def test_detail_fingerprint_slot_names_the_alert_statuses() -> None:
    """The slot turns the swap on for 409, 422 and 501 (runs without node)."""
    handler = _fingerprint_slot_handler()
    for code in ("409", "422", "501"):
        assert code in handler
    assert "event.detail.shouldSwap = true" in handler
    assert "event.detail.isError = false" in handler


@pytest.mark.skipif(
    shutil.which("node") is None and os.environ.get("MEHO_REQUIRE_NODE") != "1",
    reason="node not on PATH (set MEHO_REQUIRE_NODE=1 to force)",
)
def test_detail_fingerprint_slot_shows_reprobe_alerts() -> None:
    """The browser swaps the re-probe alert cards in, not only a success card.

    htmx 2.0.9 does not swap a 4xx / 5xx body by default, so the 409 / 422 /
    501 alert card would stay hidden and the old card would stay on screen.
    The slot around the card turns the swap on for exactly those statuses.
    With ``MEHO_REQUIRE_NODE=1`` a missing node fails the test.
    """
    handler = _fingerprint_slot_handler()
    completed = subprocess.run(
        ["node", "-e", _SWAP_DRIVER, handler],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    for alert_status in ("409", "422", "501"):
        assert result[alert_status] == {"shouldSwap": True, "isError": False}, alert_status
    # A success keeps htmx's default swap; another error stays an error.
    assert result["200"] == {"shouldSwap": True, "isError": False}
    assert result["500"] == {"shouldSwap": False, "isError": True}


# ---------------------------------------------------------------------------
# Detail view -- recent-ops refresh wiring (#3758)
# ---------------------------------------------------------------------------


def test_detail_recent_ops_card_has_refresh_url_and_no_sse() -> None:
    """The card points at its refresh fragment; no Broadcast SSE subscription."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="sse-target", product="ssh")

    client, mock = _operator_client()
    try:
        response = client.get("/ui/connectors/sse-target")
    finally:
        mock.stop()
    body = response.text
    assert 'data-refresh-url="/ui/connectors/sse-target/recent-operations"' in body
    assert "data-recent-ops-refresh" in body
    assert "/ui/broadcast/stream" not in body


def test_detail_refresh_url_percent_encodes_target_name() -> None:
    """A target name carrying reserved URL characters stays one encoded path segment."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="tricky name & co", product="ssh")

    client, mock = _operator_client()
    try:
        response = client.get("/ui/connectors/tricky%20name%20%26%20co")
        assert response.status_code == 200, response.text
        # Jinja autoescapes the ``&`` of ``%26`` only if it were raw; the
        # path is percent-encoded first, so no raw ``&`` or space remains.
        assert "/ui/connectors/tricky%20name%20%26%20co/recent-operations" in response.text
        fragment = client.get("/ui/connectors/tricky%20name%20%26%20co/recent-operations")
    finally:
        mock.stop()
    assert fragment.status_code == 200, fragment.text


# ---------------------------------------------------------------------------
# Re-probe -- tenant_admin gate + happy path
# ---------------------------------------------------------------------------


def test_reprobe_succeeds_for_tenant_admin_and_swaps_fingerprint_card() -> None:
    """A tenant_admin re-probe persists the fingerprint and returns the card."""
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(
        product="fakeprod",
        version="1.0",
        impl_id="fakeprod",
        cls=_FakeConnector,
    )
    _seed_target(
        tenant_id=_TENANT_A,
        name="reprobe-me",
        product="fakeprod",
        # No prior fingerprint so the resolver doesn't filter on a
        # stale version that the connector doesn't advertise. The
        # re-probe path's resolver consults
        # ``target.fingerprint.version`` to filter candidates; a stale
        # 0.5 against ``supported_version_range=">=1.0,<2.0"`` would
        # legitimately resolve to ``no_connector``. ``None`` lets the
        # specificity ladder pick the only registered class.
        fingerprint=None,
    )
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.post(
            "/ui/connectors/reprobe-me/probe",
            headers=_csrf_headers(csrf),
        )
    finally:
        mock.stop()
    assert response.status_code == 200, response.text
    body = response.text
    # The refreshed fingerprint card swaps in -- the fake connector
    # returned version 1.0.
    assert 'id="fingerprint-card"' in body
    assert "FakeVendor" in body
    assert "1.0" in body
    assert "fake-build-42" in body


def test_reprobe_rejects_operator_role_with_403() -> None:
    """An operator (non-admin) re-probe POST is rejected with 403."""
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod", cls=_FakeConnector)
    _seed_target(tenant_id=_TENANT_A, name="op-cant-probe", product="fakeprod")
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_OPERATOR,
        role=TenantRole.OPERATOR,
    )
    try:
        response = client.post(
            "/ui/connectors/op-cant-probe/probe",
            headers=_csrf_headers(csrf),
        )
    finally:
        mock.stop()
    assert response.status_code == 403, response.text


def test_reprobe_returns_alert_when_no_matching_connector() -> None:
    """The no_connector branch returns a 501 + alert fragment."""
    _seed_tenant(_TENANT_A, "tenant-a")
    # No connectors registered for this product.
    _seed_target(tenant_id=_TENANT_A, name="no-impl", product="unknown")
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.post(
            "/ui/connectors/no-impl/probe",
            headers=_csrf_headers(csrf),
        )
    finally:
        mock.stop()
    assert response.status_code == 501, response.text
    body = response.text
    assert "No matching connector" in body


class _RefusedSecretConnector(_FakeConnector):
    """Fake connector whose credential read is refused by Vault."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        import hvac.exceptions

        from meho_backplane.connectors._shared.vault_creds import TargetSecretForbiddenError

        err = TargetSecretForbiddenError(target_name=target.name, secret_ref="tenants/shared/x")
        err.__cause__ = hvac.exceptions.Forbidden(
            "permission denied", method="GET", url="https://vault.test/v1/secret/data/x"
        )
        raise err


def test_reprobe_refused_secret_read_returns_a_clear_alert() -> None:
    """A refused secret read answers a 422 alert with the call's text, no Vault address."""
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(
        product="fakeprod", version="1.0", impl_id="fakeprod", cls=_RefusedSecretConnector
    )
    _seed_target(tenant_id=_TENANT_A, name="refused-secret", product="fakeprod", fingerprint=None)
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.post(
            "/ui/connectors/refused-secret/probe",
            headers=_csrf_headers(csrf),
        )
    finally:
        mock.stop()
    assert response.status_code == 422, response.text
    body = response.text
    assert "connector_vault_forbidden" in body
    assert "refused-secret" in body
    assert "tenants/shared/x" in body
    assert "vault.test" not in body
    assert "Vault said:" not in body
    # The alert replaces the card, so it keeps the button to try again.
    assert 'hx-post="/ui/connectors/refused-secret/probe"' in body
    assert 'hx-target="#fingerprint-card"' in body


def test_reprobe_refused_secret_read_writes_a_log_line() -> None:
    """The 422 answer of a refused secret read leaves one log line."""
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(
        product="fakeprod", version="1.0", impl_id="fakeprod", cls=_RefusedSecretConnector
    )
    _seed_target(tenant_id=_TENANT_A, name="refused-log", product="fakeprod", fingerprint=None)
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        with structlog.testing.capture_logs() as logs:
            response = client.post(
                "/ui/connectors/refused-log/probe",
                headers=_csrf_headers(csrf),
            )
    finally:
        mock.stop()
    assert response.status_code == 422, response.text
    events = [e for e in logs if e["event"] == "ui_target_reprobe_secret_unreadable"]
    assert len(events) == 1, logs
    assert events[0]["target_name"] == "refused-log"
    assert events[0]["error_code"] == "connector_vault_forbidden"
    assert "vault.test" not in str(events[0])


class _SystemTextConnector(_FakeConnector):
    """Fake connector whose probe fails with the system's own text in the error."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        raise system_text_error()


def _app_as_served() -> Any:
    """The console app with the request log and the error handlers of ``main``."""
    app = _build_app()
    app.add_middleware(RequestContextMiddleware)
    app.add_exception_handler(StarletteHTTPException, web_http_exception_handler)
    app.add_exception_handler(Exception, web_server_error_handler)
    return as_uvicorn_serves(app)


def _stored_fingerprint(name: str) -> Any:
    async def _do() -> Any:
        async with get_sessionmaker()() as session:
            target = (
                await session.execute(select(TargetORM).where(TargetORM.name == name))
            ).scalar_one()
            return target.fingerprint

    return asyncio.run(_do())


@pytest.mark.parametrize("switch", [False, True], ids=["switch_off", "switch_on"])
def test_reprobe_error_of_the_target_answers_500_and_logs_no_system_text(
    monkeypatch: pytest.MonkeyPatch, switch: bool
) -> None:
    """An error of the target: HTTP 500, the stored result stays, no system text in a log.

    The console re-probe is not tied to ``TARGETS_PROBE_REASON``: the same in both states.
    """
    monkeypatch.setenv("TARGETS_PROBE_REASON", "true" if switch else "false")
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(
        product="fakeprod", version="1.0", impl_id="fakeprod", cls=_SystemTextConnector
    )
    stored = {
        "vendor": "FakeVendor",
        "product": "fakeprod",
        "version": "1.0",
        "build": "fake-build-42",
        "reachable": True,
        "probed_at": "2026-05-25T10:00:00+00:00",
        "probe_method": "test",
    }
    _seed_target(tenant_id=_TENANT_A, name="system-text", product="fakeprod", fingerprint=stored)
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    served = TestClient(_app_as_served(), follow_redirects=False, raise_server_exceptions=False)
    served.cookies = client.cookies
    try:
        with marker_check(SYSTEM_TEXT) as hits:
            response = served.post("/ui/connectors/system-text/probe", headers=_csrf_headers(csrf))
    finally:
        mock.stop()
    assert response.status_code == 500, response.text
    assert SYSTEM_TEXT not in response.text
    assert _stored_fingerprint("system-text") == stored
    assert not hits, [hit[:40] for hit in hits]


def test_reprobe_error_of_the_target_logs_no_system_text_in_the_real_app(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The same check on the app as ``main`` builds it, so a change of its wiring shows."""
    from meho_backplane.main import app as main_app

    monkeypatch.setenv("TARGETS_PROBE_REASON", "false")
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(
        product="fakeprod", version="1.0", impl_id="fakeprod", cls=_SystemTextConnector
    )
    _seed_target(tenant_id=_TENANT_A, name="system-text-main", product="fakeprod")
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    served = TestClient(
        as_uvicorn_serves(main_app), follow_redirects=False, raise_server_exceptions=False
    )
    served.cookies = client.cookies
    try:
        with marker_check(SYSTEM_TEXT) as hits:
            response = served.post(
                "/ui/connectors/system-text-main/probe", headers=_csrf_headers(csrf)
            )
    finally:
        mock.stop()
    assert response.status_code == 500, response.text
    assert SYSTEM_TEXT not in response.text
    assert not hits, [hit[:40] for hit in hits]


#: A made-up password in the text of a secret store error.
_STORE_PASSWORD = "made-up-password-5e8"


class _FailingStore:
    """A made-up secret store whose read fails with a password in its text."""

    async def load_secret_data(self, secret_ref: str, operator: Any, **_: Any) -> dict[str, object]:
        raise ValueError(f"made-up store answer: {_STORE_PASSWORD}")


class _CatchesTheSecretRead(_FakeConnector):
    """Reads the target's secret and turns any error into "not reachable"."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        try:
            await load_vault_secret_data(target, operator)
        except Exception as exc:
            return unreachable_fingerprint(
                exc, vendor="FakeVendor", product="fakeprod", probe_method="test"
            )
        return await super().fingerprint(target, operator)


def test_reprobe_caught_secret_read_logs_no_store_text(monkeypatch: pytest.MonkeyPatch) -> None:
    """A caught failed secret read: HTTP 500, the stored result stays, no store text anywhere."""
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", _FailingStore())
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(
        product="fakeprod", version="1.0", impl_id="fakeprod", cls=_CatchesTheSecretRead
    )
    stored = {
        "vendor": "FakeVendor",
        "product": "fakeprod",
        "version": "1.0",
        "build": "fake-build-42",
        "reachable": True,
        "probed_at": "2026-05-25T10:00:00+00:00",
        "probe_method": "test",
    }
    _seed_target(tenant_id=_TENANT_A, name="caught-read", product="fakeprod", fingerprint=stored)

    async def _set_secret_ref() -> None:
        async with get_sessionmaker()() as session, session.begin():
            target = (
                await session.execute(select(TargetORM).where(TargetORM.name == "caught-read"))
            ).scalar_one()
            target.secret_ref = "made-up:tenants/x/caught-read"

    asyncio.run(_set_secret_ref())
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    served = TestClient(_app_as_served(), follow_redirects=False, raise_server_exceptions=False)
    served.cookies = client.cookies
    try:
        with marker_check(_STORE_PASSWORD) as hits:
            response = served.post("/ui/connectors/caught-read/probe", headers=_csrf_headers(csrf))
    finally:
        mock.stop()
    assert response.status_code == 500, response.text
    assert _STORE_PASSWORD not in response.text
    assert _stored_fingerprint("caught-read") == stored
    assert not hits, [hit[:40] for hit in hits]


class _RetryStore:
    """A made-up store: each first read fails with a store 500, each retry times out."""

    def __init__(self) -> None:
        self.reads = 0

    async def load_secret_data(self, secret_ref: str, operator: Any, **_: Any) -> dict[str, object]:
        self.reads += 1
        if self.reads % 2 == 1:
            raise hvac.exceptions.InternalServerError(f"store answer: {_STORE_PASSWORD}")
        raise requests.exceptions.Timeout("timed out")


class _RetriesTheSecretRead(_FakeConnector):
    """Reads the secret, retries in its handler, and lets the retry's error out."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        try:
            await load_vault_secret_data(target, operator)
        except Exception:
            await load_vault_secret_data(target, operator)
        return await super().fingerprint(target, operator)


@pytest.mark.parametrize("case", ["failed_retry", "refused_login", "refused_read"])
def test_reprobe_failed_secret_read_logs_no_store_text(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """A failed secret read in the re-probe: answer and stored result stay, no store text."""
    if case == "failed_retry":
        monkeypatch.setitem(
            credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", _RetryStore()
        )
        cls: type[_FakeConnector] = _RetriesTheSecretRead
        secret_ref = "made-up:tenants/x/failed-read"
    else:
        monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
        monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
        get_settings.cache_clear()
        refused = hvac.exceptions.Forbidden(f"permission denied {_STORE_PASSWORD}")
        if case == "refused_login":
            install_fake_client(monkeypatch, login_exc=refused)
        else:
            install_fake_client(monkeypatch, read_exc=refused)
        cls = _CatchesTheSecretRead
        secret_ref = f"tenants/{_TENANT_A}/failed-read"
    _seed_tenant(_TENANT_A, "tenant-a")
    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod", cls=cls)
    stored = {
        "vendor": "FakeVendor",
        "product": "fakeprod",
        "version": "1.0",
        "build": "fake-build-42",
        "reachable": True,
        "probed_at": "2026-05-25T10:00:00+00:00",
        "probe_method": "test",
    }
    _seed_target(tenant_id=_TENANT_A, name="failed-read", product="fakeprod", fingerprint=stored)

    async def _set_secret_ref() -> None:
        async with get_sessionmaker()() as session, session.begin():
            target = (
                await session.execute(select(TargetORM).where(TargetORM.name == "failed-read"))
            ).scalar_one()
            target.secret_ref = secret_ref

    asyncio.run(_set_secret_ref())
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    served = TestClient(_app_as_served(), follow_redirects=False, raise_server_exceptions=False)
    served.cookies = client.cookies
    try:
        with marker_check(_STORE_PASSWORD) as hits:
            response = served.post("/ui/connectors/failed-read/probe", headers=_csrf_headers(csrf))
    finally:
        mock.stop()
    assert response.status_code == (422 if case == "refused_read" else 500), response.text
    assert _STORE_PASSWORD not in response.text
    assert _stored_fingerprint("failed-read") == stored
    assert not hits, [hit[:40] for hit in hits]


class _HttpErrorStore:
    """A made-up store that answers an HTTP 503 with a password in its detail."""

    def __init__(self, error_type: type[StarletteHTTPException] = HTTPException) -> None:
        self._error_type = error_type

    async def load_secret_data(self, secret_ref: str, operator: Any, **_: Any) -> dict[str, object]:
        raise self._error_type(503, detail=f"store answer: {_STORE_PASSWORD}")


class _LetsTheSecretReadOut(_FakeConnector):
    """Reads the target's secret and lets any error of the read out."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        await load_vault_secret_data(target, operator)
        return await super().fingerprint(target, operator)


def _reprobe_target(name: str, secret_ref: str, field_map: dict[str, str] | None = None) -> Any:
    """Seed a probed target with *secret_ref*, re-probe it on the served app, log checked."""
    stored = {
        "vendor": "FakeVendor",
        "product": "fakeprod",
        "version": "1.0",
        "build": "fake-build-42",
        "reachable": True,
        "probed_at": "2026-05-25T10:00:00+00:00",
        "probe_method": "test",
    }
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name=name, product="fakeprod", fingerprint=stored)

    async def _set_secret() -> None:
        async with get_sessionmaker()() as session, session.begin():
            target = (
                await session.execute(select(TargetORM).where(TargetORM.name == name))
            ).scalar_one()
            target.secret_ref = secret_ref
            target.secret_field_map = field_map

    asyncio.run(_set_secret())
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    served = TestClient(_app_as_served(), follow_redirects=False, raise_server_exceptions=False)
    served.cookies = client.cookies
    try:
        with marker_check(_STORE_PASSWORD) as hits:
            response = served.post(f"/ui/connectors/{name}/probe", headers=_csrf_headers(csrf))
    finally:
        mock.stop()
    assert not hits, [hit[:40] for hit in hits]
    return response


@pytest.mark.parametrize(
    "error_type", [HTTPException, StarletteHTTPException], ids=["fastapi", "starlette"]
)
@pytest.mark.parametrize("catches", [False, True], ids=["lets_out", "catches"])
def test_reprobe_keeps_the_http_status_of_the_store(
    monkeypatch: pytest.MonkeyPatch, error_type: type[StarletteHTTPException], catches: bool
) -> None:
    """A store HTTP error of either type, let out or caught: its status and the fixed message."""
    monkeypatch.setitem(
        credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", _HttpErrorStore(error_type)
    )
    connector = _CatchesTheSecretRead if catches else _LetsTheSecretReadOut
    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod", cls=connector)
    response = _reprobe_target("store-503", "made-up:tenants/x/store-503")
    assert response.status_code == 503, response.text
    assert _STORE_PASSWORD not in response.text
    assert "MEHO could not read the secret of the target from the secret store." in response.text


class _VendorStatusError(Exception):
    """A made-up error of a connector that carries an HTTP status of its own."""

    status_code = 418


class _RaisesItsOwnStatus(_FakeConnector):
    """Reads the target's secret; when the read fails, raises an error with a status."""

    error: Exception = _VendorStatusError("made-up connector error")

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        try:
            await load_vault_secret_data(target, operator)
        except Exception:
            raise self.error from None
        return await super().fingerprint(target, operator)


@pytest.mark.parametrize(
    "error",
    [_VendorStatusError("made-up connector error"), HTTPException(404, detail="made-up")],
    ids=["status-attribute", "http-exception"],
)
def test_reprobe_takes_no_status_from_an_error_that_is_not_the_stores(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """Only an HTTP error of the secret store gives its status; a connector's own does not."""
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", _FailingStore())
    connector = type("_OwnStatus", (_RaisesItsOwnStatus,), {"error": error})
    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod", cls=connector)
    response = _reprobe_target("own-status", "made-up:tenants/x/own-status")
    assert response.status_code == 500, response.text
    assert _STORE_PASSWORD not in response.text
    assert _stored_fingerprint("own-status")["reachable"] is True


_REPROBE_STORED: dict[str, Any] = {
    "vendor": "FakeVendor",
    "product": "fakeprod",
    "version": "0.9",
    "build": "stored-build-7",
    "reachable": True,
    "probed_at": "2026-05-25T10:00:00+00:00",
    "probe_method": "stored",
}


class _MadeUpStoreError(Exception):
    """A made-up error of the secret store; its class name must not leave the re-probe."""


class _MadeUpStoreRetryError(Exception):
    """A made-up error of the secret store on the retry of a read."""


#: The part both made-up store error class names share, to find them in a log line.
_STORE_CLASS_MARK = "_MadeUpStore"


class _FaultStore:
    """A made-up store: each read fails, by turns with one of two made-up errors."""

    def __init__(self) -> None:
        self.reads = 0

    async def load_secret_data(self, secret_ref: str, operator: Any, **_: Any) -> dict[str, object]:
        self.reads += 1
        if self.reads % 2 == 1:
            raise _MadeUpStoreError(f"made-up store answer: {_STORE_PASSWORD}")
        raise _MadeUpStoreRetryError(f"made-up retry answer: {_STORE_PASSWORD}")


class _NeedsBasicCredentials(_FakeConnector):
    """Reads the user name and password fields of the target's secret."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        await load_basic_credentials(target, operator)
        return await super().fingerprint(target, operator)


class _CauseCycle(_FakeConnector):
    """Raises an error whose two causes name each other."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        outer = httpx.ConnectError("outer")
        inner = OSError("inner")
        outer.__cause__ = inner
        inner.__cause__ = outer
        raise outer


class _ReadsAgainWithNoRef(_FakeConnector):
    """Reads the target's secret; when that fails, reads again with no secret ref."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        try:
            await load_vault_secret_data(target, operator)
        except Exception:
            no_ref = SimpleNamespace(name=target.name, host=target.host, secret_ref=None)
            await load_vault_secret_data(no_ref, operator)
        return await super().fingerprint(target, operator)


def _reads_then(after: str) -> type[_FakeConnector]:
    """A connector that reads the target's secret and, when the read fails, does *after*."""

    class _ReadsThen(_FakeConnector):
        async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
            try:
                await load_vault_secret_data(target, operator)
            except Exception as exc:
                if after == "let_out":
                    raise
                if after == "not_reachable":
                    return unreachable_fingerprint(
                        exc, vendor="FakeVendor", product="fakeprod", probe_method="test"
                    )
                if after == "target_error":
                    raise httpx.ConnectError("made-up connect error") from None
                if after == "own_http_error":
                    raise HTTPException(404, detail="made-up") from None
                if after == "other_error":
                    raise _VendorStatusError("made-up connector error") from None
                # "ends": the connector goes on without the secret.
            return await super().fingerprint(target, operator)

    return _ReadsThen


#: The store refs of the ways a read of the target's secret fails, by fault.
_FAULT_REFS: dict[str, str | None] = {
    "store_error": "made-up:tenants/x/read-way",
    "store_http_status": "made-up-http:tenants/x/read-way",
    "missing": None,
    "unknown_kind": "no-such-kind:tenants/x/read-way",
    "wrong_form": "secret/data/tenants/x/read-way",
    "refused": "gsm:not-an-allowed-project/read-way",
}

#: What a connector does after the read of the target's secret failed.
_AFTER_READ = ("let_out", "not_reachable", "ends", "target_error", "own_http_error", "other_error")

#: One answer of the re-probe: ``("leaves", error type, error text)``,
#: ``("answers", HTTP status, text in the answer)`` or ``("stores", 200, "")``
#: (the card, and the connector's new result is stored).
_Outcome = tuple[str, Any, str | None]

_FIXED_LEAVES: _Outcome = ("leaves", CaughtSecretReadError, SECRET_READ_CAUGHT_MESSAGE)


def _main_answer(fault: str, after: str) -> _Outcome:
    """Main's answer when a read fails with *fault* and the connector then does *after*."""
    if after == "ends":
        return ("stores", 200, "")
    if fault == "store_http_status":
        return ("answers", 503, SECRET_READ_CAUGHT_MESSAGE)
    return _FIXED_LEAVES


#: Each way a read of the target's secret fails, times what the connector does
#: after it: the connector, the store ref and the answer of the re-probe. Every
#: row is main's answer, except the one row with a field map (#7810).
_READ_WAYS: dict[str, tuple[type[_FakeConnector], str | None, _Outcome]] = {
    **{
        f"{fault}-{after}": (_reads_then(after), ref, _main_answer(fault, after))
        for fault, ref in _FAULT_REFS.items()
        for after in _AFTER_READ
    },
    "store_error-failed_retry": (_RetriesTheSecretRead, _FAULT_REFS["store_error"], _FIXED_LEAVES),
    # No failed read is on record here: the read worked, the field check
    # after it failed. The loader's own error leaves; its text is not pinned.
    "field_missing_after_a_good_read": (
        _NeedsBasicCredentials,
        f"tenants/{_TENANT_A}/read-way",
        ("leaves", VaultCredentialsReadError, None),
    ),
    # Changed on purpose (#7810): the field map names a field the secret does
    # not have. The check of the map runs first and answers the 422 alert;
    # on main the connector's own error left as a 500.
    "field_map_names_a_missing_field": (
        _NeedsBasicCredentials,
        f"tenants/{_TENANT_A}/read-way",
        ("answers", 422, "secret_field_map points to it"),
    ),
    "store_http_status-then_no_ref": (
        _ReadsAgainWithNoRef,
        _FAULT_REFS["store_http_status"],
        _FIXED_LEAVES,
    ),
    "cause_cycle": (
        _CauseCycle,
        None,
        (
            "leaves",
            TargetProbeFailedError,
            "the probe of the target failed: ConnectError: connect_failed",
        ),
    ),
}

#: The field map of a row's target; a row not named here has no map.
_READ_WAY_FIELD_MAPS: dict[str, dict[str, str]] = {
    "field_map_names_a_missing_field": {"username": "login", "password": "user"},
}

#: The longest time one re-probe may take before the test fails.
_REPROBE_TIME_LIMIT_S = 30.0


def _set_up_read_way(monkeypatch: pytest.MonkeyPatch, way: str) -> str | None:
    """Register the connector of *way*, set up its store, and return its store ref."""
    cls, secret_ref, _ = _READ_WAYS[way]
    monkeypatch.setitem(credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up", _FaultStore())
    monkeypatch.setitem(
        credential_backend.CREDENTIAL_BACKEND_REGISTRY, "made-up-http", _HttpErrorStore()
    )
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    get_settings.cache_clear()
    install_fake_client(monkeypatch, secret={"user": "made-up-user"})
    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod", cls=cls)
    return secret_ref


def _seed_read_way_target(secret_ref: str | None, field_map: dict[str, str] | None) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(
        tenant_id=_TENANT_A, name="read-way", product="fakeprod", fingerprint=dict(_REPROBE_STORED)
    )

    async def _set_secret() -> None:
        async with get_sessionmaker()() as session, session.begin():
            target = (
                await session.execute(select(TargetORM).where(TargetORM.name == "read-way"))
            ).scalar_one()
            target.secret_ref = secret_ref
            target.secret_field_map = field_map

    asyncio.run(_set_secret())


def _reprobe_in_time(*, raise_errors: bool) -> Any:
    """Re-probe ``read-way`` on the served app in its own thread, within the time limit.

    Returns the answer, or the error that left the app when *raise_errors*.
    A re-probe that does not end in time fails the test, not the run.
    """
    clear_jwks_cache()  # each sign-in below has a new key
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    served = TestClient(
        _app_as_served(), follow_redirects=False, raise_server_exceptions=raise_errors
    )
    served.cookies = client.cookies
    outcome: list[Any] = []

    def _post() -> None:
        try:
            outcome.append(
                served.post("/ui/connectors/read-way/probe", headers=_csrf_headers(csrf))
            )
        except Exception as exc:
            outcome.append(exc)

    worker = threading.Thread(target=_post, daemon=True)
    try:
        worker.start()
        worker.join(_REPROBE_TIME_LIMIT_S)
    finally:
        mock.stop()
    if worker.is_alive():
        pytest.fail(f"the re-probe did not end within {_REPROBE_TIME_LIMIT_S} s")
    return outcome[0]


@pytest.mark.parametrize("way", list(_READ_WAYS))
def test_reprobe_answer_for_each_way_a_secret_read_fails(
    monkeypatch: pytest.MonkeyPatch, way: str
) -> None:
    """Each way a secret read fails, and what the connector does then: the re-probe's answer.

    It is main's answer, except the row with a field map (#7810). An error
    that leaves is checked by type and text
    (only by type for ``field_missing_after_a_good_read``). No answer has store text
    or the class name of a store error; the log line of an error that leaves
    has no such class name either; no log line has store text. The stored
    result stays, except when the connector ended well.
    """
    _seed_read_way_target(_set_up_read_way(monkeypatch, way), _READ_WAY_FIELD_MAPS.get(way))
    kind, expected, text = _READ_WAYS[way][2]
    with marker_check(_STORE_PASSWORD) as store_text_hits:
        response = _reprobe_in_time(raise_errors=False)
    assert not store_text_hits, [hit[:40] for hit in store_text_hits]
    assert _STORE_PASSWORD not in response.text
    assert _STORE_CLASS_MARK not in response.text
    if kind == "stores":
        assert response.status_code == 200, response.text
        stored = _stored_fingerprint("read-way")
        assert (stored["version"], stored["build"]) == ("1.0", "fake-build-42"), stored
        return
    if kind == "answers":
        assert response.status_code == expected, response.text
        assert text is not None
        assert text in response.text
    else:
        assert response.status_code == 500, response.text
        with marker_check(_STORE_CLASS_MARK) as class_hits:
            left = _reprobe_in_time(raise_errors=True)
        assert type(left) is expected, type(left)
        if text is not None:
            assert str(left) == text
        assert left.__cause__ is None
        assert left.__context__ is None
        assert [hit[:60] for hit in class_hits if "Exception in ASGI application" in hit] == []
    assert _stored_fingerprint("read-way") == _REPROBE_STORED


@pytest.mark.parametrize("field_map", [None, {"username": "user"}], ids=["no-map", "map"])
def test_every_store_call_of_a_reprobe_runs_inside_the_log_guard(
    monkeypatch: pytest.MonkeyPatch, field_map: dict[str, str] | None
) -> None:
    """Each login and each read of the store during the re-probe runs with the guard on."""
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    get_settings.cache_clear()
    fake = install_fake_client(monkeypatch, secret={"user": "made-up-user"})
    guard_on: list[bool] = []
    login, read = fake.auth.jwt.jwt_login, fake.secrets.kv.v2.read_secret_version

    def _login(*args: Any, **kwargs: Any) -> Any:
        guard_on.append(not log_holds_store_text())
        return login(*args, **kwargs)

    def _read(*args: Any, **kwargs: Any) -> Any:
        guard_on.append(not log_holds_store_text())
        return read(*args, **kwargs)

    monkeypatch.setattr(fake.auth.jwt, "jwt_login", _login)
    monkeypatch.setattr(fake.secrets.kv.v2, "read_secret_version", _read)
    register_connector_v2(
        product="fakeprod", version="1.0", impl_id="fakeprod", cls=_LetsTheSecretReadOut
    )
    response = _reprobe_target("guarded", f"tenants/{_TENANT_A}/guarded", field_map)
    assert response.status_code == 200, response.text
    assert guard_on, "the re-probe made no store call"
    assert all(guard_on), guard_on


class _GoodReadThenConnectError(_FakeConnector):
    """Reads the target's secret well, then fails to reach the target."""

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        await load_vault_secret_data(target, operator)
        raise httpx.ConnectError("made-up connect error")


#: The probe time :func:`_reprobe_target` seeds; a re-probe that stores nothing keeps it.
_SEEDED_PROBED_AT = "2026-05-25T10:00:00+00:00"


def _count_store_reads(monkeypatch: pytest.MonkeyPatch, secret: dict[str, Any]) -> list[str]:
    """Serve *secret* from the fake store; the list gets one entry per read."""
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    get_settings.cache_clear()
    fake = install_fake_client(monkeypatch, secret=secret)
    reads: list[str] = []
    read = fake.secrets.kv.v2.read_secret_version

    def _read(*args: Any, **kwargs: Any) -> Any:
        reads.append(str(kwargs.get("path", args[0] if args else "")))
        return read(*args, **kwargs)

    monkeypatch.setattr(fake.secrets.kv.v2, "read_secret_version", _read)
    return reads


def _audit_text() -> str:
    async def _do() -> str:
        async with get_sessionmaker()() as session:
            rows = (await session.execute(select(AuditLog))).scalars().all()
            return " ".join(repr(vars(row)) for row in rows)

    return asyncio.run(_do())


@pytest.mark.parametrize(
    "connector",
    [_LetsTheSecretReadOut, _NeedsBasicCredentials, _GoodReadThenConnectError],
    ids=["probe_works", "probe_needs_the_field", "probe_fails_after_a_good_read"],
)
def test_reprobe_with_a_field_map_that_names_a_missing_field_shows_the_alert(
    monkeypatch: pytest.MonkeyPatch, connector: type[_FakeConnector]
) -> None:
    """A map that names a field the secret does not have: a 422 alert, nothing stored.

    The answer is the same whether the connector's own probe would work or
    fail (#7751, #7810). The check reads the secret once and the connector
    does not run. No secret value is on the page, in a log line or in an
    audit row.
    """
    reads = _count_store_reads(monkeypatch, {"user": "made-up-user", "pass": _STORE_PASSWORD})
    register_connector_v2(product="fakeprod", version="1.0", impl_id="fakeprod", cls=connector)
    response = _reprobe_target(
        "bad-map", f"tenants/{_TENANT_A}/bad-map", {"username": "user", "password": "login"}
    )
    assert response.status_code == 422, response.text
    assert "The secret field map names a missing field" in response.text
    assert "login" in response.text
    assert "secret_field_map points to it" in response.text
    assert 'hx-post="/ui/connectors/bad-map/probe"' in response.text
    assert _STORE_PASSWORD not in response.text
    assert "made-up-user" not in response.text
    assert len(reads) == 1, reads
    assert _stored_fingerprint("bad-map")["probed_at"] == _SEEDED_PROBED_AT
    assert _STORE_PASSWORD not in _audit_text()


@pytest.mark.parametrize("field_map", [{"username": "user"}, {}], ids=["right_map", "empty_map"])
def test_reprobe_with_a_right_field_map_answers_as_before(
    monkeypatch: pytest.MonkeyPatch, field_map: dict[str, str]
) -> None:
    """A right map, or an empty one: the probe that works stores, the one that fails is a 500."""
    _count_store_reads(monkeypatch, {"user": "made-up-user", "password": _STORE_PASSWORD})
    register_connector_v2(
        product="fakeprod", version="1.0", impl_id="fakeprod", cls=_LetsTheSecretReadOut
    )
    response = _reprobe_target("good-map", f"tenants/{_TENANT_A}/good-map", field_map)
    assert response.status_code == 200, response.text
    assert 'id="fingerprint-card"' in response.text
    assert _STORE_PASSWORD not in response.text


def test_reprobe_with_a_right_field_map_and_a_failing_probe_answers_as_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A right map and a probe that fails after a good read: the 500 of today, nothing stored."""
    _count_store_reads(monkeypatch, {"user": "made-up-user", "password": _STORE_PASSWORD})
    register_connector_v2(
        product="fakeprod", version="1.0", impl_id="fakeprod", cls=_GoodReadThenConnectError
    )
    response = _reprobe_target(
        "good-map-down", f"tenants/{_TENANT_A}/good-map-down", {"username": "user"}
    )
    assert response.status_code == 500, response.text
    assert "secret field map" not in response.text.lower()
    assert _STORE_PASSWORD not in response.text
    assert _stored_fingerprint("good-map-down")["probed_at"] == _SEEDED_PROBED_AT


def test_reprobe_of_another_tenants_target_with_a_bad_field_map_is_404(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An admin of a 2nd tenant gets 404 for the target: no read, no alert, nothing stored."""
    reads = _count_store_reads(monkeypatch, {"user": "made-up-user"})
    register_connector_v2(
        product="fakeprod", version="1.0", impl_id="fakeprod", cls=_LetsTheSecretReadOut
    )
    # Tenant A's target with a map that names a missing field.
    response = _reprobe_target("a-only", f"tenants/{_TENANT_A}/a-only", {"username": "login"})
    assert response.status_code == 422, response.text
    reads.clear()
    _seed_tenant(_TENANT_B, "tenant-b")
    clear_jwks_cache()
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_B, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    try:
        response = client.post("/ui/connectors/a-only/probe", headers=_csrf_headers(csrf))
    finally:
        mock.stop()
    assert response.status_code == 404, response.text
    assert "login" not in response.text
    assert reads == []
    assert _stored_fingerprint("a-only")["probed_at"] == _SEEDED_PROBED_AT


def test_reprobe_returns_404_for_unknown_target() -> None:
    """A re-probe POST against an unknown target returns 404."""
    _seed_tenant(_TENANT_A, "tenant-a")
    client, mock, csrf = _authenticated_client_with_role_jwks(
        tenant_id=_TENANT_A,
        operator_sub=_OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
    )
    try:
        response = client.post(
            "/ui/connectors/nonexistent/probe",
            headers=_csrf_headers(csrf),
        )
    finally:
        mock.stop()
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# URL contract -- sort hrefs preserve product filter
# ---------------------------------------------------------------------------


def test_list_sort_hrefs_preserve_active_product_filter() -> None:
    """Sort-column hrefs carry ``?product=`` back into the next URL."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="t1", product="vmware")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/connectors?product=vmware")
    body = response.text
    # The header link to swap the sort direction must carry the filter
    # so a sort click doesn't drop ``?product=``.
    assert "product=vmware" in body


# ---------------------------------------------------------------------------
# Role-lift failure on the connectors detail read surface (#143)
#
# `resolve_role_probe` recomputes the admin verdict per request by re-verifying
# the session's stored access token. A *terminal* session expiry (token aged
# out + refresh failed -> `session_expired`) must NOT silently degrade a
# genuine `tenant_admin` to the no-privileges render -- it must propagate the
# 401 so the app-level handler redirects to re-auth. A transient / malformed-
# token failure still fails soft to the no-privileges probe. Sibling of the
# runbooks read-surface fix in routes.py::_resolve_role (evoila/meho#2114).
# ---------------------------------------------------------------------------

_OPERATOR_MOD = "meho_backplane.ui.routes.connectors.operator"


def _build_app_with_session_expired_handler() -> FastAPI:
    """`_build_app` plus the app-level ``session_expired`` handler main wires."""
    app = _build_app()
    app.add_exception_handler(StarletteHTTPException, ui_session_expired_exception_handler)
    return app


@pytest.mark.asyncio
async def test_resolve_role_probe_reraises_session_expired() -> None:
    """A terminal ``session_expired`` propagates (not swallowed to a no-priv probe)."""
    from meho_backplane.ui.routes.connectors.operator import resolve_role_probe

    ctx = UISessionContext(session_id=uuid.uuid4(), operator_sub=_OP_ADMIN, tenant_id=_TENANT_A)
    expired = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=SESSION_EXPIRED_DETAIL)
    with (
        patch("meho_backplane.ui.roles.lift_ui_operator", AsyncMock(side_effect=expired)),
        pytest.raises(HTTPException) as excinfo,
    ):
        await resolve_role_probe(None, ctx)
    assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert excinfo.value.detail == SESSION_EXPIRED_DETAIL


@pytest.mark.asyncio
async def test_resolve_role_probe_soft_fails_on_non_session_expired_401() -> None:
    """A non-expiry verification failure still degrades soft to a no-priv probe."""
    from meho_backplane.ui.routes.connectors.operator import resolve_role_probe

    ctx = UISessionContext(session_id=uuid.uuid4(), operator_sub=_OP_ADMIN, tenant_id=_TENANT_A)
    bad_signature = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED, detail="signature_verification_failed"
    )
    with patch("meho_backplane.ui.roles.lift_ui_operator", AsyncMock(side_effect=bad_signature)):
        probe = await resolve_role_probe(None, ctx)
    assert probe.is_tenant_admin is False
    assert probe.is_operator is False


def test_detail_session_expired_redirects_to_reauth() -> None:
    """A connectors-detail GET with an expired session redirects to re-login, not a degraded render.

    Regression for #143: the fail-soft role probe used to drop a genuine
    ``tenant_admin`` to a no-privileges render when the token re-verify raised
    ``session_expired``. It must instead propagate to the app-level handler's
    302 -> ``/ui/auth/login``.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_target(tenant_id=_TENANT_A, name="expired-view", product="ssh")
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_OP_ADMIN)

    client = TestClient(_build_app_with_session_expired_handler(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    expired = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=SESSION_EXPIRED_DETAIL)
    with patch("meho_backplane.ui.roles.lift_ui_operator", AsyncMock(side_effect=expired)):
        response = client.get("/ui/connectors/expired-view", headers={"accept": "text/html"})

    assert response.status_code == 302, response.text
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")
