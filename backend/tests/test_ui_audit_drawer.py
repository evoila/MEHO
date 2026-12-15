# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the audit-query row detail drawer UI surface.

Initiative #1841 (G10.15 Audit-query forensic console), Task #1945 (T2).
The drawer (``GET /ui/audit/show/{audit_id}``) is the row drill-down: the
full request payload, the operation identity, the identifiers, lineage
deep-links (replay / parent), and -- the hard part -- the decision-#3
aggregate-only gate that withholds the payload for sensitive op classes.

Acceptance criteria on issue #1945 covered here:

* AC2(a): the drawer renders the full request payload for a ``read`` row.
* AC2(b): a ``credential_read`` (and an ``audit_query``) row renders the 🔒
  placeholder and no payload key in the response body.
* AC2(c): a row whose ``broadcast_detail_effective == "aggregate"`` is gated
  even if its op_class would otherwise show detail.
* AC2(d): a foreign-tenant ``audit_id`` returns 404 (not 403, not 200).
* AC2(e): a non-existent ``audit_id`` returns 404.
* AC5: the replay deep-link is TENANT_ADMIN-gated -- disabled for an
  operator-role lift, enabled (pointing at the replay surface) for a
  ``tenant_admin`` lift.

Suite shape mirrors :mod:`backend.tests.test_ui_audit_query` (the T1
session-cookie HTTP edge + the JWT-role-lift reconstruction). The module
name is ``test_ui_audit_drawer`` to stay distinct from T1's
``test_ui_audit_query`` and the pre-existing ``test_ui_audit`` (the BFF
audit-thread suite) -- the flat ``test_ui_*.py`` convention.
"""

from __future__ import annotations

import asyncio
import uuid
import warnings
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    OperationGroup,
    RunbookRun,
    Target,
    Tenant,
)
from meho_backplane.operations._audit import SESSION_FROM_CLIENT_KEY
from meho_backplane.session_store.hosted_runs import add_run_session
from meho_backplane.session_store.models import AgentSessionLink, AgentSessionRecord
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import SESSION_COOKIE_NAME, UISessionMiddleware
from meho_backplane.ui.auth import build_router as build_ui_auth_router
from meho_backplane.ui.auth.flow import (
    clear_discovery_cache,
    reset_verifier_store_for_testing,
)
from meho_backplane.ui.auth.session_store import (
    create_session,
    reset_fernet_cache_for_testing,
)
from meho_backplane.ui.csrf import CSRFMiddleware
from meho_backplane.ui.paths import static_root_dir
from meho_backplane.ui.routes import build_router as build_ui_router
from meho_backplane.ui.templating import reset_templating_for_testing
from tests._oidc_jwt_helpers import make_rsa_keypair as _make_rsa_keypair
from tests._oidc_jwt_helpers import mint_token as _mint_token
from tests._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from tests._oidc_jwt_helpers import public_jwks as _public_jwks

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_BACKPLANE_URL = "https://meho.test"
_DEFAULT_ISSUER = "https://keycloak.test/realms/meho"
_DEFAULT_AUDIENCE = "meho-backplane"

_TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
_TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")

#: The session's operator -- must match the seeded session's
#: ``operator_sub`` or the role lift fails the identity check.
_OPERATOR_SUB = "op-self"

_BASE = datetime(2026, 5, 14, 12, 0, 0, tzinfo=UTC)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _bff_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin chassis + BFF env vars for every test (read-surface baseline)."""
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


# ---------------------------------------------------------------------------
# Builders / seeding
# ---------------------------------------------------------------------------


def _build_app() -> FastAPI:
    """Construct a minimal FastAPI app wired for the audit UI tests."""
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
    """Insert one ``tenant`` row so FK + target-name joins resolve."""

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(Tenant(id=tenant_id, slug=slug, name=f"Tenant {slug}"))

    asyncio.run(_do())


def _seed_audit_row(
    *,
    tenant_id: uuid.UUID,
    second: int = 0,
    op_id: str = "vsphere.vm.list",
    op_class: str = "read",
    operator_sub: str = "op-actor",
    status_code: int = 200,
    payload_extra: dict[str, Any] | None = None,
    work_ref: str | None = None,
    parent_audit_id: uuid.UUID | None = None,
    agent_session_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
    run_id: uuid.UUID | None = None,
    actor_sub: str | None = None,
    row_id: uuid.UUID | None = None,
    method: str = "POST",
    path: str = "/mcp",
    secret_read_as: str | None = None,
) -> uuid.UUID:
    """Insert one ``audit_log`` row at ``_BASE + second``; return its id.

    ``payload_extra`` merges into the base ``{op_id, op_class}`` payload so a
    test can stamp the G6.3 ``broadcast_detail_effective`` verdict, the MCP
    writer's ``principal_name``, or extra request params.
    """
    resolved_id = row_id or uuid.uuid4()
    payload: dict[str, Any] = {"op_id": op_id, "op_class": op_class}
    if payload_extra:
        payload.update(payload_extra)

    async def _do() -> uuid.UUID:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                AuditLog(
                    id=resolved_id,
                    occurred_at=_BASE + timedelta(seconds=second),
                    operator_sub=operator_sub,
                    tenant_id=tenant_id,
                    method=method,
                    path=path,
                    status_code=status_code,
                    duration_ms=Decimal("1.0"),
                    payload=payload,
                    work_ref=work_ref,
                    parent_audit_id=parent_audit_id,
                    agent_session_id=agent_session_id,
                    target_id=target_id,
                    run_id=run_id,
                    actor_sub=actor_sub,
                    secret_read_as=secret_read_as,
                )
            )
        return resolved_id

    return asyncio.run(_do())


def _seed_target(*, tenant_id: uuid.UUID, name: str) -> uuid.UUID:
    """Insert one ``targets`` row; return its id (the audit ``target_id``)."""
    target_id = uuid.uuid4()

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                Target(
                    id=target_id,
                    tenant_id=tenant_id,
                    name=name,
                    aliases=[],
                    product="synthetic-product",
                    host=f"{name}.example.test",
                )
            )

    asyncio.run(_do())
    return target_id


def _seed_operation(*, op_id: str, summary: str, group_name: str) -> None:
    """Insert a global ``endpoint_descriptor`` + its ``operation_group``."""

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            group_id = uuid.uuid4()
            session.add(
                OperationGroup(
                    id=group_id,
                    product="synthetic-product",
                    version="1.0",
                    impl_id="synthetic-impl",
                    group_key="grp",
                    name=group_name,
                    when_to_use="when testing",
                )
            )
            session.add(
                EndpointDescriptor(
                    id=uuid.uuid4(),
                    product="synthetic-product",
                    version="1.0",
                    impl_id="synthetic-impl",
                    op_id=op_id,
                    source_kind="typed",
                    summary=summary,
                    group_id=group_id,
                )
            )

    asyncio.run(_do())


def _seed_run(*, tenant_id: uuid.UUID, template: str, state: str) -> uuid.UUID:
    """Insert one ``runbook_runs`` row; return its ``run_id``."""
    run_id = uuid.uuid4()

    async def _do() -> None:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            session.add(
                RunbookRun(
                    run_id=run_id,
                    tenant_id=tenant_id,
                    template_slug=template,
                    template_version=1,
                    assigned_to="op-synthetic",
                    target="synthetic-target",
                    started_by="op-synthetic",
                    state=state,
                )
            )

    asyncio.run(_do())
    return run_id


# One keypair for the whole module. Every seeded session carries a real
# ``operator`` JWT signed with it (unless a test passes its own token), and
# the autouse fixture below serves its JWKS, so the console's operator gate
# can lift the role on every request.
with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    _KEYPAIR = _make_rsa_keypair("ui-audit-drawer-test-kid")
_JWKS = _public_jwks(_KEYPAIR)


@pytest.fixture(autouse=True)
def _jwks_mock(_bff_env: None) -> Iterator[None]:
    """Serve the module keypair's JWKS so the operator role lift succeeds."""
    with respx.mock(assert_all_called=False) as mock:
        _mock_discovery_and_jwks(mock, _JWKS)
        yield


def _operator_token(operator_sub: str, tenant_id: uuid.UUID) -> str:
    """A real ``operator`` JWT for *operator_sub* signed with the module keypair."""
    return _mint_token(
        _KEYPAIR,
        sub=operator_sub,
        tenant_id=str(tenant_id),
        tenant_role=TenantRole.OPERATOR.value,
    )


def _seed_session_sync(
    *,
    tenant_id: uuid.UUID,
    operator_sub: str = _OPERATOR_SUB,
    access_token: str | None = None,
    lifetime: timedelta = timedelta(hours=1),
) -> uuid.UUID:
    """Create a ``web_session`` row carrying *access_token*; return its UUID.

    Without *access_token* the row carries a real ``operator`` JWT, so the
    session passes the console's operator gate.
    """

    async def _do() -> uuid.UUID:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session, session.begin():
            decrypted = await create_session(
                session,
                operator_sub=operator_sub,
                tenant_id=tenant_id,
                access_token=access_token or _operator_token(operator_sub, tenant_id),
                refresh_token="refresh-token-plaintext",
                lifetime=lifetime,
            )
            return decrypted.id

    return asyncio.run(_do())


def _authenticated_client(session_id: uuid.UUID) -> TestClient:
    """Return a TestClient with the session cookie pre-set."""
    client = TestClient(_build_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    return client


def _role_session(
    role: TenantRole,
    *,
    operator_sub: str = _OPERATOR_SUB,
    tenant_id: uuid.UUID = _TENANT_A,
) -> tuple[uuid.UUID, dict[str, Any]]:
    """Seed a session whose access token is a real JWT carrying *role*."""
    access_token = _mint_token(
        _KEYPAIR,
        sub=operator_sub,
        tenant_id=str(tenant_id),
        tenant_role=role.value,
    )
    session_id = _seed_session_sync(
        tenant_id=tenant_id, operator_sub=operator_sub, access_token=access_token
    )
    return session_id, _JWKS


# ===========================================================================
# Authentication boundary
# ===========================================================================


def test_drawer_unauthenticated_redirects_to_login() -> None:
    """``GET /ui/audit/show/{id}`` without a session 302s to the BFF login."""
    with respx.mock(assert_all_called=False):
        client = TestClient(_build_app(), follow_redirects=False)
        response = client.get(f"/ui/audit/show/{uuid.uuid4()}")
    assert response.status_code == 302
    assert response.headers["location"].startswith("/ui/auth/login?return_to=")


# ===========================================================================
# AC2(a): a read/write row renders the full request payload
# ===========================================================================


def test_drawer_renders_full_payload_for_read_row() -> None:
    """AC2(a): a ``read`` row renders the request payload, no 🔒 gate."""
    _seed_tenant(_TENANT_A, "tenant-a")
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.list",
        op_class="read",
        payload_extra={"datacenter": "dc-1", "cluster": "prod"},
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    body = response.text
    assert 'id="audit-drawer"' in body
    assert "vsphere.vm.list" in body
    # The drawer names the row's tenant from the tenant table (#5238).
    assert "<dd data-tenant>Tenant tenant-a</dd>" in body
    # The request payload section renders the non-internal params.
    assert "datacenter" in body
    assert "dc-1" in body
    # No aggregate-only gate for a plain read.
    assert "aggregate-only" not in body
    # The audit-only classification keys are stripped from the rendered
    # payload (op_id/op_class are first-class fields, not request params).
    assert '"op_class"' not in body


# ===========================================================================
# AC2(b): credential_read / audit_query rows render the 🔒 gate, no payload
# ===========================================================================


@pytest.mark.parametrize(
    ("op_id", "op_class"),
    [
        ("vault.kv.read", "credential_read"),
        ("audit.query", "audit_query"),
    ],
)
def test_drawer_gates_sensitive_op_classes(op_id: str, op_class: str) -> None:
    """AC2(b): a sensitive-class row shows 🔒 and never renders its payload."""
    _seed_tenant(_TENANT_A, "tenant-a")
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id=op_id,
        op_class=op_class,
        payload_extra={"secret_path": "kv/data/prod/db", "token": "should-never-render"},
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    body = response.text
    # The 🔒 aggregate-only placeholder renders.
    assert "aggregate-only" in body
    # The placeholder names the gated classes off the single-source set
    # (AGGREGATE_ONLY_OP_CLASSES, imported from the shared gate -- no second
    # copy), so the copy stays honest about what is withheld.
    assert "credential_read" in body
    assert "audit_query" in body
    # The sensitive request payload is never rendered.
    assert "secret_path" not in body
    assert "should-never-render" not in body


# ===========================================================================
# AC2(c): a broadcast_detail_effective="aggregate" row is gated regardless
# ===========================================================================


def test_drawer_gates_row_with_aggregate_effective_override() -> None:
    """AC2(c): ``broadcast_detail_effective="aggregate"`` gates a read row.

    The G6.3 resolver's recorded verdict wins over op-class classification:
    a row that would otherwise show full detail (``read``) is withheld when
    the effective key says ``aggregate``.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.list",
        op_class="read",
        payload_extra={
            "broadcast_detail_effective": "aggregate",
            "datacenter": "dc-secret",
        },
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    body = response.text
    assert "aggregate-only" in body
    assert "dc-secret" not in body


def test_drawer_renders_full_when_effective_full_overrides_sensitive_class() -> None:
    """A ``broadcast_detail_effective="full"`` override un-gates a sensitive op.

    The recorded verdict is authoritative in both directions: a per-tenant
    override that flipped a normally-sensitive op to full detail renders the
    payload despite the op-class membership.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id="vault.kv.read",
        op_class="credential_read",
        payload_extra={
            "broadcast_detail_effective": "full",
            "mount": "kv-public",
        },
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    body = response.text
    assert "aggregate-only" not in body
    assert "kv-public" in body


# ===========================================================================
# AC2(d): a foreign-tenant audit_id returns 404 (not 403, not 200)
# ===========================================================================


def test_drawer_foreign_tenant_id_returns_404() -> None:
    """AC2(d): a tenant-B row id returns 404 for a tenant-A session."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    foreign_id = _seed_audit_row(
        tenant_id=_TENANT_B,
        op_id="tenant.b.secret.op",
        payload_extra={"leak": "must-not-appear"},
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{foreign_id}")

    # 404 (the boundary is opaque), never 403 (would confirm the id exists)
    # and never 200 (would leak the row).
    assert response.status_code == 404, response.text
    body = response.text
    assert "Audit row not found" in body
    assert "must-not-appear" not in body
    assert "tenant.b.secret.op" not in body


# ===========================================================================
# AC2(e): a non-existent audit_id returns 404
# ===========================================================================


def test_drawer_unknown_id_returns_404() -> None:
    """AC2(e): an id that matches no row returns the 404 not-found fragment."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    unknown = uuid.uuid4()
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{unknown}")
    assert response.status_code == 404, response.text
    assert "Audit row not found" in response.text


# ===========================================================================
# Lineage: parent-row deep-link
# ===========================================================================


def test_drawer_renders_parent_row_deep_link() -> None:
    """A row carrying ``parent_audit_id`` renders a parent-row deep-link."""
    _seed_tenant(_TENANT_A, "tenant-a")
    parent_id = _seed_audit_row(tenant_id=_TENANT_A, second=0, op_id="parent.op")
    child_id = _seed_audit_row(
        tenant_id=_TENANT_A, second=1, op_id="child.op", parent_audit_id=parent_id
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{child_id}")

    assert response.status_code == 200, response.text
    assert f"/ui/audit/show/{parent_id}" in response.text


# ===========================================================================
# AC5: the replay deep-link is TENANT_ADMIN-gated
# ===========================================================================


def test_drawer_replay_link_disabled_for_operator() -> None:
    """AC5: an operator-role lift renders the replay link disabled (tooltip)."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_uuid = uuid.uuid4()
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A, op_id="agent.session.op", agent_session_id=session_uuid
    )
    # Plaintext token -> soft role lift fails to operator.
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    body = response.text
    assert "btn-disabled" in body
    assert "tenant_admin role" in body
    # No enabled deep-link to the replay surface for a plain operator.
    assert f"/ui/audit/sessions/{session_uuid}/replay" not in body


def test_drawer_replay_link_enabled_for_tenant_admin() -> None:
    """AC5: a tenant_admin lift renders the replay link enabled + deep-linked."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_uuid = uuid.uuid4()
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A, op_id="agent.session.op", agent_session_id=session_uuid
    )
    session_id, jwks = _role_session(TenantRole.TENANT_ADMIN)

    mock = respx.mock(assert_all_called=False)
    mock.start()
    try:
        _mock_discovery_and_jwks(mock, jwks)
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")
    finally:
        mock.stop()

    assert response.status_code == 200, response.text
    body = response.text
    assert f"/ui/audit/sessions/{session_uuid}/replay" in body


def test_drawer_cli_session_row_has_no_replay_link() -> None:
    """A CLI login session row shows no replay link and no greyed-out replay button."""
    _seed_tenant(_TENANT_A, "tenant-a")
    session_uuid = uuid.uuid4()
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id="cli.session.op",
        agent_session_id=session_uuid,
        payload_extra={SESSION_FROM_CLIENT_KEY: True},
    )
    session_id, jwks = _role_session(TenantRole.TENANT_ADMIN)

    mock = respx.mock(assert_all_called=False)
    mock.start()
    try:
        _mock_discovery_and_jwks(mock, jwks)
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")
    finally:
        mock.stop()

    assert response.status_code == 200, response.text
    body = response.text
    assert f"/ui/audit/sessions/{session_uuid}/replay" not in body
    assert "Replay agent session" not in body
    assert "replay session" not in body


# ===========================================================================
# Deep-link: the ?audit_id= page query pre-renders the drawer
# ===========================================================================


def test_page_deep_link_pre_renders_drawer() -> None:
    """``GET /ui/audit?audit_id=<id>`` opens the page with the drawer rendered."""
    _seed_tenant(_TENANT_A, "tenant-a")
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.poweron",
        op_class="write",
        payload_extra={"vm": "web-01"},
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit?audit_id={row_id}")

    assert response.status_code == 200, response.text
    body = response.text
    # Full page chrome + the pre-rendered drawer for the deep-linked row.
    assert "<title>Audit" in body
    assert 'aria-label="Audit row detail drawer"' in body
    assert "web-01" in body


def test_page_deep_link_unknown_id_renders_page_without_drawer() -> None:
    """A bad ``?audit_id=`` renders the page (200) with no open drawer."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_audit_row(tenant_id=_TENANT_A, op_id="vsphere.vm.list")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit?audit_id={uuid.uuid4()}")

    # The page itself is not a 404 -- only the dedicated drawer fragment is.
    assert response.status_code == 200, response.text
    body = response.text
    assert "<title>Audit" in body
    assert 'aria-label="Audit row detail drawer"' not in body


# ===========================================================================
# internal#236: reference-resolution substance
# ===========================================================================


def test_drawer_renders_resolved_substance() -> None:
    """A row's references resolve to named, linked substance, not raw GUIDs.

    Principal display name (+ service marker for a delegated actor), target
    name linked to its detail page, operation summary + group, and the
    plain-language "what happened" line -- resolved from the stores the
    backplane already has.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="edge-gateway-01")
    _seed_operation(
        op_id="vsphere.vm.list", summary="List virtual machines", group_name="Inventory"
    )
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.list",
        operator_sub="6e776fc1-aaaa-bbbb-cccc-ddddeeeeffff",
        payload_extra={"principal_name": "Ada Lovelace"},
        target_id=target_id,
        agent_session_id=uuid.uuid4(),
        actor_sub="agent-sub-1",
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    body = response.text
    # Principal resolves to the display name + a non-interactive service marker.
    assert "Ada Lovelace" in body
    assert ">service</span>" in body
    # Target resolves to a linked name (raw id only in the title attribute).
    assert "edge-gateway-01" in body
    assert "/ui/connectors/edge-gateway-01" in body
    # Operation resolves to its human summary + group.
    assert "List virtual machines" in body
    assert "Inventory" in body
    # The plain-language "what happened" banner is present.
    assert 'aria-label="What happened"' in body
    # The raw target GUID is NOT rendered as the primary label (name wins);
    # it remains reachable only via the chip's title attribute.
    assert f">{target_id}</a>" not in body


def test_drawer_unresolved_target_shows_marker_and_raw_id() -> None:
    """A target_id with no live target degrades to raw id + unresolved marker."""
    _seed_tenant(_TENANT_A, "tenant-a")
    orphan_target = uuid.uuid4()
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.list",
        target_id=orphan_target,
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    body = response.text
    # The raw id stays reachable, flagged unresolved (never blank, never crash).
    assert str(orphan_target) in body
    assert ">unresolved</span>" in body


def test_drawer_renders_run_lineage_link() -> None:
    """A row issued inside a runbook run links to the resolved run."""
    _seed_tenant(_TENANT_A, "tenant-a")
    run_id = _seed_run(tenant_id=_TENANT_A, template="nightly-drain", state="in_progress")
    row_id = _seed_audit_row(tenant_id=_TENANT_A, op_id="vsphere.vm.list", run_id=run_id)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    body = response.text
    assert f"/ui/runbooks/runs/{run_id}" in body
    assert "nightly-drain" in body


def test_drawer_parent_lineage_is_labelled_not_bare_uuid() -> None:
    """The parent lineage link carries the resolved op label, not just a UUID."""
    _seed_tenant(_TENANT_A, "tenant-a")
    parent_id = _seed_audit_row(tenant_id=_TENANT_A, second=0, op_id="vsphere.vm.create")
    child_id = _seed_audit_row(
        tenant_id=_TENANT_A, second=1, op_id="vsphere.vm.poweron", parent_audit_id=parent_id
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{child_id}")

    assert response.status_code == 200, response.text
    body = response.text
    # The link is still there (unchanged deep-link contract)...
    assert f"/ui/audit/show/{parent_id}" in body
    # ...but labelled with the parent op, not a bare UUID.
    assert "parent: vsphere.vm.create" in body


def test_drawer_shows_withdraw_row_as_withdrawn_not_as_a_run() -> None:
    """#5717: a withdraw row says "Withdrawn" and that the operation did not run."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="edge-gateway-01")
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.delete",
        op_class="write",
        operator_sub="op-sender",
        target_id=target_id,
        method="APPROVAL",
        path="approval.withdraw",
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    body = response.text
    assert "Withdrawn" in body
    assert (
        "withdrew the approval request for vsphere.vm.delete on edge-gateway-01. "
        "The operation did not run." in body
    )
    assert " ran vsphere.vm.delete" not in body
    assert "→ OK" not in body


@pytest.mark.parametrize(
    ("state", "code", "label", "tone", "words"),
    [
        ("waiting", 202, "Awaiting approval", "warning", "was waiting for approval"),
        (
            "approved_not_started",
            200,
            "Approved, not run yet",
            "warning",
            "was approved and had not run yet",
        ),
        (
            "approved_started",
            200,
            "Approved, run started, no result yet",
            "warning",
            "was approved and its run had started, with no result yet",
        ),
        (
            "approved_executed",
            200,
            "Approved, run OK",
            "success",
            "was approved and its run finished OK",
        ),
        (
            "approved_failed",
            200,
            "Approved, run failed",
            "error",
            "was approved and its run failed",
        ),
        (
            "approved_uncertain",
            200,
            "Approved, result unknown: check the target before you run it again",
            "error",
            "was approved and its result is unknown",
        ),
    ],
)
def test_drawer_shows_a_retry_row_by_the_request_state(
    state: str, code: int, label: str, tone: str, words: str
) -> None:
    """A retry row shows the state of the request it found, never "ran" or a green OK."""
    _seed_tenant(_TENANT_A, "tenant-a")
    target_id = _seed_target(tenant_id=_TENANT_A, name="edge-gateway-01")
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.delete",
        op_class="write",
        target_id=target_id,
        method="APPROVAL",
        path="approval.reuse",
        status_code=code,
        payload_extra={"request_state": state},
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    body = response.text
    assert label in body
    assert f"badge-{tone}" in body
    assert "asked again for vsphere.vm.delete on edge-gateway-01 with the same key." in body
    assert f"At that time the request {words}" in body
    assert " ran vsphere.vm.delete" not in body
    if state != "approved_executed":
        assert "→ OK" not in body


def test_drawer_shows_via_from_the_client_block() -> None:
    """A row with a ``client`` block shows "Via: <client> (<channel>)"."""
    _seed_tenant(_TENANT_A, "tenant-a")
    with_block = _seed_audit_row(
        tenant_id=_TENANT_A,
        payload_extra={"client": {"azp": "meho-mcp", "channel": "token"}},
    )
    without_block = _seed_audit_row(tenant_id=_TENANT_A, second=1)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        shown = client.get(f"/ui/audit/show/{with_block}")
        older = client.get(f"/ui/audit/show/{without_block}")

    assert shown.status_code == 200, shown.text
    assert "<dd data-via>meho-mcp (token)</dd>" in shown.text
    assert older.status_code == 200, older.text
    assert "data-via" not in older.text


def test_drawer_shows_secret_read_as_with_the_switch_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """With AUDIT_SECRET_READ_AS on, the drawer names the login the store accepted."""
    monkeypatch.setenv("AUDIT_SECRET_READ_AS", "true")
    get_settings.cache_clear()
    _seed_tenant(_TENANT_A, "tenant-a")
    with_read = _seed_audit_row(tenant_id=_TENANT_A, secret_read_as="approver-sub")
    without_read = _seed_audit_row(tenant_id=_TENANT_A, second=1)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        shown = client.get(f"/ui/audit/show/{with_read}")
        no_read = client.get(f"/ui/audit/show/{without_read}")
        deep_link = client.get(f"/ui/audit?audit_id={with_read}")

    assert shown.status_code == 200, shown.text
    assert "Secret read as" in shown.text
    assert ">approver-sub</dd>" in shown.text
    assert deep_link.status_code == 200, deep_link.text
    assert ">approver-sub</dd>" in deep_link.text
    assert no_read.status_code == 200, no_read.text
    assert "Secret read as" not in no_read.text
    assert "data-secret-read-as" not in no_read.text


def test_drawer_hides_secret_read_as_with_the_switch_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """With AUDIT_SECRET_READ_AS off, the drawer of a row with a value shows nothing new."""
    monkeypatch.setenv("AUDIT_SECRET_READ_AS", "false")
    get_settings.cache_clear()
    _seed_tenant(_TENANT_A, "tenant-a")
    row_id = _seed_audit_row(tenant_id=_TENANT_A, secret_read_as="approver-sub")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        shown = client.get(f"/ui/audit/show/{row_id}")

    assert shown.status_code == 200, shown.text
    assert "Secret read as" not in shown.text
    assert "data-secret-read-as" not in shown.text
    assert "approver-sub" not in shown.text


# ===========================================================================
# Stored session (#4904)
# ===========================================================================


def _seed_hosted_run_session(run_id: uuid.UUID) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            add_run_session(
                session, run_id=run_id, tenant_id=_TENANT_A, started_by="op-x", agent_name="ops"
            )

    asyncio.run(_do())


def _seed_uploaded_session(session_id: str, mcp_session_id: uuid.UUID) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            record = AgentSessionRecord(
                id=uuid.uuid4(),
                tenant_id=_TENANT_A,
                session_id=session_id,
                uploaded_by_sub="op-actor",
                project="infra",
                app="claude-code",
                state="ended",
                files={},
                upload_count=1,
                created_at=_BASE,
                last_seen_at=_BASE,
            )
            session.add(record)
            await session.flush()
            session.add(
                AgentSessionLink(
                    record_id=record.id,
                    mcp_session_id=mcp_session_id,
                    tenant_id=_TENANT_A,
                    work_ref=None,
                    linked_at=_BASE,
                )
            )

    asyncio.run(_do())


def _session_links_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIT_SESSION_LINKS", "true")
    get_settings.cache_clear()


def test_drawer_links_a_hosted_run_row_to_its_run(monkeypatch: pytest.MonkeyPatch) -> None:
    """A tool call of a hosted run links to the run page."""
    _session_links_on(monkeypatch)
    _seed_tenant(_TENANT_A, "tenant-a")
    run_id = uuid.uuid4()
    _seed_hosted_run_session(run_id)
    row_id = _seed_audit_row(tenant_id=_TENANT_A, agent_session_id=run_id)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        response = _authenticated_client(session_id).get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    assert "data-stored-session" in response.text
    assert f'href="/ui/agents/runs/{run_id}"' in response.text


def test_drawer_names_the_uploaded_session_of_an_mcp_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """An MCP call of an uploaded session names the session and the command to read it."""
    _session_links_on(monkeypatch)
    _seed_tenant(_TENANT_A, "tenant-a")
    mcp_session = uuid.uuid4()
    _seed_uploaded_session("claude-session-1", mcp_session)
    row_id = _seed_audit_row(tenant_id=_TENANT_A, agent_session_id=mcp_session)
    plain_row = _seed_audit_row(tenant_id=_TENANT_A, second=1, agent_session_id=uuid.uuid4())
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        linked = client.get(f"/ui/audit/show/{row_id}")
        plain = client.get(f"/ui/audit/show/{plain_row}")

    assert linked.status_code == 200, linked.text
    assert "meho sessions show claude-session-1" in linked.text
    assert plain.status_code == 200, plain.text
    assert "data-stored-session" not in plain.text


def test_drawer_shows_no_stored_session_with_the_switch_off() -> None:
    """With ``AUDIT_SESSION_LINKS`` off (the default) the drawer has no such part."""
    _seed_tenant(_TENANT_A, "tenant-a")
    run_id = uuid.uuid4()
    _seed_hosted_run_session(run_id)
    row_id = _seed_audit_row(tenant_id=_TENANT_A, agent_session_id=run_id)
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        response = _authenticated_client(session_id).get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    assert "data-stored-session" not in response.text


def test_drawer_hides_the_stored_session_from_an_agent_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A login that may not read sessions sees no part and no session id."""
    _session_links_on(monkeypatch)
    _seed_tenant(_TENANT_A, "tenant-a")
    mcp_session = uuid.uuid4()
    _seed_uploaded_session("claude-session-2", mcp_session)
    row_id = _seed_audit_row(tenant_id=_TENANT_A, agent_session_id=mcp_session)
    token = _mint_token(
        _KEYPAIR,
        sub=_OPERATOR_SUB,
        tenant_id=str(_TENANT_A),
        tenant_role=TenantRole.OPERATOR.value,
        principal_kind="agent",
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A, access_token=token)
    with respx.mock(assert_all_called=False):
        response = _authenticated_client(session_id).get(f"/ui/audit/show/{row_id}")

    assert response.status_code == 200, response.text
    assert "data-stored-session" not in response.text
    assert "claude-session-2" not in response.text


# ===========================================================================
# Error box, dialog markup and Copy button
# ===========================================================================


def _drawer_body(row_id: uuid.UUID) -> str:
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        response = _authenticated_client(session_id).get(f"/ui/audit/show/{row_id}")
    assert response.status_code == 200, response.text
    return response.text


def test_drawer_error_box_shows_the_stored_error_of_a_failed_row() -> None:
    """A failed row shows the error code the dispatcher stores under ``error``."""
    _seed_tenant(_TENANT_A, "tenant-a")
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.poweron",
        op_class="write",
        status_code=502,
        payload_extra={"error": {"error_code": "upstream_unreachable"}},
    )
    body = _drawer_body(row_id)

    opening = body.split("data-audit-error-callout", 1)[0].rsplit("<div", 1)[1]
    assert "alert-error" in opening
    box = body.split("data-audit-error-callout", 1)[1].split("</div>", 1)[0]
    assert "upstream_unreachable" in box


def test_drawer_error_box_tells_a_missing_role_from_a_refused_grant() -> None:
    """Two denied rows with different reason codes show different texts."""
    _seed_tenant(_TENANT_A, "tenant-a")
    boxes = []
    for reason_code, reason in (
        ("role_insufficient", "the role Reader cannot change targets"),
        ("agent_grant_denied", "no grant covers this target"),
    ):
        row_id = _seed_audit_row(
            tenant_id=_TENANT_A,
            op_id="vsphere.vm.poweron",
            op_class="write",
            status_code=403,
            payload_extra={
                "error": {"error_code": "denied", "reason_code": reason_code, "reason": reason}
            },
        )
        body = _drawer_body(row_id)
        boxes.append(body.split("data-audit-error-callout", 1)[1].split("</div>", 1)[0])

    assert "denied (role_insufficient): the role Reader cannot change targets" in boxes[0]
    assert "denied (agent_grant_denied): no grant covers this target" in boxes[1]


def test_drawer_shows_no_error_box_for_an_approved_row_with_a_reason() -> None:
    """A ``reason`` on a successful decision row is not an error."""
    _seed_tenant(_TENANT_A, "tenant-a")
    row_id = _seed_audit_row(
        tenant_id=_TENANT_A,
        op_id="vsphere.vm.poweron",
        op_class="write",
        status_code=200,
        payload_extra={"reason": "covered by a standing grant"},
    )
    body = _drawer_body(row_id)

    assert "data-audit-error-callout" not in body
    assert "alert-error" not in body


def test_drawer_is_a_dialog_without_aria_modal() -> None:
    """The drawer does not move the focus into itself, so it is not marked modal."""
    _seed_tenant(_TENANT_A, "tenant-a")
    body = _drawer_body(_seed_audit_row(tenant_id=_TENANT_A))

    aside = body.split('id="audit-drawer"', 1)[1].split(">", 1)[0]
    assert 'role="dialog"' in aside
    assert "aria-modal" not in body


def test_drawer_copy_button_says_copied_only_after_the_write() -> None:
    """The Copy JSON label follows the result of the clipboard write."""
    _seed_tenant(_TENANT_A, "tenant-a")
    body = _drawer_body(_seed_audit_row(tenant_id=_TENANT_A, payload_extra={"datacenter": "dc-1"}))

    click = body.split("Copy JSON", 1)[0].rsplit("x-on:click=", 1)[1]
    assert "writeText($refs.rawPayload.textContent).then(() => 'copied', () => 'failed')" in click
    assert ".then((state) => { copyState = state;" in click
    assert "copied = true" not in click
    assert "Copy failed" in body
