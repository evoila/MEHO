# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""MEHO makes no delete grant, and a stored delete grant row is never read.

* **Create** -- a grant with any delete sign is refused, also for a tenant
  admin, and ``sandbox_delete_grant`` is never written. An ordinary grant
  keeps today's rules (expiry optional).
* **List, get, revoke** -- they do not read the old delete-grant table.
* **REST** -- a machine token gets 403 (``human_principal_required``, or
  ``runner_scope_violation`` for a runner); a person gets 422 for a delete
  grant and 201 for an ordinary one.
* **Console** -- a machine session is refused; a delete grant is refused
  with the error on the page; the page shows no sandbox part (no banner,
  no renew form, no renew route) and leaves stored delete grant rows out
  before the page is cut.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

import tests.test_ui_agent_grants as agent_grants_test
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    SandboxDeleteGrant,
    ServicePrincipalGrant,
    Target,
)
from meho_backplane.main import app
from meho_backplane.operations.service_grant_schemas import ServiceGrantCreate
from meho_backplane.operations.service_grants import (
    GrantValidationError,
    ServicePrincipalGrantService,
)
from meho_backplane.settings import get_settings
from tests._grant_rows import rows_in, seed_grant_row, soon
from tests._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from tests._oidc_jwt_helpers import ISSUER as _ISSUER
from tests._oidc_jwt_helpers import (
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests.test_ui_agent_grants import (
    _OP_A,
    _TENANT_A,
    _admin_token,
    _authenticated_client,
    _csrf_headers,
    _make_keypair_and_jwks,
    _seed_session_sync,
    _seed_tenant,
)

_RENEW_URL = "/ui/grants/service/renew-delete-grants"

_TENANT = _TENANT_A
_PRINCIPAL = "svc:test-runner"
_CONNECTOR = "vmware-rest-9.0"
_CREATOR = "op-admin"
_BASE = "/api/v1/service-principals/grants"

#: One op id per delete sign. The level, verb and tag signs need a stored
#: descriptor; the name, the vendor action name and the delete step need
#: only the op id.
_DELETE_SIGNS: dict[str, tuple[str, dict[str, Any] | None]] = {
    "level": (
        "vmware.composite.vm.destroy",
        {"source_kind": "composite", "safety_level": "destructive", "tags": ["write"]},
    ),
    "verb": (
        "DELETE:/vcenter/vm/{vm}",
        {"source_kind": "ingested", "method": "DELETE", "safety_level": "dangerous"},
    ),
    "tag": (
        "vault.sys.seal",
        {
            "source_kind": "typed",
            "method": "POST",
            "safety_level": "dangerous",
            "tags": ["write", "destructive"],
        },
    ),
    "name": ("vault.sys.policy.delete", None),
    "vendor_action_name": ("POST:/VirtualMachine/{moId}/Destroy_Task", None),
    "delete_step": ("DELETE:/vcenter/namespaces/instances/{namespace}", None),
}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


async def _seed_descriptor(op_id: str, fields: dict[str, Any]) -> None:
    async with get_sessionmaker()() as session:
        session.add(
            EndpointDescriptor(
                tenant_id=_TENANT,
                product="vmware",
                version="9.0",
                impl_id="vmware-rest",
                op_id=op_id,
                is_enabled=True,
                requires_approval=False,
                parameter_schema={},
                **fields,
            )
        )
        await session.commit()


def _payload(op_id: str, **overrides: Any) -> ServiceGrantCreate:
    fields: dict[str, Any] = {
        "principal_sub": _PRINCIPAL,
        "op_id": op_id,
        "connector_id": _CONNECTOR,
        "reason": "disposable test run",
        "expires_at": soon(),
    }
    fields.update(overrides)
    return ServiceGrantCreate(**fields)


async def _create_audit_payloads(path: str) -> list[dict[str, Any]]:
    async with get_sessionmaker()() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == path))).scalars().all()
        )
    return [row.payload for row in rows if row.payload.get("op_id") == "service_grant.create"]


async def _grant_rows(model: Any, op_id: str) -> int:
    async with get_sessionmaker()() as session:
        return len(
            (await session.execute(select(model).where(model.op_id == op_id))).scalars().all()
        )


async def _stored_delete_grant(**fields: Any) -> uuid.UUID:
    """Write a row into the old delete-grant table, as an earlier release did."""
    fields.setdefault("expires_at", soon())
    return await seed_grant_row(
        model=SandboxDeleteGrant,
        principal_sub=_PRINCIPAL,
        connector_id=_CONNECTOR,
        **fields,
    )


# ---------------------------------------------------------------------------
# Create: every delete sign is refused; the delete-grant table stays empty
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("sign", sorted(_DELETE_SIGNS))
async def test_create_refuses_every_delete_sign(sign: str) -> None:
    op_id, fields = _DELETE_SIGNS[sign]
    if fields is not None:
        await _seed_descriptor(op_id, fields)
    with pytest.raises(GrantValidationError):
        await ServicePrincipalGrantService().create(
            _TENANT, _CREATOR, _payload(op_id), from_console=True
        )
    assert await rows_in(SandboxDeleteGrant) == 0
    assert await rows_in(ServicePrincipalGrant) == 0


@pytest.mark.asyncio
async def test_a_tenant_admin_gets_no_delete_grant() -> None:
    with pytest.raises(GrantValidationError):
        await ServicePrincipalGrantService().create(
            _TENANT,
            _CREATOR,
            _payload("vault.sys.policy.delete"),
            creator_role=TenantRole.TENANT_ADMIN,
        )
    assert await rows_in(SandboxDeleteGrant) == 0
    assert await rows_in(ServicePrincipalGrant) == 0


@pytest.mark.asyncio
async def test_ordinary_grant_keeps_todays_rules() -> None:
    """No delete sign: expiry optional, stored in the ordinary table, console mark not needed."""
    entry = await ServicePrincipalGrantService().create(
        _TENANT, _CREATOR, _payload("vmware.composite.vm.power", expires_at=None)
    )
    assert entry.delete_grant is False
    assert entry.expires_at is None
    assert await rows_in(ServicePrincipalGrant) == 1
    assert await rows_in(SandboxDeleteGrant) == 0


# ---------------------------------------------------------------------------
# List, get and revoke do not read the old delete-grant table
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_get_and_revoke_never_read_the_delete_grant_table() -> None:
    """A delete grant row exists; list and get do not see it, and revoke finds nothing."""
    delete_id = await _stored_delete_grant(tenant_id=_TENANT, op_id="vault.sys.policy.delete")
    svc = ServicePrincipalGrantService()
    assert await svc.list_(_TENANT) == []
    assert await svc.get(_TENANT, delete_id) is None
    assert await svc.revoke(_TENANT, delete_id, _CREATOR) is False


# ---------------------------------------------------------------------------
# REST: a delete grant is refused with the right code for each token kind
# ---------------------------------------------------------------------------


@pytest.fixture
def client() -> Iterator[TestClient]:
    yield TestClient(app)


_DELETE_BODY = {
    "principal_sub": _PRINCIPAL,
    "op_id": "vault.sys.policy.delete",
    "connector_id": _CONNECTOR,
    "reason": "disposable test run",
}


def _person_token(key: Any) -> str:
    return mint_token(
        key, sub="op-person", tenant_role=TenantRole.OPERATOR.value, tenant_id=str(_TENANT)
    )


def _post(client: TestClient, token: str, body: dict[str, Any], **headers: str) -> Any:
    return client.post(_BASE, headers={"Authorization": f"Bearer {token}", **headers}, json=body)


@pytest.mark.parametrize("kind", ["agent", "service"])
def test_rest_machine_token_gets_human_principal_required(client: TestClient, kind: str) -> None:
    key = make_rsa_keypair(f"kid-{kind}")
    token = mint_token(
        key,
        sub=f"machine-{kind}",
        tenant_role=TenantRole.OPERATOR.value,
        tenant_id=str(_TENANT),
        principal_kind=kind,
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        response = _post(client, token, {**_DELETE_BODY, "expires_at": soon().isoformat()})
    assert response.status_code == 403, response.text
    assert response.json()["detail"].startswith("human_principal_required")


def test_rest_person_gets_422_for_a_delete_grant(client: TestClient) -> None:
    key = make_rsa_keypair("kid-off")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        response = _post(client, _person_token(key), _DELETE_BODY)
    assert response.status_code == 422, response.text


def test_rest_ordinary_grant_without_expiry(client: TestClient) -> None:
    key = make_rsa_keypair("kid-ordinary")
    body = {**_DELETE_BODY, "op_id": "vmware.composite.vm.power"}
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        response = _post(client, _person_token(key), body)
    assert response.status_code == 201, response.text
    assert response.json()["delete_grant"] is False
    assert response.json()["expires_at"] is None


# ---------------------------------------------------------------------------
# REST: a login with the tenant admin role
# ---------------------------------------------------------------------------


def _admin_person_token(key: Any) -> str:
    return mint_token(
        key, sub="op-admin", tenant_role=TenantRole.TENANT_ADMIN.value, tenant_id=str(_TENANT)
    )


@pytest.mark.parametrize("kind", ["agent", "service", "runner"])
def test_rest_admin_machine_token_is_refused(client: TestClient, kind: str) -> None:
    key = make_rsa_keypair(f"kid-api-{kind}")
    token = mint_token(
        key,
        sub=f"machine-{kind}",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT),
        principal_kind=kind,
        runner_id=str(uuid.uuid4()) if kind == "runner" else None,
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        response = _post(client, token, {**_DELETE_BODY, "expires_at": soon().isoformat()})
    assert response.status_code == 403, response.text
    # A runner token is stopped even earlier, by the runner path guard.
    expected = "runner_scope_violation" if kind == "runner" else "human_principal_required"
    assert response.json()["detail"].startswith(expected)
    assert asyncio.run(rows_in(SandboxDeleteGrant)) == 0


def test_rest_admin_person_gets_422_for_a_delete_grant(client: TestClient) -> None:
    key = make_rsa_keypair("kid-api-off")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        response = _post(
            client, _admin_person_token(key), {**_DELETE_BODY, "expires_at": soon().isoformat()}
        )
    assert response.status_code == 422, response.text
    assert asyncio.run(rows_in(SandboxDeleteGrant)) == 0


# ---------------------------------------------------------------------------
# Console: the grant page refuses delete grants and leaves stored ones out
# ---------------------------------------------------------------------------


@pytest.fixture
def _console_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from agent_grants_test._bff_env.__wrapped__(monkeypatch)


def _admin_client(*, csrf: bool = False) -> Any:
    keypair, jwks = _make_keypair_and_jwks()
    session_id = _seed_session_sync(
        tenant_id=_TENANT_A, access_token=_admin_token(keypair), operator_sub=_OP_A
    )
    return _authenticated_client(session_id=session_id, jwks=jwks, with_csrf=csrf)


def _machine_admin_client(kind: str, *, csrf: bool = False) -> Any:
    """A console session whose access token is a machine login with the admin role."""
    keypair, jwks = _make_keypair_and_jwks()
    sub = f"machine-{kind}"
    token = mint_token(
        keypair,
        sub=sub,
        tenant_id=str(_TENANT_A),
        tenant_role=TenantRole.TENANT_ADMIN.value,
        principal_kind=kind,
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A, access_token=token, operator_sub=sub)
    return _authenticated_client(session_id=session_id, jwks=jwks, with_csrf=csrf)


def _renew_form(**overrides: str) -> dict[str, str]:
    form = {"principal_sub": _PRINCIPAL, "expires_at": soon(20).isoformat(), "reason": ""}
    form.update(overrides)
    return form


def _console_form(**overrides: str) -> dict[str, str]:
    form = {
        "kind": "service",
        "principal_sub": _PRINCIPAL,
        "op": "vault.sys.policy.delete",
        "connector_id": _CONNECTOR,
        "target_id": "",
        "target_product": "",
        "target_name_pattern": "",
        "reason": "disposable test run",
        "expires_at": soon().isoformat(),
    }
    form.update(overrides)
    return form


@pytest.mark.usefixtures("_console_env")
@pytest.mark.parametrize("kind", ["agent", "service"])
def test_console_refuses_a_machine_session(kind: str) -> None:
    """A machine token that says tenant_admin does not make a grant.

    An agent acts with operator rights, so the role check refuses it first.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    client, mock, token = _machine_admin_client(kind, csrf=True)
    try:
        response = client.post(
            "/ui/grants/create", data=_console_form(), headers=_csrf_headers(token)
        )
    finally:
        mock.stop()
    assert response.status_code == 403, response.text
    refusal = "grants_require_tenant_admin" if kind == "agent" else "human_principal_required"
    assert refusal in response.text
    assert asyncio.run(rows_in(SandboxDeleteGrant)) == 0
    assert asyncio.run(rows_in(ServicePrincipalGrant)) == 0


@pytest.mark.usefixtures("_console_env")
def test_console_refuses_an_ordinary_grant_from_a_machine_session() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    client, mock, token = _machine_admin_client("service", csrf=True)
    try:
        response = client.post(
            "/ui/grants/create",
            data=_console_form(op="vmware.composite.vm.power", expires_at=""),
            headers=_csrf_headers(token),
        )
    finally:
        mock.stop()
    assert response.status_code == 403, response.text
    assert asyncio.run(rows_in(ServicePrincipalGrant)) == 0


@pytest.mark.usefixtures("_console_env")
def test_console_refuses_a_delete_grant_and_has_no_sandbox_part() -> None:
    """No delete grant, no banner, no renew form, no renew route."""
    _seed_tenant(_TENANT_A, "tenant-a")
    client, mock, token = _admin_client(csrf=True)
    try:
        form = client.get("/ui/grants/create")
        response = client.post(
            "/ui/grants/create", data=_console_form(), headers=_csrf_headers(token)
        )
        page = client.get("/ui/grants")
        renewed = client.post(_RENEW_URL, data=_renew_form(), headers=_csrf_headers(token))
    finally:
        mock.stop()
    assert form.status_code == 200, form.text
    assert "data-sandbox-delete-grant-note" not in form.text
    assert "Delete-shaped operations cannot be granted" in form.text
    assert response.status_code == 422
    assert '<div class="alert alert-error" role="alert">' in response.text
    assert page.status_code == 200, page.text
    assert "data-sandbox-banner" not in page.text
    assert "data-renew-delete-grants" not in page.text
    assert renewed.status_code in (404, 405), renewed.text
    assert asyncio.run(rows_in(SandboxDeleteGrant)) == 0
    assert asyncio.run(rows_in(ServicePrincipalGrant)) == 0


@pytest.mark.usefixtures("_console_env")
def test_console_page_leaves_a_saved_delete_grant_out_before_paging() -> None:
    """Two saved delete grants are newer than the one ordinary grant.

    A page of one row shows the ordinary grant and has no next page: the
    delete grants are left out before the page is cut, not after.
    """
    _seed_tenant(_TENANT_A, "tenant-a")

    async def _seed() -> tuple[uuid.UUID, list[uuid.UUID]]:
        target_id = uuid.uuid4()
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                Target(
                    id=target_id,
                    tenant_id=_TENANT_A,
                    name="gone-vcenter",
                    aliases=[],
                    product="vmware",
                    host="gone.test",
                    port=443,
                    deleted_at=datetime.now(UTC),
                )
            )
        ordinary = await seed_grant_row(
            model=ServicePrincipalGrant,
            tenant_id=_TENANT_A,
            principal_sub=_PRINCIPAL,
            op_id="vmware.composite.vm.power",
            connector_id=_CONNECTOR,
        )
        # The first delete grant names a deleted target, so it is orphaned.
        deletes = [
            await _stored_delete_grant(tenant_id=_TENANT_A, op_id=op_id, target_id=target)
            for op_id, target in (
                ("vault.sys.policy.delete", target_id),
                ("DELETE:/vcenter/vm/{vm}", None),
            )
        ]
        return ordinary, deletes

    ordinary_id, delete_ids = asyncio.run(_seed())
    client, mock, _token = _admin_client()
    try:
        page = client.get("/ui/grants", params={"limit": 1})
        all_rows = client.get("/ui/grants", params={"include_expired": "true"})
    finally:
        mock.stop()
    assert page.status_code == 200, page.text
    assert f'data-grant-id="{ordinary_id}"' in page.text
    assert "service_offset=1" not in page.text
    for shown in (page, all_rows):
        for delete_id in delete_ids:
            assert str(delete_id) not in shown.text
        assert "vault.sys.policy.delete" not in shown.text
        assert "data-grant-remediation" not in shown.text
        assert "data-delete-grant" not in shown.text
