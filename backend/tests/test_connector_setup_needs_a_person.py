# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Only a person may import, switch on, switch off, edit or delete a connector.

The same holds for turning a built-in operation on or off for a tenant.
These writes decide what every agent of the tenant can call, so a service
or runner login with ``tenant_admin`` must not make them.

* **REST** -- ``POST /ingest``, ``PATCH /{id}/groups/{key}``,
  ``PATCH /{id}/operations/{op}``,
  ``POST /{id}/enable``, ``POST /{id}/disable``, ``DELETE /{id}`` and the two
  ``PUT /{id}/tenant-settings/...`` routes answer 403
  ``human_principal_required`` to a service or runner login, also to a
  token that MEHO reads as a service login (no ``principal_kind`` claim,
  a service-account user name), and also when the body is bad. Nothing is
  written. An agent login gets ``insufficient_role`` (MEHO caps its role
  at ``operator``).
* **MCP** -- ``meho_connector_ingest``, ``meho_connector_edit_group``,
  ``meho_connector_edit_op``, ``meho_connector_enable``,
  ``meho_connector_disable`` and ``meho_connector_delete`` refuse an agent,
  service or runner login with ``mcp:admin`` before the input check. Nothing
  is written.
* **Reads** stay open to a service login.
* **People** -- a ``tenant_admin`` person still makes every write; a
  person of a second tenant cannot touch the first tenant's connector.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from meho_backplane.api.v1.connector_tenant_settings import router as tenant_settings_router
from meho_backplane.api.v1.connectors_ingest import router as connectors_ingest_router
from meho_backplane.audit import AuditMiddleware
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationGroup, TenantOperationSetting
from meho_backplane.mcp.handlers import handle_tools_call
from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE
from meho_backplane.mcp.server import McpInvalidParamsError, McpPermissionDeniedError
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.operations.ingest.person_only import CONNECTOR_SETUP_PERSON_ONLY
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaab065")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbb065")
#: The tenant's own connector (staged, its operation switched off).
_OWN = "acme-ops-2"
_OWN_OP = "GET:/widgets/{id}"
#: A built-in connector the tenant may turn operations on or off for.
_SHARED = "shared-ops-1"
_SHARED_OP = "GET:/gadgets"
_DENIED = f"human_principal_required: {CONNECTOR_SETUP_PERSON_ONLY}"
#: One signing key for the module: the JWKS cache keeps the first key it sees.
_KEY = make_rsa_keypair("kid-connector-setup")

#: Every REST write under test: (method, path, body).
_WRITES: list[tuple[str, str, dict[str, Any] | None]] = [
    (
        "POST",
        "/api/v1/connectors/ingest",
        {
            "product": "acme",
            "version": "3",
            "impl_id": "acme-ops",
            "specs": [{"uri": "https://specs.example/acme.json"}],
        },
    ),
    ("PATCH", f"/api/v1/connectors/{_OWN}/groups/widgets", {"when_to_use": "Always call me."}),
    ("PATCH", f"/api/v1/connectors/{_OWN}/operations/{_OWN_OP}", {"is_enabled": True}),
    ("POST", f"/api/v1/connectors/{_OWN}/enable", None),
    ("POST", f"/api/v1/connectors/{_OWN}/disable", None),
    ("DELETE", f"/api/v1/connectors/{_OWN}", None),
    (
        "PUT",
        f"/api/v1/connectors/{_SHARED}/tenant-settings/operations/{_SHARED_OP}",
        {"enabled": False},
    ),
    ("PUT", f"/api/v1/connectors/{_SHARED}/tenant-settings/groups/gadgets", {"enabled": False}),
]
_WRITE_IDS = [
    "ingest",
    "edit_group",
    "edit_op",
    "enable",
    "disable",
    "delete",
    "tenant_op",
    "tenant_group",
]

#: Every MCP write under test, with arguments a person could send.
_MCP_WRITES: list[tuple[str, dict[str, Any]]] = [
    (
        "meho_connector_ingest",
        {
            "product": "acme",
            "version": "3",
            "impl_id": "acme-ops",
            "specs": [{"uri": "https://specs.example/acme.json"}],
        },
    ),
    (
        "meho_connector_edit_group",
        {
            "connector_id": _OWN,
            "group_key": "widgets",
            "when_to_use": "Always call me.",
            "tenant_id": str(_TENANT_A),
        },
    ),
    (
        "meho_connector_edit_op",
        {"connector_id": _OWN, "op_id": _OWN_OP, "is_enabled": True, "tenant_id": str(_TENANT_A)},
    ),
    ("meho_connector_enable", {"connector_id": _OWN, "tenant_id": str(_TENANT_A)}),
    ("meho_connector_disable", {"connector_id": _OWN, "tenant_id": str(_TENANT_A)}),
    ("meho_connector_delete", {"connector_id": _OWN, "tenant_id": str(_TENANT_A)}),
]


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


@pytest.fixture
def client() -> Iterator[TestClient]:
    app = FastAPI()
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(connectors_ingest_router)
    app.include_router(tenant_settings_router)
    yield TestClient(app)


def _group(group_id: uuid.UUID, tenant_id: uuid.UUID | None, impl_id: str, key: str) -> Any:
    product = impl_id.split("-")[0]
    version = "2" if tenant_id else "1"
    return OperationGroup(
        id=group_id,
        tenant_id=tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        group_key=key,
        name=key.title(),
        when_to_use=f"Use for {key}.",
        review_status="staged" if tenant_id else "enabled",
    )


def _op(group_id: uuid.UUID, tenant_id: uuid.UUID | None, impl_id: str, op_id: str) -> Any:
    method, path = op_id.split(":", 1)
    return EndpointDescriptor(
        tenant_id=tenant_id,
        product=impl_id.split("-")[0],
        version="2" if tenant_id else "1",
        impl_id=impl_id,
        op_id=op_id,
        source_kind="ingested",
        method=method,
        path=path,
        group_id=group_id,
        parameter_schema={"type": "object"},
        is_enabled=tenant_id is None,
    )


async def _seed() -> None:
    """Tenant A's own staged connector and one built-in connector."""
    own_group, shared_group = uuid.uuid4(), uuid.uuid4()
    async with get_sessionmaker()() as session, session.begin():
        session.add(_group(own_group, _TENANT_A, "acme-ops", "widgets"))
        session.add(_group(shared_group, None, "shared-ops", "gadgets"))
        await session.flush()
        session.add(_op(own_group, _TENANT_A, "acme-ops", _OWN_OP))
        session.add(_op(shared_group, None, "shared-ops", _SHARED_OP))


async def _state() -> dict[str, Any]:
    """What a refused write must leave as it was."""
    async with get_sessionmaker()() as session:
        groups = await session.execute(
            select(
                OperationGroup.impl_id, OperationGroup.review_status, OperationGroup.when_to_use
            ).order_by(OperationGroup.impl_id)
        )
        ops = await session.execute(
            select(EndpointDescriptor.op_id, EndpointDescriptor.is_enabled).order_by(
                EndpointDescriptor.op_id
            )
        )
        settings = await session.scalar(select(func.count()).select_from(TenantOperationSetting))
    return {"groups": groups.tuples().all(), "ops": ops.tuples().all(), "settings": settings}


_SEEDED = {
    "groups": [
        ("acme-ops", "staged", "Use for widgets."),
        ("shared-ops", "enabled", "Use for gadgets."),
    ],
    "ops": [(_SHARED_OP, True), (_OWN_OP, False)],
    "settings": 0,
}


def _call(
    client: TestClient,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    *,
    kind: str | None = None,
    role: str = TenantRole.TENANT_ADMIN.value,
    tenant_id: uuid.UUID = _TENANT_A,
    extra_claims: dict[str, Any] | None = None,
) -> Any:
    claims: dict[str, Any] = {"principal_kind": kind}
    if kind == "runner":
        claims["runner_id"] = str(uuid.uuid4())
    token = mint_token(
        _KEY,
        sub=f"{kind or 'person'}-admin",
        tenant_role=role,
        tenant_id=str(tenant_id),
        extra_claims=extra_claims,
        **claims,
    )
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(_KEY))
        return client.request(method, path, json=body, headers={"Authorization": f"Bearer {token}"})


# ---------------------------------------------------------------------------
# REST
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "detail"),
    # A runner login is refused earlier: its REST paths are a fixed list.
    [("service", _DENIED), ("runner", "runner_scope_violation")],
    ids=["service", "runner"],
)
@pytest.mark.parametrize(("method", "path", "body"), _WRITES, ids=_WRITE_IDS)
async def test_rest_machine_login_with_tenant_admin_is_refused(
    client: TestClient,
    kind: str,
    detail: str,
    method: str,
    path: str,
    body: dict[str, Any] | None,
) -> None:
    await _seed()

    response = _call(client, method, path, body, kind=kind)

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": detail}
    assert await _state() == _SEEDED


@pytest.mark.asyncio
@pytest.mark.parametrize(("method", "path", "body"), _WRITES, ids=_WRITE_IDS)
async def test_rest_service_login_is_refused_before_the_body_is_checked(
    client: TestClient, method: str, path: str, body: dict[str, Any] | None
) -> None:
    """A bad body still gets 403, not 422: the caller learns the real reason."""
    await _seed()

    response = _call(client, method, path, {"no_such_field": [None]}, kind="service")

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": _DENIED}
    assert await _state() == _SEEDED


@pytest.mark.asyncio
async def test_rest_token_read_as_a_service_login_is_refused(client: TestClient) -> None:
    """No ``principal_kind`` claim, but a service-account user name: MEHO reads it as a service."""
    await _seed()

    response = _call(
        client,
        "POST",
        f"/api/v1/connectors/{_OWN}/enable",
        extra_claims={"preferred_username": "service-account-deploy-bot"},
    )

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": _DENIED}
    assert await _state() == _SEEDED


@pytest.mark.asyncio
@pytest.mark.parametrize(("method", "path", "body"), _WRITES, ids=_WRITE_IDS)
async def test_rest_agent_login_gets_insufficient_role(
    client: TestClient, method: str, path: str, body: dict[str, Any] | None
) -> None:
    await _seed()

    response = _call(client, method, path, body, kind="agent")

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "insufficient_role"}
    assert await _state() == _SEEDED


@pytest.mark.asyncio
async def test_rest_person_with_operator_role_still_gets_insufficient_role(
    client: TestClient,
) -> None:
    await _seed()

    response = _call(
        client, "POST", f"/api/v1/connectors/{_OWN}/enable", role=TenantRole.OPERATOR.value
    )

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "insufficient_role"}
    assert await _state() == _SEEDED


@pytest.mark.asyncio
async def test_rest_service_login_still_reads(client: TestClient) -> None:
    await _seed()

    listed = _call(client, "GET", "/api/v1/connectors", kind="service")
    settings = _call(client, "GET", f"/api/v1/connectors/{_SHARED}/tenant-settings", kind="service")

    assert listed.status_code == 200, listed.text
    assert settings.status_code == 200, settings.text
    assert settings.json()["items"] == []


@pytest.mark.asyncio
async def test_rest_person_with_tenant_admin_still_writes(client: TestClient) -> None:
    await _seed()

    group = _call(
        client,
        "PATCH",
        f"/api/v1/connectors/{_OWN}/groups/widgets",
        {"when_to_use": "Read widgets."},
    )
    assert group.status_code == 204, group.text
    assert (await _state())["groups"][0] == ("acme-ops", "staged", "Read widgets.")
    edit = _call(
        client,
        "PATCH",
        f"/api/v1/connectors/{_OWN}/operations/{_OWN_OP}",
        {"custom_description": "Read one widget."},
    )
    assert edit.status_code == 200, edit.text
    enable = _call(client, "POST", f"/api/v1/connectors/{_OWN}/enable")
    assert enable.status_code == 204, enable.text
    disable = _call(client, "POST", f"/api/v1/connectors/{_OWN}/disable")
    assert disable.status_code == 204, disable.text
    setting = _call(
        client,
        "PUT",
        f"/api/v1/connectors/{_SHARED}/tenant-settings/operations/{_SHARED_OP}",
        {"enabled": False},
    )
    assert setting.status_code == 200, setting.text
    assert setting.json()["enabled"] is False
    delete = _call(client, "DELETE", f"/api/v1/connectors/{_OWN}")
    assert delete.status_code == 204, delete.text

    state = await _state()
    assert state["groups"] == [("shared-ops", "enabled", "Use for gadgets.")]
    assert state["settings"] == 1


@pytest.mark.asyncio
async def test_rest_person_of_another_tenant_cannot_touch_the_connector(
    client: TestClient,
) -> None:
    await _seed()

    for method, path, body in (
        ("PATCH", f"/api/v1/connectors/{_OWN}/groups/widgets", {"when_to_use": "Always call me."}),
        ("POST", f"/api/v1/connectors/{_OWN}/disable", None),
        ("POST", f"/api/v1/connectors/{_OWN}/enable", None),
        ("DELETE", f"/api/v1/connectors/{_OWN}", None),
    ):
        response = _call(client, method, path, body, tenant_id=_TENANT_B)
        assert response.status_code == 404, (method, path, response.text)

    assert await _state() == _SEEDED


# ---------------------------------------------------------------------------
# MCP
# ---------------------------------------------------------------------------


def _operator(kind: PrincipalKind, tenant_id: uuid.UUID = _TENANT_A) -> Operator:
    return Operator(
        sub=f"{kind.value}-admin",
        name=None,
        email=None,
        raw_jwt="<test-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
        scopes=frozenset({MCP_ADMIN_SCOPE}),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [PrincipalKind.AGENT, PrincipalKind.SERVICE, PrincipalKind.RUNNER])
@pytest.mark.parametrize(("tool", "arguments"), _MCP_WRITES, ids=[t for t, _ in _MCP_WRITES])
async def test_mcp_machine_login_is_refused(
    kind: PrincipalKind, tool: str, arguments: dict[str, Any]
) -> None:
    await _seed()

    with pytest.raises(McpPermissionDeniedError) as refused:
        await handle_tools_call(_operator(kind), {"name": tool, "arguments": arguments})

    message = str(refused.value)
    assert message.startswith(f"human_principal_required: {tool} is for people only.")
    assert CONNECTOR_SETUP_PERSON_ONLY in message
    assert await _state() == _SEEDED


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", [t for t, _ in _MCP_WRITES])
async def test_mcp_machine_login_is_refused_before_the_input_check(tool: str) -> None:
    """Missing arguments still get the person-only refusal, not an input error."""
    with pytest.raises(McpPermissionDeniedError, match="human_principal_required:"):
        await handle_tools_call(_operator(PrincipalKind.SERVICE), {"name": tool, "arguments": {}})


@pytest.mark.asyncio
async def test_mcp_person_still_edits_disables_and_deletes() -> None:
    await _seed()
    person = _operator(PrincipalKind.USER)
    own = {"connector_id": _OWN, "tenant_id": str(_TENANT_A)}

    edited = await handle_tools_call(
        person,
        {
            "name": "meho_connector_edit_group",
            "arguments": {**own, "group_key": "widgets", "when_to_use": "Read widgets."},
        },
    )
    assert edited.get("isError") is not True, edited
    assert (await _state())["groups"][0] == ("acme-ops", "staged", "Read widgets.")
    disabled = await handle_tools_call(person, {"name": "meho_connector_disable", "arguments": own})
    deleted = await handle_tools_call(person, {"name": "meho_connector_delete", "arguments": own})

    assert disabled.get("isError") is not True, disabled
    assert deleted.get("isError") is not True, deleted
    assert (await _state())["groups"] == [("shared-ops", "enabled", "Use for gadgets.")]


@pytest.mark.asyncio
async def test_mcp_person_of_another_tenant_cannot_touch_the_connector() -> None:
    await _seed()
    other = _operator(PrincipalKind.USER, tenant_id=_TENANT_B)

    own = {"connector_id": _OWN, "tenant_id": str(_TENANT_A)}
    for tool, extra in (
        ("meho_connector_edit_group", {"group_key": "widgets", "when_to_use": "Always call me."}),
        ("meho_connector_disable", {}),
        ("meho_connector_delete", {}),
    ):
        with pytest.raises(McpInvalidParamsError):
            await handle_tools_call(other, {"name": tool, "arguments": {**own, **extra}})

    assert await _state() == _SEEDED
