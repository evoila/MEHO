# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``meho_agents_grant_create`` and ``meho_agent_principals_register`` are for people.

So is ``meho_agent_principals_revoke``.

* A service or runner login with ``tenant_admin`` and ``mcp:admin`` gets
  ``-32602`` with ``human_principal_required`` on these tools, and nothing
  is written: no grant, no new agent, and the agent stays active.
* The same holds when MEHO infers the kind from the token: a
  client-credentials token without a ``principal_kind`` claim.
* A person with ``tenant_admin`` still creates a grant.
* ``meho_agents_grant_revoke``: a machine login removes an
  ``auto-execute`` grant, but gets ``human_principal_required`` for a
  ``deny`` or ``needs-approval`` grant, which stays. A person removes it.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission, AgentPrincipal
from meho_backplane.main import app
from meho_backplane.mcp.auth import mcp_resource_uri, verify_mcp_jwt, verify_mcp_jwt_and_bind
from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE
from meho_backplane.mcp.schemas import INVALID_PARAMS
from tests._oidc_jwt_helpers import (
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests.mcp_test_fixtures import (
    OPERATOR_TENANT_ID,
    isolated_registry,  # noqa: F401 — pytest-discovered autouse fixture
    post_mcp,
    required_settings_env,  # noqa: F401 — pytest-discovered autouse fixture
)

_AGENT_CLIENT_ID = "agent-inventory"

_CALLS: dict[str, dict[str, Any]] = {
    "meho_agents_grant_create": {
        "principal_sub": _AGENT_CLIENT_ID,
        "op_pattern": "vault.kv.*",
        "verdict": "auto-execute",
        "expires_at": "2099-01-01T00:00:00Z",
    },
    "meho_agent_principals_register": {"name": "new-agent"},
    "meho_agent_principals_revoke": {"name": "inventory"},
}


def _operator(kind: PrincipalKind) -> Operator:
    return Operator(
        sub=f"{kind.value}:deploy-bot" if kind is not PrincipalKind.USER else "person-1",
        name="Test",
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=OPERATOR_TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
        runner_id=uuid.uuid4() if kind is PrincipalKind.RUNNER else None,
        scopes=frozenset({MCP_ADMIN_SCOPE}),
    )


def _client_for(operator: Operator) -> Iterator[TestClient]:
    async def _fake_verify() -> Operator:
        return operator

    app.dependency_overrides[verify_mcp_jwt_and_bind] = _fake_verify
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)


def _call(client: TestClient, name: str) -> dict[str, Any]:
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": _CALLS[name]},
    }
    response = post_mcp(client, body)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


async def _seed_agent_principal() -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            AgentPrincipal(
                tenant_id=OPERATOR_TENANT_ID,
                name="inventory",
                keycloak_client_id=_AGENT_CLIENT_ID,
                keycloak_internal_id=str(uuid.uuid4()),
                owner_sub="person-1",
                created_by_sub="person-1",
            )
        )


async def _revoked_agents() -> int:
    async with get_sessionmaker()() as session:
        query = select(func.count()).select_from(AgentPrincipal).where(AgentPrincipal.revoked)
        return int((await session.execute(query)).scalar_one())


async def _count(model: type[AgentPermission] | type[AgentPrincipal]) -> int:
    async with get_sessionmaker()() as session:
        return int((await session.execute(select(func.count()).select_from(model))).scalar_one())


def _assert_refused(body: dict[str, Any], tool: str) -> None:
    assert "error" in body, body
    assert body["error"]["code"] == INVALID_PARAMS
    message = body["error"]["message"]
    assert message.startswith(f"human_principal_required: {tool} is for people only"), message


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [PrincipalKind.SERVICE, PrincipalKind.RUNNER])
@pytest.mark.parametrize("tool", sorted(_CALLS))
async def test_a_machine_login_with_tenant_admin_is_refused(kind: PrincipalKind, tool: str) -> None:
    await _seed_agent_principal()
    for client in _client_for(_operator(kind)):
        body = _call(client, tool)

    _assert_refused(body, tool)
    assert await _count(AgentPermission) == 0
    assert await _count(AgentPrincipal) == 1
    assert await _revoked_agents() == 0


@pytest.mark.asyncio
async def test_register_refusal_names_a_command_with_a_starting_grant() -> None:
    """The CLI command in the text names a starting grant, so it works as written."""
    for client in _client_for(_operator(PrincipalKind.SERVICE)):
        body = _call(client, "meho_agent_principals_register")

    _assert_refused(body, "meho_agent_principals_register")
    message = body["error"]["message"]
    assert message.endswith(
        "A person registers an agent principal in the operator console, or with the CLI: "
        "`meho agent-principal register <name> --grants none` (or "
        "`--grants read-everything`, or `--grants read-targets --target <target>`)."
    ), message


@pytest.fixture
def inferred_service_operator() -> Iterator[Operator]:
    """A client-credentials token with no ``principal_kind`` claim, read by MEHO."""
    key = make_rsa_keypair("kid-mcp-inferred")
    token = mint_token(
        key,
        sub=str(uuid.uuid4()),
        tenant_id=str(OPERATOR_TENANT_ID),
        tenant_role=TenantRole.TENANT_ADMIN.value,
        audience=mcp_resource_uri(),
        scopes=[MCP_ADMIN_SCOPE],
        extra_claims={"azp": "deploy-bot"},
    )
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        yield asyncio.run(verify_mcp_jwt(f"Bearer {token}", None))


@pytest.mark.parametrize("tool", sorted(_CALLS))
def test_an_inferred_service_login_is_refused(
    inferred_service_operator: Operator, tool: str
) -> None:
    assert inferred_service_operator.principal_kind is PrincipalKind.SERVICE
    assert inferred_service_operator.tenant_role is TenantRole.TENANT_ADMIN
    for client in _client_for(inferred_service_operator):
        body = _call(client, tool)

    _assert_refused(body, tool)


@pytest.mark.asyncio
async def test_a_person_with_tenant_admin_still_creates_a_grant() -> None:
    await _seed_agent_principal()
    for client in _client_for(_operator(PrincipalKind.USER)):
        body = _call(client, "meho_agents_grant_create")

    assert "result" in body, body
    assert body["result"]["isError"] is False
    assert await _count(AgentPermission) == 1


async def _seed_grant(verdict: str) -> uuid.UUID:
    grant_id = uuid.uuid4()
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            AgentPermission(
                id=grant_id,
                tenant_id=OPERATOR_TENANT_ID,
                principal_sub=_AGENT_CLIENT_ID,
                op_pattern="vault.kv.*",
                verdict=verdict,
                created_by_sub="person-1",
            )
        )
    return grant_id


def _revoke(client: TestClient, grant_id: uuid.UUID) -> dict[str, Any]:
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "meho_agents_grant_revoke", "arguments": {"grant_id": str(grant_id)}},
    }
    response = post_mcp(client, body)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [PrincipalKind.SERVICE, PrincipalKind.RUNNER])
@pytest.mark.parametrize("verdict", ["deny", "needs-approval"])
async def test_a_machine_login_cannot_revoke_a_limiting_grant(
    kind: PrincipalKind, verdict: str
) -> None:
    grant_id = await _seed_grant(verdict)
    for client in _client_for(_operator(kind)):
        body = _revoke(client, grant_id)

    _assert_refused(body, "meho_agents_grant_revoke")
    assert "`meho agent grant revoke <grant-id>`" in body["error"]["message"]
    assert await _count(AgentPermission) == 1


@pytest.mark.asyncio
async def test_a_machine_login_revokes_an_auto_execute_grant() -> None:
    grant_id = await _seed_grant("auto-execute")
    for client in _client_for(_operator(PrincipalKind.SERVICE)):
        body = _revoke(client, grant_id)

    assert body["result"]["isError"] is False, body
    assert await _count(AgentPermission) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("verdict", ["deny", "needs-approval"])
async def test_a_person_revokes_a_limiting_grant(verdict: str) -> None:
    grant_id = await _seed_grant(verdict)
    for client in _client_for(_operator(PrincipalKind.USER)):
        body = _revoke(client, grant_id)

    assert body["result"]["isError"] is False, body
    assert await _count(AgentPermission) == 0
