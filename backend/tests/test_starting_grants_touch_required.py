# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""With the touch required, a starting grant pick that adds grants is refused.

A starting grant pick writes standing grants. With
``APPROVAL_PRESENCE_TOUCH=required`` every new standing grant needs a
passkey touch, and a pick carries none. So registering an agent, or
creating or editing an agent definition, with a pick that adds grants is
refused before anything is made: no login, no definition, no grant row.
REST answers 401 ``touch_required``; the services (which MCP and the
console call) raise ``touch_required``. ``set='none'`` still works.

The helpers and the autouse fixtures come from
``test_agent_starting_grants.py``.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.agents.grant_sets import StartingGrants, StartingGrantsError
from meho_backplane.agents.schemas import AgentDefinitionCreate, AgentDefinitionUpdate
from meho_backplane.agents.service import AgentDefinitionService
from meho_backplane.auth.agent_principals import AgentPrincipalCreate, AgentPrincipalService
from meho_backplane.main import app
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.mcp.tools.agents import _create_handler
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from tests.test_agent_starting_grants import (  # noqa: F401 -- the autouse fixtures apply by import
    _ADMIN,
    _TENANT_A,
    _definition,
    _definitions,
    _grants,
    _mock_kc,
    _operator,
    _principals,
    _seed_principal,
    _seed_target,
    _seed_tenants,
    _settings_env,
    _stub_vault_write,
)
from tests.test_agent_starting_grants_edit import _identity_ref, _seed_definition

from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks
from ._vault_fakes import install_fake_vault

_KC_PATH = "meho_backplane.auth.agent_principals.KeycloakAdminClient.from_settings"

#: Picks that add grants, and the one that adds none.
_WRITING_PICKS = [{"set": "read-everything"}, {"set": "read-targets", "targets": ["vault-a"]}]
_PICK_IDS = ["read-everything", "read-targets"]


@pytest.fixture(autouse=True)
def _touch_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    install_fake_vault(monkeypatch)
    yield TestClient(app)


def _send(
    client: TestClient, method: str, path: str, body: dict[str, Any]
) -> tuple[Any, AsyncMock]:
    """Send *body* as a person who is a tenant admin; return the answer and the Keycloak mock."""
    key = make_rsa_keypair("kid-starting-touch")
    token = mint_token(key, sub=_ADMIN, tenant_role="tenant_admin", tenant_id=str(_TENANT_A))
    factory, kc = _mock_kc()
    with patch(_KC_PATH, factory), respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        response = client.request(
            method, path, json=body, headers={"Authorization": f"Bearer {token}"}
        )
    return response, kc


def _assert_touch_required(response: Any) -> None:
    assert response.status_code == 401, response.text
    detail = response.json()["detail"]
    assert detail["detail"] == "touch_required"
    assert detail["touch_url"] == "/ui/grants"


# ---------------------------------------------------------------------------
# REST
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("pick", _WRITING_PICKS, ids=_PICK_IDS)
async def test_register_with_a_pick_that_adds_grants_is_401_and_makes_nothing(
    client: TestClient, pick: dict[str, Any]
) -> None:
    await _seed_tenants()
    await _seed_target("vault-a", aliases=[])

    response, kc = _send(
        client, "POST", "/api/v1/agent-principals", {"name": "bot", "starting_grants": pick}
    )

    _assert_touch_required(response)
    kc.create_client.assert_not_called()
    assert await _principals() == []
    assert await _grants("agent:bot") == []


@pytest.mark.asyncio
async def test_register_with_none_still_works(client: TestClient) -> None:
    await _seed_tenants()

    response, _kc = _send(
        client,
        "POST",
        "/api/v1/agent-principals",
        {"name": "bot", "starting_grants": {"set": "none"}},
    )

    assert response.status_code == 201, response.text
    assert await _grants("agent:bot") == []


@pytest.mark.asyncio
@pytest.mark.parametrize("pick", _WRITING_PICKS, ids=_PICK_IDS)
async def test_create_with_a_pick_that_adds_grants_is_401_and_makes_nothing(
    client: TestClient, pick: dict[str, Any]
) -> None:
    await _seed_tenants()
    await _seed_target("vault-a", aliases=[])
    sub = await _seed_principal("triage-bot")

    response, _kc = _send(client, "POST", "/api/v1/agents", _definition(sub, pick))

    _assert_touch_required(response)
    assert await _definitions() == []
    assert await _grants(sub) == []


@pytest.mark.asyncio
async def test_create_with_none_still_works(client: TestClient) -> None:
    await _seed_tenants()
    sub = await _seed_principal("triage-bot")

    response, _kc = _send(client, "POST", "/api/v1/agents", _definition(sub, {"set": "none"}))

    assert response.status_code == 201, response.text
    assert await _grants(sub) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("pick", _WRITING_PICKS, ids=_PICK_IDS)
async def test_edit_with_a_pick_that_adds_grants_is_401_and_changes_nothing(
    client: TestClient, pick: dict[str, Any]
) -> None:
    old, new = await _seed_definition()
    await _seed_target("vault-a", aliases=[])

    response, _kc = _send(
        client, "PATCH", "/api/v1/agents/triage", {"identity_ref": new, "starting_grants": pick}
    )

    _assert_touch_required(response)
    assert await _identity_ref() == old
    assert await _grants(new) == []


@pytest.mark.asyncio
async def test_edit_with_none_still_works(client: TestClient) -> None:
    _old, new = await _seed_definition()

    response, _kc = _send(
        client,
        "PATCH",
        "/api/v1/agents/triage",
        {"identity_ref": new, "starting_grants": {"set": "none"}},
    )

    assert response.status_code == 200, response.text
    assert await _identity_ref() == new
    assert await _grants(new) == []


# ---------------------------------------------------------------------------
# The services (MCP and the console call them)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_register_service_refuses_before_keycloak() -> None:
    await _seed_tenants()
    factory = MagicMock()
    payload = AgentPrincipalCreate(
        name="bot", starting_grants=StartingGrants.model_validate({"set": "read-everything"})
    )

    with (
        patch(_KC_PATH, factory),
        bound_target_view(WHOLE_TENANT),
        pytest.raises(StartingGrantsError) as raised,
    ):
        await AgentPrincipalService().register(_TENANT_A, _ADMIN, payload)

    assert raised.value.code == "touch_required"
    assert "Nothing was created." in str(raised.value)
    factory.assert_not_called()
    assert await _principals() == []


@pytest.mark.asyncio
async def test_the_definition_services_refuse_and_write_nothing() -> None:
    old, new = await _seed_definition()
    pick = {"set": "read-everything"}
    service = AgentDefinitionService()

    with pytest.raises(StartingGrantsError, match=r"touch_required: .*Nothing was created"):
        await service.create(
            _TENANT_A,
            _ADMIN,
            AgentDefinitionCreate.model_validate({**_definition(new, pick), "name": "second"}),
        )
    with pytest.raises(StartingGrantsError, match=r"touch_required: .*Nothing was changed"):
        await service.update(
            _TENANT_A,
            "triage",
            AgentDefinitionUpdate.model_validate({"identity_ref": new, "starting_grants": pick}),
            updated_by_sub=_ADMIN,
        )

    assert [row.name for row in await _definitions()] == ["triage"]
    assert await _identity_ref() == old
    assert await _grants(new) == []


@pytest.mark.asyncio
async def test_the_mcp_create_tool_refuses_a_pick_that_adds_grants() -> None:
    await _seed_tenants()
    sub = await _seed_principal("triage-bot")

    with pytest.raises(McpInvalidParamsError, match="touch_required"):
        await _create_handler(_operator(), _definition(sub, {"set": "read-everything"}))
    assert await _definitions() == []

    result = await _create_handler(_operator(), _definition(sub, {"set": "none"}))
    assert result["name"] == "triage"
    assert await _grants(sub) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("switch", ["off", "observe"])
async def test_off_and_observe_write_the_pick_as_today(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", switch)
    get_settings.cache_clear()
    await _seed_tenants()
    sub = await _seed_principal("triage-bot")

    response, _kc = _send(
        client, "POST", "/api/v1/agents", _definition(sub, {"set": "read-everything"})
    )

    assert response.status_code == 201, response.text
    assert len(await _grants(sub)) == 1
