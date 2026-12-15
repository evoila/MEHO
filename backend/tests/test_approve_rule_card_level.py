# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approval card holds the level in force, also when only the floor of an open row raised it.

A ``caution`` operation that leaves out a fact and is marked
``requires_approval`` is lifted to ``dangerous`` by the floor of an open
row. Its card holds ``dangerous`` in ``safety_level`` and the row's own
``caution`` in ``registered_level``. The approve rule is asked with
``dangerous``: with a stricter entry that asks for an Admin at
``dangerous``, an Operator's approve of that card is refused and an
Admin's is accepted.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from httpx import ASGITransport

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, Target, TenantPolicy
from meho_backplane.main import app
from meho_backplane.operations import dispatch, register_typed_operation
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.settings import get_settings
from tests._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests._people_behind_helpers import give_known_person
from tests.test_agent_grant_required import _TENANT, _reset_state, stub_embedding_service
from tests.test_operations_dispatcher import _NoOpVaultConnector

__all__ = ["_reset_state", "stub_embedding_service"]

_OP = "floorbox.thing.change"
_CONNECTOR = "floorbox-1.x"
_PARAMS: dict[str, Any] = {"name": "floor-cell"}
_STRICTER = "policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n"


class _FloorConnector(_NoOpVaultConnector):
    product = "floorbox"
    version = "1.x"
    impl_id = "floorbox"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


async def _handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del operator, target, params
    return {"done": True}


@pytest.fixture
async def parked(stub_embedding_service: AsyncMock) -> uuid.UUID:
    """A ``caution`` row marked ``requires_approval`` that leaves out facts, called by a person."""
    register_connector_v2(product="floorbox", version="", impl_id="", cls=_FloorConnector)
    await register_typed_operation(
        product="floorbox",
        version="1.x",
        impl_id="floorbox",
        op_id=_OP,
        handler=_handler,
        summary="Made-up change.",
        description="A made-up change that leaves out facts.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        changes_rights=False,
    )
    async with get_sessionmaker()() as session:
        target = Target(
            tenant_id=_TENANT,
            name="floor-box-01",
            aliases=[],
            product="floorbox",
            host="floor-box-01.test",
            port=443,
            fqdn=None,
            secret_ref=None,
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={"version": "1.x"},
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        session.expunge(target)
    requester = Operator(
        sub="floor-requester",
        name="floor-requester",
        raw_jwt="<test-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    await give_known_person(requester)
    result = await dispatch(
        operator=requester, connector_id=_CONNECTOR, op_id=_OP, target=target, params=_PARAMS
    )
    assert result.status == "awaiting_approval", result
    return uuid.UUID(result.extras["approval_request_id"])


@pytest.fixture
async def client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    key = make_rsa_keypair("kid-floor-card")
    with respx.mock as mock:
        mock_discovery_and_jwks(mock, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            yield ac, key


async def _card(request_id: uuid.UUID) -> dict[str, Any]:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        return dict(row.proposed_effect or {})


async def test_the_card_of_a_call_the_open_row_floor_raised_holds_the_level_in_force(
    parked: uuid.UUID,
) -> None:
    card = await _card(parked)
    assert card["safety_level"] == "dangerous"
    assert card["registered_level"] == "caution"


@pytest.mark.parametrize(("role", "code"), [("Operator", 403), ("Admin", 200)])
async def test_a_stricter_dangerous_entry_holds_for_a_call_the_open_row_floor_raised(
    parked: uuid.UUID, client: tuple[httpx.AsyncClient, Any], role: str, code: int
) -> None:
    parsed = parse_policy_file(_STRICTER.encode())
    assert parsed.model is not None, parsed.mistakes
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(tenant_id=_TENANT, document=document_of(parsed.model), set_by_sub="a")
        )
    ac, key = client
    token = mint_token(
        key,
        sub="floor-approver",
        tenant_id=str(_TENANT),
        tenant_role={"Operator": "operator", "Admin": "tenant_admin"}[role],
        fresh_sign_in=True,
    )
    response = await ac.post(
        f"/api/v1/approvals/{parked}/approve",
        json={"params": _PARAMS},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == code, response.text
    if code == 403:
        assert "dangerous" in response.json()["detail"]
