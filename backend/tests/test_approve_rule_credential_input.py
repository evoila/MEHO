# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A ``safe`` read called with an input that the credential check flags.

The operation is a ``safe`` typed read that declares all nine facts. Its
credential check flags one input. A person's call with that input waits for
a person. Its card holds ``dangerous`` in ``safety_level`` (the level in
force) and ``safe`` in ``registered_level`` (the row's own level). An
Operator and an Admin may approve it, and the approved call runs. When the
first run fails, the requester's re-run runs and is not refused.

All names and values are made up.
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
from meho_backplane.db.models import ApprovalRequest, Target
from meho_backplane.main import app
from meho_backplane.op_classes import _CREDENTIAL_CHECKS, declare_credential_check
from meho_backplane.operations import dispatch, register_typed_operation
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

_OP = "credread.file.read"
_CONNECTOR = "credread-1.x"
_PARAMS: dict[str, Any] = {"path": "/etc/made-up-keyfile"}
_NINE_FACTS: dict[str, Any] = {
    "effect": "read",
    "credential": "none",
    "caller_address": False,
    "deletes": False,
    "cannot_be_undone": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
    "changes_rights": False,
}

#: Every run of the read; the first one fails when asked to.
_RUNS: list[dict[str, Any]] = []
_FAIL_FIRST: list[bool] = []


class _ReadConnector(_NoOpVaultConnector):
    product = "credread"
    version = "1.x"
    impl_id = "credread"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.delenv("GIT_SHA", raising=False)
    monkeypatch.delenv("CHART_VERSION", raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    _RUNS.clear()
    _FAIL_FIRST.clear()
    declare_credential_check(_OP, lambda params: "keyfile" in str(params.get("path", "")))
    yield
    _CREDENTIAL_CHECKS.pop(_OP, None)
    get_settings.cache_clear()
    clear_jwks_cache()


async def _handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del operator, target
    _RUNS.append(params)
    if _FAIL_FIRST and len(_RUNS) == 1:
        raise RuntimeError("the first run fails on purpose")
    return {"content": "made-up"}


@pytest.fixture
async def parked(stub_embedding_service: AsyncMock) -> uuid.UUID:
    """A person's call of the ``safe`` read with the flagged input waits."""
    register_connector_v2(product="credread", version="", impl_id="", cls=_ReadConnector)
    await register_typed_operation(
        product="credread",
        version="1.x",
        impl_id="credread",
        op_id=_OP,
        handler=_handler,
        summary="Made-up file read.",
        description="A made-up read of one file.",
        parameter_schema={"type": "object"},
        safety_level="safe",
        requires_approval=False,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        **_NINE_FACTS,
    )
    async with get_sessionmaker()() as session:
        target = Target(
            tenant_id=_TENANT,
            name="credread-box-01",
            aliases=[],
            product="credread",
            host="credread-box-01.test",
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
        sub="credread-requester",
        name="credread-requester",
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
    assert _RUNS == []
    return uuid.UUID(result.extras["approval_request_id"])


@pytest.fixture
async def client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    key = make_rsa_keypair("kid-credread-card")
    with respx.mock as mock:
        mock_discovery_and_jwks(mock, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            yield ac, key


def _headers(key: Any, sub: str, role: str) -> dict[str, str]:
    token = mint_token(key, sub=sub, tenant_id=str(_TENANT), tenant_role=role, fresh_sign_in=True)
    return {"Authorization": f"Bearer {token}"}


async def test_the_card_holds_dangerous_and_the_rows_own_safe(parked: uuid.UUID) -> None:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, parked)
        assert row is not None
        card = dict(row.proposed_effect or {})
    assert card["safety_level"] == "dangerous"
    assert card["registered_level"] == "safe"


@pytest.mark.parametrize("role", ["operator", "tenant_admin"], ids=["Operator", "Admin"])
async def test_an_operator_and_an_admin_approve_it_and_the_call_runs(
    parked: uuid.UUID, client: tuple[httpx.AsyncClient, Any], role: str
) -> None:
    ac, key = client
    response = await ac.post(
        f"/api/v1/approvals/{parked}/approve",
        json={"params": _PARAMS},
        headers=_headers(key, "credread-approver", role),
    )
    assert response.status_code == 200, response.text
    assert response.json()["dispatch_status"] == "ok", response.json()
    assert _RUNS == [_PARAMS]


async def test_a_reader_may_not_approve_it(
    parked: uuid.UUID, client: tuple[httpx.AsyncClient, Any]
) -> None:
    ac, key = client
    response = await ac.post(
        f"/api/v1/approvals/{parked}/approve",
        json={"params": _PARAMS},
        headers=_headers(key, "credread-reader", "read_only"),
    )
    assert response.status_code == 403, response.text
    assert _RUNS == []


async def test_the_rerun_after_the_approve_runs_and_is_not_refused(
    parked: uuid.UUID, client: tuple[httpx.AsyncClient, Any]
) -> None:
    ac, key = client
    _FAIL_FIRST.append(True)
    first = await ac.post(
        f"/api/v1/approvals/{parked}/approve",
        json={"params": _PARAMS},
        headers=_headers(key, "credread-approver", "operator"),
    )
    assert first.status_code == 200, first.text
    assert len(_RUNS) == 1

    response = await ac.post(
        f"/api/v1/approvals/{parked}/rerun",
        json={},
        headers=_headers(key, "credread-requester", "operator"),
    )

    assert response.status_code == 200, response.text
    assert response.json()["dispatch_status"] == "ok", response.json()
    assert len(_RUNS) == 2
