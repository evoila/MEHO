# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Who sees what in ``POST /api/v1/policy/explain``, and what a what-if question reads.

* No caller sees classification entries of the policy: no call reads
  them. An operator and an agent get the answer, the reason, the risk
  level and who may approve.
* The made-up login of a what-if question: no grant can name it, and the
  question never reads the grants of the real caller or of a hosted agent
  that acts for the caller.
* ``request_id``: the roles the approve check lets approve the request.
  The group kinds that approver routing stored on it change nothing.
* A stored routing that is not valid does not stop explain: who may
  approve comes from the one approve rule, which reads no routing.

Drives the production ``meho_backplane.main:app``. DB is the autouse
per-test SQLite + ``alembic upgrade head``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.agents.grant_schemas import AgentGrantCreate, GrantPrincipalKind
from meho_backplane.agents.grants import AgentGrantService
from meho_backplane.agents.grants import GrantValidationError as AgentGrantError
from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentPermission,
    ApprovalRequest,
    PermissionVerdict,
    TenantPolicy,
)
from meho_backplane.main import app
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.operations.service_grant_schemas import ServiceGrantCreate
from meho_backplane.operations.service_grants import GrantValidationError as ServiceGrantError
from meho_backplane.operations.service_grants import ServicePrincipalGrantService
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.policy.explain import CallQuestion, explain_call
from meho_backplane.policy.explain_asker import WHAT_IF_SUB, WHAT_IF_SUB_REFUSAL, what_if_operator
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything

from ._oidc_jwt_helpers import (
    DEFAULT_TENANT_ID,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)
from ._vault_fakes import install_fake_vault

_TENANT = uuid.UUID(DEFAULT_TENANT_ID)
_CONNECTOR = "explacc-1.x"
_SAFE = "explacc.vm.list"
_CAUTION = "explacc.vm.restart"

_INSTALL_POLICY: dict[str, Any] = {
    "policy": "v1",
    "classifications": [
        {"match": {"op": _CAUTION}, "category": "compute", "labels": {"team": "blue"}}
    ],
    "routing": [{"match": {"category": "compute"}, "approvers": ["Admins"]}],
}


@pytest.fixture(autouse=True)
def _fresh_settings() -> Iterator[None]:
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    install_fake_vault(monkeypatch)
    yield TestClient(app)


@pytest.fixture
def embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.25] * 384
    service.encode.return_value = [[0.25] * 384]
    service.dimension = 384
    return service


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {}


async def _setup(embedding: AsyncMock) -> None:
    for op_id, level in ((_SAFE, "safe"), (_CAUTION, "caution")):
        await register_typed_operation(
            product="explacc",
            version="1.x",
            impl_id="explacc",
            op_id=op_id,
            handler=_handler,
            summary="Fixture operation.",
            description="Fixture operation.",
            parameter_schema={"type": "object", "properties": {}},
            group_key="compute",
            when_to_use="Fixture group.",
            safety_level=level,  # type: ignore[arg-type]
            requires_approval=False,
            embedding_service=embedding,
        )


async def _store_policy(document: dict[str, Any], tenant_id: uuid.UUID | None = None) -> None:
    async with get_sessionmaker()() as session:
        session.add(TenantPolicy(tenant_id=tenant_id, document=document, set_by_sub="admin-a"))
        await session.commit()


def _token(key: Any, *, sub: str = "admin-a", **claims: Any) -> str:
    claims.setdefault("tenant_role", TenantRole.TENANT_ADMIN.value)
    return mint_token(key, sub=sub, tenant_id=str(_TENANT), **claims)


def _ask(client: TestClient, token: str, **body: Any) -> Any:
    return client.post(
        "/api/v1/policy/explain", json=body, headers={"Authorization": f"Bearer {token}"}
    )


def _me(op_id: str) -> dict[str, Any]:
    return {"connector_id": _CONNECTOR, "op_id": op_id, "me": True}


def _paths(body: dict[str, Any]) -> list[str]:
    """Every place in the policy the answer names."""
    return [entry["path"] for entry in body["classification"]["entries"]]


#: Who may approve another person's ``caution`` call by the default approve table.
_BY_THE_APPROVE_RULE: dict[str, Any] = {
    "roles": ["Operator", "Admin", "Platform Admin"],
    "rule": "approve:operator_up_to_dangerous",
    "reason": None,
}

# ---------------------------------------------------------------------------
# Who sees the policy
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_no_caller_sees_classification_entries(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    await _store_policy(_INSTALL_POLICY)
    # An agent needs a grant. With it, its caution call waits like the Operator's.
    await give_read_everything(_TENANT, "agent-a")
    key = make_rsa_keypair("kid-explacc-see")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        admin = _ask(client, _token(key), **_me(_CAUTION)).json()
        operator = _ask(client, _token(key, sub="op-a", tenant_role="operator"), **_me(_CAUTION))
        agent = _ask(
            client,
            _token(key, sub="agent-a", tenant_role="operator", principal_kind="agent"),
            **_me(_CAUTION),
        )
    assert admin["classification"]["category"] is None, admin
    assert admin["classification"]["labels"] == {}
    assert _paths(admin) == []
    for resp in (operator, agent):
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["answer"] == "wait", body
        assert body["today"]["reason"]
        assert body["classification"] == {
            "risk_level": "caution",
            "requires_approval": False,
            "category": None,
            "labels": {},
            "entries": [],
        }
        assert _paths(body) == []
    operator_body = operator.json()
    # Who may approve is no entry of the policy: everyone sees the roles and the rule.
    assert operator_body["approvers"] == _BY_THE_APPROVE_RULE
    assert admin["approvers"] == _BY_THE_APPROVE_RULE
    assert "evaluator" not in operator_body


# ---------------------------------------------------------------------------
# The made-up login of a what-if question
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_no_grant_can_name_the_what_if_login() -> None:
    agent_grant = AgentGrantCreate(
        principal_sub=WHAT_IF_SUB,
        op_pattern="*",
        verdict=PermissionVerdict.AUTO_EXECUTE,
        principal_kind=GrantPrincipalKind.USER_AGENT,
    )
    with pytest.raises(AgentGrantError, match="made-up login"):
        await AgentGrantService().grant(_TENANT, "admin-a", agent_grant)
    standing = ServiceGrantCreate(
        principal_sub=WHAT_IF_SUB, op_id=_SAFE, connector_id=_CONNECTOR, reason="Fixture grant."
    )
    with pytest.raises(ServiceGrantError) as refused:
        await ServicePrincipalGrantService().create(_TENANT, "admin-a", standing)
    assert str(refused.value) == WHAT_IF_SUB_REFUSAL


async def _deny_grant(principal_sub: str) -> None:
    async with get_sessionmaker()() as session:
        session.add(
            AgentPermission(
                tenant_id=_TENANT,
                principal_sub=principal_sub,
                op_pattern="explacc.*",
                verdict=PermissionVerdict.DENY.value,
                created_by_sub="admin-a",
            )
        )
        await session.commit()


@pytest.mark.asyncio
async def test_a_what_if_question_never_reads_the_callers_or_a_hosted_agents_grants(
    embedding: AsyncMock,
) -> None:
    await _setup(embedding)
    caller = Operator(
        sub="admin-a",
        raw_jwt="<jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        client_id="admin-a",
    )
    await _deny_grant("admin-a")
    await _deny_grant("agent:helper")

    def question(me: bool, principal: Any = "person") -> CallQuestion:
        asker = (
            caller
            if me
            else what_if_operator(caller, groups=["Operators"], principal=principal, via=None)
        )
        return CallQuestion(asker=asker, me=me, connector_id=_CONNECTOR, op_id=_SAFE)

    with actor_delegation("agent:helper"):
        # The caller's own question counts the hosted agent's deny grant.
        assert (await explain_call(question(me=True))).answer == "deny"
        for principal in ("person", "service"):
            answer = await explain_call(question(me=False, principal=principal))
            assert answer.answer == "run", (principal, answer)
        # A made-up agent has no grant of its own, so it is refused for that,
        # not for the deny grant of the caller or of the hosted agent.
        made_up = await explain_call(question(me=False, principal="agent"))
        assert made_up.answer == "deny", made_up
        assert made_up.today is not None
        assert (made_up.today.reason or "").startswith("agent_no_grant:"), made_up


# ---------------------------------------------------------------------------
# The approver groups of a stored request
# ---------------------------------------------------------------------------


async def _waiting_request(embedding: AsyncMock) -> str:
    await _setup(embedding)
    caller = Operator(
        sub="op-a", raw_jwt="<jwt>", tenant_id=_TENANT, tenant_role=TenantRole.OPERATOR
    )
    result = await dispatch(
        operator=caller, connector_id=_CONNECTOR, op_id=_CAUTION, target=None, params={}
    )
    assert result.status == "awaiting_approval", result
    request_id = uuid.UUID(str(result.extras["approval_request_id"]))
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(select(ApprovalRequest).where(ApprovalRequest.id == request_id))
        ).scalar_one()
        row.approver_roles = ["Admins"]
        row.approver_rule = "tenant:routing[0]"
        await session.commit()
    return str(request_id)


@pytest.mark.asyncio
async def test_a_request_shows_the_roles_the_approve_check_uses(
    client: TestClient, embedding: AsyncMock
) -> None:
    """The request holds stored group kinds (only Admins). They change nothing."""
    request_id = await _waiting_request(embedding)
    key = make_rsa_keypair("kid-explacc-request")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        body = _ask(client, _token(key), request_id=request_id).json()
    assert body["request"]["approvers"] == _BY_THE_APPROVE_RULE


# ---------------------------------------------------------------------------
# A stored routing that is not valid
# ---------------------------------------------------------------------------

_BAD_ROUTING: dict[str, Any] = {"policy": "v1", "routing": "everyone"}


@pytest.mark.asyncio
async def test_a_stored_routing_that_is_not_valid_does_not_stop_explain(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    await _store_policy(_BAD_ROUTING, _TENANT)
    key = make_rsa_keypair("kid-explacc-badroute")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        stored = _ask(client, _token(key, sub="op-a", tenant_role="operator"), **_me(_CAUTION))
    assert stored.status_code == 200, stored.text
    assert stored.json()["answer"] == "wait"
    assert stored.json()["approvers"] == _BY_THE_APPROVE_RULE


@pytest.mark.asyncio
async def test_a_request_with_an_install_routing_that_is_not_valid_names_its_approvers(
    client: TestClient, embedding: AsyncMock
) -> None:
    request_id = await _waiting_request(embedding)
    await _store_policy(_BAD_ROUTING, None)
    key = make_rsa_keypair("kid-explacc-request-badroute")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = _ask(client, _token(key), request_id=request_id)
    assert resp.status_code == 200, resp.text
    assert resp.json()["request"]["approvers"] == _BY_THE_APPROVE_RULE
