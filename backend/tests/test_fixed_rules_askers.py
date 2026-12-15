# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Whole-path tests of the fixed rule on who approves.

The approve path names the rule ``floor:agent_never_approves`` when an
agent, a service login or a runner tries to approve.

The calls go over ``POST /api/v1/operations/call`` and
``POST /api/v1/approvals/{id}/approve`` with signed tokens. The
connector, the operations and the target are made up.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestStatus,
    Target,
)
from meho_backplane.op_classes import _PER_CALL_APPROVAL, needs_per_call_approval
from meho_backplane.operations.approval_queue import NonHumanApprovalError, _check_reviewer_role
from meho_backplane.operations.grant_approval import _RIGHTS_CHANGE_OPS, is_rights_change_op
from meho_backplane.operations.role_floors import has_requester_check
from tests._fixed_rules_helpers import (
    PRODUCT,
    RUNS,
    TARGET,
    call_as,
    register,
)
from tests._hard_to_undo_helpers import (
    SERVICE,
    TENANT,
    add_connector,
    finish,
    seed_target,
    service_client,
    start,
)
from tests._oidc_jwt_helpers import mint_token

#: A change of rights with no check of who may ask and no per-call mark.
_STAND_IN = "rulebox.role.give"
_PLAIN = "rulebox.box.tidy"
_RULE = "floor:agent_never_approves"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    add_connector(PRODUCT["product"], PRODUCT["version"], PRODUCT["impl_id"])
    _RIGHTS_CHANGE_OPS.add(_STAND_IN)
    RUNS.clear()
    yield
    _RIGHTS_CHANGE_OPS.discard(_STAND_IN)
    _PER_CALL_APPROVAL.discard(_STAND_IN)
    RUNS.clear()
    finish()


@pytest.fixture
async def client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    async with service_client() as c:
        yield c


async def _seed(op_id: str = _STAND_IN) -> Target:
    await register(op_id, requires_approval=False)
    target_id = await seed_target(TARGET, product="rulebox", version="1.x")
    async with get_sessionmaker()() as session:
        target = await session.get(Target, target_id)
    assert target is not None
    return target


def test_the_stand_in_brings_no_check_of_its_own() -> None:
    assert is_rights_change_op(_STAND_IN)
    assert not has_requester_check(_STAND_IN)
    assert not needs_per_call_approval(_STAND_IN)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["agent", "service"])
async def test_the_approve_path_names_the_rule_for_a_machine_login(
    client: tuple[httpx.AsyncClient, Any], kind: str
) -> None:
    await _seed(_PLAIN)
    waiting = await call_as(client, _PLAIN, kind="service", sub=SERVICE)
    assert waiting["status"] == "awaiting_approval", waiting
    request_id = waiting["extras"]["approval_request_id"]

    ac, key = client
    token = mint_token(
        key,
        sub=f"{kind}:approver",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(TENANT),
        principal_kind=kind,
        extra_claims={"client_id": "rule-client"} if kind == "service" else None,
    )
    response = await ac.post(
        f"/api/v1/approvals/{request_id}/approve",
        json={},
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 403, response.text
    assert _RULE in response.json()["detail"]
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, uuid.UUID(request_id))
    assert row is not None and row.status == ApprovalRequestStatus.PENDING.value
    assert RUNS == []


@pytest.mark.asyncio
async def test_a_runner_token_on_the_approve_path_is_refused_and_the_request_stays_pending(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    """The runner fence refuses the token before the approve route runs."""
    await _seed(_PLAIN)
    waiting = await call_as(client, _PLAIN, kind="service", sub=SERVICE)
    assert waiting["status"] == "awaiting_approval", waiting
    request_id = waiting["extras"]["approval_request_id"]

    ac, key = client
    token = mint_token(
        key,
        sub="runner:approver",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(TENANT),
        principal_kind="runner",
        runner_id=str(uuid.uuid4()),
    )
    response = await ac.post(
        f"/api/v1/approvals/{request_id}/approve",
        json={},
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "runner_scope_violation"}
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, uuid.UUID(request_id))
    assert row is not None and row.status == ApprovalRequestStatus.PENDING.value
    assert RUNS == []


@pytest.mark.parametrize("kind", [PrincipalKind.AGENT, PrincipalKind.SERVICE, PrincipalKind.RUNNER])
def test_the_service_layer_check_names_the_rule(kind: PrincipalKind) -> None:
    """The check behind every approve path; a runner token never reaches the REST route."""
    operator = Operator(
        sub="machine",
        raw_jwt="header.payload.signature",
        tenant_id=TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
    )
    with pytest.raises(NonHumanApprovalError) as refused:
        _check_reviewer_role(operator)
    assert refused.value.rule == _RULE
    assert _RULE in str(refused.value)
