# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step that its target raises to ``destructive`` waits for its own approval.

A service login runs a ``caution`` multi-step operation on a target marked
"high risk". Its one step is a ``caution`` write that changes rights, so on
that target the step's level in force is ``destructive``. A run approval
never covers ``destructive``:

* the step declared on the operation: the operation's card says
  ``destructive``, and only an Admin approves it. After that approval the
  step waits for its own approval, with its own card at ``destructive``;
* the step not declared: the operation's card says ``caution``, and an
  Operator approves it. The step is not on that card, so it waits for its
  own approval, with its own card at ``destructive``;
* in both cases an Operator may not approve the step's own request, and an
  Admin's approval of it lets the step run.

All names and values are made up.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, Target
from meho_backplane.operations import dispatch, register_typed_operation
from meho_backplane.operations.approval_queue import (
    ApprovalError,
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.typed_register import register_composite_operation
from meho_backplane.settings import get_settings
from tests._people_behind_helpers import give_service_a_known_person
from tests._step_lists import declare_steps
from tests.test_agent_grant_required import _reset_state, stub_embedding_service
from tests.test_operations_dispatcher import _NoOpVaultConnector

#: The fixtures of the shared module, used here by name.
__all__ = ["_reset_state", "stub_embedding_service"]

_TENANT = uuid.UUID("00000000-0000-0000-0000-0000000079b2")
_CONNECTOR = "raisepack-1.x"
_PARENT = "raisepack.composite.share"
_STEP = "raisepack.thing.share"
_SERVICE = "svc-raise-1"
_STEP_RUNS: list[str] = []
_FACTS: dict[str, Any] = {
    "effect": "change",
    "credential": "none",
    "caller_address": False,
    "deletes": False,
    "cannot_be_undone": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
}


class _PackConnector(_NoOpVaultConnector):
    product = "raisepack"
    version = "1.x"
    impl_id = "raisepack"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    _STEP_RUNS.clear()
    yield
    get_settings.cache_clear()


async def _parent(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: Any
) -> Any:
    del dispatch_child
    gated = await enforce_subop_policy(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=_STEP,
        safety_level="caution",
        requires_approval=False,
        target=target,
        params={"name": "ops"},
    )
    if gated is not None:
        return gated
    _STEP_RUNS.append(_STEP)
    return {"done": True}


async def _step(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"done": True}


async def _register(stub: AsyncMock) -> None:
    register_connector_v2(product="raisepack", version="", impl_id="", cls=_PackConnector)
    await register_typed_operation(
        product="raisepack",
        version="1.x",
        impl_id="raisepack",
        op_id=_STEP,
        handler=_step,
        summary="Made-up step.",
        description="Changes rights.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=False,
        when_to_use=None,
        embedding_service=stub,
        changes_rights=True,
        **_FACTS,
    )
    await register_composite_operation(
        product="raisepack",
        version="1.x",
        impl_id="raisepack",
        op_id=_PARENT,
        handler=_parent,
        summary="Made-up multi-step operation.",
        description="Runs one step.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="caution",
        requires_approval=False,
        embedding_service=stub,
        changes_rights=False,
        **_FACTS,
    )


async def _high_risk_target() -> Target:
    async with get_sessionmaker()() as session:
        target = Target(
            tenant_id=_TENANT,
            name="raise-target",
            aliases=[],
            product="raisepack",
            host="raise.test",
            port=443,
            fqdn=None,
            secret_ref=None,
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={"version": "1.x"},
            notes="test_run_steps_raised_by_target",
            high_risk=True,
            high_risk_source="admin",
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        session.expunge(target)
        return target


def _person(sub: str, role: TenantRole) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=role,
        principal_kind=PrincipalKind.USER,
        approver=True,
        web_session=True,
    )


async def _approve(request_id: uuid.UUID, role: TenantRole) -> None:
    async with get_sessionmaker()() as session:
        await approve_request(
            session, request_id, operator=_person(f"approver-{role.value}", role), params=None
        )
        await session.commit()


async def _request(request_id: uuid.UUID) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        found = await session.get(ApprovalRequest, request_id)
    assert found is not None
    return found


@pytest.mark.parametrize(
    ("declared", "card", "approver"),
    [
        pytest.param(True, "destructive", TenantRole.TENANT_ADMIN, id="step-declared"),
        pytest.param(False, "caution", TenantRole.OPERATOR, id="step-not-declared"),
    ],
)
async def test_a_step_its_target_raises_to_destructive_waits_for_its_own_approval(
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding_service: AsyncMock,
    declared: bool,
    card: str,
    approver: TenantRole,
) -> None:
    if declared:
        declare_steps(monkeypatch, _PARENT, _CONNECTOR, (_STEP,))
    await _register(stub_embedding_service)
    target = await _high_risk_target()
    service = Operator(
        sub=_SERVICE,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
    )
    await give_service_a_known_person(_TENANT, _SERVICE)

    first = await dispatch(
        operator=service, connector_id=_CONNECTOR, op_id=_PARENT, target=target, params={}
    )
    assert first.status == "awaiting_approval", first.error
    run_id = uuid.UUID(first.extras["approval_request_id"])
    assert (await _request(run_id)).proposed_effect["safety_level"] == card
    if declared:
        with pytest.raises(ApprovalError):
            await _approve(run_id, TenantRole.OPERATOR)
    await _approve(run_id, approver)

    second = await resume_dispatch_after_approval(
        operator=_person("resumer", TenantRole.OPERATOR),
        request=await _request(run_id),
        params=None,
    )

    assert second.status == "awaiting_approval", second.error
    assert _STEP_RUNS == []
    async with get_sessionmaker()() as session:
        own = (
            await session.execute(select(ApprovalRequest).where(ApprovalRequest.op_id == _STEP))
        ).scalar_one()
    assert own.proposed_effect["safety_level"] == "destructive"
    with pytest.raises(ApprovalError):
        await _approve(own.id, TenantRole.OPERATOR)
    await _approve(own.id, TenantRole.TENANT_ADMIN)

    third = await resume_dispatch_after_approval(
        operator=_person("resumer", TenantRole.OPERATOR),
        request=await _request(own.id),
        params=None,
    )

    assert third.status == "ok", third.error
    assert _STEP_RUNS == [_STEP]
