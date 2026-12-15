# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approval card shows the highest level a declared step is checked at.

The level in force of a multi-step operation counts each declared step with
the row the step gate checks it with, on the target of the call:

* **A high-risk target.** A step with no stored row declares no fact, so on
  a high-risk target the step gate checks it at ``destructive``. The card
  of the operation says ``destructive`` too: an Operator may not approve
  it, and the step's own card says the same level. On another target the
  card says ``dangerous``, and an Operator's approval runs the step.
* **A loop.** Two operations that list each other count as ``destructive``,
  also when both have a stored row. A loop is no step with a missing row.
* **A step of a step with no stored row.** The walk goes on through the
  declared list of a step with no stored row, and the highest level found
  counts.
* **Two connectors.** The mark "a person approves each call" of one
  connector does not count for a step of another connector.

The operations are made up. Their handlers are in this test file, outside
MEHO's own code, as for a connector package. All names and values are made
up.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from scripts.write_policy_plan_tables import load_plan
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor, Target
from meho_backplane.op_classes import declare_per_call_approval
from meho_backplane.operations import dispatch, register_typed_operation
from meho_backplane.operations.approval_queue import (
    ApprovalError,
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.call_level import call_level
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.typed_register import register_composite_operation
from meho_backplane.operations.write_steps import WRITE_STEP_LEVEL
from meho_backplane.settings import get_settings
from tests._op_class_state import kept_op_class_state
from tests._people_behind_helpers import give_service_a_known_person
from tests._step_lists import declare_steps
from tests.test_agent_grant_required import _reset_state, stub_embedding_service
from tests.test_operations_dispatcher import _NoOpVaultConnector

#: The fixtures of the shared module, used here by name.
__all__ = ["_reset_state", "stub_embedding_service"]

_TENANT = uuid.UUID("00000000-0000-0000-0000-0000000080c6")
_CONNECTOR = "cardpack-1.x"
_OTHER_CONNECTOR = "sidepack-1.x"
_RUN = "cardpack.composite.grow"
_OTHER_RUN = "sidepack.composite.grow"
_BACK = "cardpack.composite.shrink"
_STEP = "cardpack.disk.add"
_INNER = "cardpack.disk.wipe"
_MARKED = "PATCH:/v1/clusters/{id}"
_SERVICE = "svc-card-1"
_STEP_RUNS: list[str] = []
_FACTS: dict[str, Any] = {
    "effect": "change",
    "changes_rights": False,
    "credential": "none",
    "caller_address": False,
    "deletes": False,
    "cannot_be_undone": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
}


class _PackConnector(_NoOpVaultConnector):
    product = "cardpack"
    version = "1.x"
    impl_id = "cardpack"


class _OtherPackConnector(_NoOpVaultConnector):
    product = "sidepack"
    version = "1.x"
    impl_id = "sidepack"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    _STEP_RUNS.clear()
    with kept_op_class_state():
        yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _packs(_reset_state: None) -> None:
    """The two made-up connector packages, registered after the shared reset."""
    register_connector_v2(product="cardpack", version="", impl_id="", cls=_PackConnector)
    register_connector_v2(product="sidepack", version="", impl_id="", cls=_OtherPackConnector)


async def _grow(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: Any
) -> Any:
    """One write step, checked at the level a connector package passes."""
    del dispatch_child
    gated = await enforce_subop_policy(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=_STEP,
        safety_level=WRITE_STEP_LEVEL,
        requires_approval=False,
        target=target,
        params={"name": "disk-1"},
    )
    if gated is not None:
        return gated
    _STEP_RUNS.append(_STEP)
    return {"done": True}


async def _write(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"done": True}


async def _register_run(stub: AsyncMock, op_id: str = _RUN, connector: str = "cardpack") -> None:
    """A multi-step operation of a package at ``caution`` that declares every fact."""
    await register_composite_operation(
        product=connector,
        version="1.x",
        impl_id=connector,
        op_id=op_id,
        handler=_grow,
        summary="Made-up multi-step operation.",
        description="Runs one step.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="caution",
        requires_approval=False,
        embedding_service=stub,
        **_FACTS,
    )


async def _store_step(stub: AsyncMock, op_id: str, level: str, connector: str = "cardpack") -> None:
    """A stored row for a write step that declares every fact."""
    await register_typed_operation(
        product=connector,
        version="1.x",
        impl_id=connector,
        op_id=op_id,
        handler=_write,
        summary="Made-up step.",
        description="Changes something.",
        parameter_schema={"type": "object"},
        safety_level=level,
        # MEHO registers a ``destructive`` operation only with the approval mark.
        requires_approval=level == "destructive",
        when_to_use=None,
        embedding_service=stub,
        **_FACTS,
    )


def _declare(
    monkeypatch: pytest.MonkeyPatch, op_id: str, *steps: str, connector: str = _CONNECTOR
) -> None:
    declare_steps(monkeypatch, op_id, connector, steps)


async def _target(*, high_risk: bool) -> Target:
    async with get_sessionmaker()() as session:
        target = Target(
            tenant_id=_TENANT,
            name="card-target",
            aliases=[],
            product="cardpack",
            host="card.test",
            port=443,
            fqdn=None,
            secret_ref=None,
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={"version": "1.x"},
            notes="test_card_level_is_the_step_gate_level",
            high_risk=high_risk,
            high_risk_source="admin" if high_risk else None,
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


def _service() -> Operator:
    return Operator(
        sub=_SERVICE,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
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


async def _requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        stmt = select(ApprovalRequest).order_by(ApprovalRequest.created_at)
        return list((await session.execute(stmt)).scalars().all())


async def _resume(request_id: uuid.UUID) -> Any:
    return await resume_dispatch_after_approval(
        operator=_person("resumer", TenantRole.OPERATOR),
        request=await _request(request_id),
        params=None,
    )


async def _stored(op_id: str) -> EndpointDescriptor:
    async with get_sessionmaker()() as session:
        row = await session.scalar(
            select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id)
        )
        assert row is not None
        session.expunge(row)
        return row


def _may_approve(role: str, level: str) -> bool:
    """The approve table of the plan: *role* and an agent's request at *level*."""
    (row,) = [r for r in load_plan()["approve"] if r["role"] == role and r["level"] == level]
    return bool(row["any_agent"] == "yes")


def test_the_plan_cells_these_tests_read() -> None:
    """A control: who may approve the two levels of the cards below."""
    assert _may_approve("Operator", "dangerous") is True
    assert _may_approve("Operator", "destructive") is False
    assert _may_approve("Admin", "destructive") is True


# ---------------------------------------------------------------------------
# A high-risk target: the card says what the step is checked at
# ---------------------------------------------------------------------------


async def test_on_a_high_risk_target_the_card_says_what_the_step_with_no_row_is_checked_at(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    _declare(monkeypatch, _RUN, _STEP)
    await _register_run(stub_embedding_service)
    target = await _target(high_risk=True)
    await give_service_a_known_person(_TENANT, _SERVICE)

    first = await dispatch(
        operator=_service(), connector_id=_CONNECTOR, op_id=_RUN, target=target, params={}
    )

    assert first.status == "awaiting_approval", first.error
    run_id = uuid.UUID(first.extras["approval_request_id"])
    card = (await _request(run_id)).proposed_effect
    assert card["safety_level"] == "destructive"
    assert card["registered_level"] == "caution"
    with pytest.raises(ApprovalError):
        await _approve(run_id, TenantRole.OPERATOR)
    await _approve(run_id, TenantRole.TENANT_ADMIN)

    # No run approval covers ``destructive``: the step asks for its own approval.
    second = await _resume(run_id)

    assert second.status == "awaiting_approval", second.error
    assert _STEP_RUNS == []
    [_, own] = await _requests()
    assert own.op_id == _STEP
    # The step is checked at the level the card of the operation showed.
    assert own.proposed_effect["safety_level"] == card["safety_level"]
    with pytest.raises(ApprovalError):
        await _approve(own.id, TenantRole.OPERATOR)
    await _approve(own.id, TenantRole.TENANT_ADMIN)

    third = await _resume(own.id)

    assert third.status == "ok", third.error
    assert _STEP_RUNS == [_STEP]


async def test_on_another_target_one_approval_of_an_operator_covers_the_step_with_no_row(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """A control: the same call on a target that is not high risk."""
    _declare(monkeypatch, _RUN, _STEP)
    await _register_run(stub_embedding_service)
    target = await _target(high_risk=False)
    await give_service_a_known_person(_TENANT, _SERVICE)

    first = await dispatch(
        operator=_service(), connector_id=_CONNECTOR, op_id=_RUN, target=target, params={}
    )

    assert first.status == "awaiting_approval", first.error
    run_id = uuid.UUID(first.extras["approval_request_id"])
    assert (await _request(run_id)).proposed_effect["safety_level"] == "dangerous"
    await _approve(run_id, TenantRole.OPERATOR)

    second = await _resume(run_id)

    assert second.status == "ok", second.error
    assert _STEP_RUNS == [_STEP]
    assert [r.id for r in await _requests()] == [run_id]


@pytest.mark.parametrize(("high_risk", "level"), [(True, "destructive"), (False, "dangerous")])
async def test_the_level_code_gives_the_step_gate_s_level_of_a_step_with_no_row(
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding_service: AsyncMock,
    high_risk: bool,
    level: str,
) -> None:
    _declare(monkeypatch, _RUN, _STEP)
    await _register_run(stub_embedding_service)
    target = await _target(high_risk=high_risk)
    in_memory = EndpointDescriptor(
        product="cardpack",
        version="1.x",
        impl_id="cardpack",
        op_id=_STEP,
        source_kind="composite",
        safety_level=WRITE_STEP_LEVEL,
        requires_approval=False,
        parameter_schema={},
    )

    of_the_run = await call_level(_TENANT, await _stored(_RUN), target)
    of_the_step = await call_level(_TENANT, in_memory, target)

    assert of_the_run.level == of_the_step.level == level
    assert of_the_run.reasons == (
        "code_level",
        f"highest_step:{_STEP}",
        "step_row_missing_in_package",
    )


# ---------------------------------------------------------------------------
# A loop is no step with a missing row
# ---------------------------------------------------------------------------


async def test_two_operations_that_list_each_other_stay_destructive(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """Both have a stored row at ``caution``; the loop counts as before this rule."""
    _declare(monkeypatch, _RUN, _BACK)
    _declare(monkeypatch, _BACK, _RUN)
    await _register_run(stub_embedding_service)
    await _register_run(stub_embedding_service, _BACK)
    await give_service_a_known_person(_TENANT, _SERVICE)

    grow = await call_level(_TENANT, await _stored(_RUN), None)
    shrink = await call_level(_TENANT, await _stored(_BACK), None)

    assert grow.level == shrink.level == "destructive"
    assert grow.reasons == ("code_level", f"highest_step:{_BACK}")
    assert shrink.reasons == ("code_level", f"highest_step:{_RUN}")
    assert "step_row_missing_in_package" not in (*grow.reasons, *shrink.reasons)

    first = await dispatch(
        operator=_service(), connector_id=_CONNECTOR, op_id=_RUN, target=None, params={}
    )
    assert first.status == "awaiting_approval", first.error
    run_id = uuid.UUID(first.extras["approval_request_id"])
    assert (await _request(run_id)).proposed_effect["safety_level"] == "destructive"
    with pytest.raises(ApprovalError):
        await _approve(run_id, TenantRole.OPERATOR)


async def test_an_operation_that_lists_itself_stays_destructive(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    _declare(monkeypatch, _RUN, _RUN)
    await _register_run(stub_embedding_service)

    level = await call_level(_TENANT, await _stored(_RUN), None)

    assert level.level == "destructive"
    assert level.reasons == ("code_level", f"highest_step:{_RUN}", "unknown_is_destructive")


# ---------------------------------------------------------------------------
# The walk goes on through a step with no stored row
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("inner", "level"), [("destructive", "destructive"), ("caution", "dangerous")]
)
async def test_a_step_of_a_step_with_no_stored_row_counts(
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding_service: AsyncMock,
    inner: str,
    level: str,
) -> None:
    """The run lists a step with no stored row, and that step lists a stored step."""
    _declare(monkeypatch, _RUN, _STEP)
    _declare(monkeypatch, _STEP, _INNER)
    await _register_run(stub_embedding_service)
    await _store_step(stub_embedding_service, _INNER, inner)
    await give_service_a_known_person(_TENANT, _SERVICE)

    found = await call_level(_TENANT, await _stored(_RUN), None)

    assert found.level == level
    assert f"highest_step:{_STEP}" in found.reasons

    first = await dispatch(
        operator=_service(), connector_id=_CONNECTOR, op_id=_RUN, target=None, params={}
    )
    assert first.status == "awaiting_approval", first.error
    run_id = uuid.UUID(first.extras["approval_request_id"])
    assert (await _request(run_id)).proposed_effect["safety_level"] == level


async def test_a_step_with_no_row_under_a_step_with_no_row_counts_as_destructive(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """The step gate cannot tell whose code a step with no stored row is."""
    _declare(monkeypatch, _RUN, _STEP)
    _declare(monkeypatch, _STEP, _INNER)
    await _register_run(stub_embedding_service)
    in_memory = EndpointDescriptor(
        product="cardpack",
        version="1.x",
        impl_id="cardpack",
        op_id=_STEP,
        source_kind="composite",
        safety_level=WRITE_STEP_LEVEL,
        requires_approval=False,
        parameter_schema={},
    )

    of_the_run = await call_level(_TENANT, await _stored(_RUN), None)
    of_the_step = await call_level(_TENANT, in_memory, None)

    assert of_the_run.level == of_the_step.level == "destructive"


# ---------------------------------------------------------------------------
# Two connectors: a mark of one does not count for the other
# ---------------------------------------------------------------------------


async def test_the_per_call_mark_of_one_connector_does_not_count_for_another(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """Both runs list a step with the same id; only the first connector marked it."""
    declare_per_call_approval([_MARKED], product="cardpack", impl_id="cardpack")
    _declare(monkeypatch, _RUN, _MARKED)
    _declare(monkeypatch, _OTHER_RUN, _MARKED, connector=_OTHER_CONNECTOR)
    await _register_run(stub_embedding_service)
    await _register_run(stub_embedding_service, _OTHER_RUN, "sidepack")
    await _store_step(stub_embedding_service, _MARKED, "caution")
    await _store_step(stub_embedding_service, _MARKED, "caution", "sidepack")
    await give_service_a_known_person(_TENANT, _SERVICE)

    marked = await call_level(_TENANT, await _stored(_RUN), None)
    not_marked = await call_level(_TENANT, await _stored(_OTHER_RUN), None)

    # Every call of the marked step waits for its own approval: no card covers it.
    assert (marked.level, marked.reasons) == ("caution", ("code_level",))
    # On the other connector the step is a plain write step, checked at ``dangerous``.
    assert (not_marked.level, not_marked.reasons) == (
        "dangerous",
        ("code_level", f"highest_step:{_MARKED}", "declared_write_step"),
    )

    first = await dispatch(
        operator=_service(), connector_id=_OTHER_CONNECTOR, op_id=_OTHER_RUN, target=None, params={}
    )
    assert first.status == "awaiting_approval", first.error
    run_id = uuid.UUID(first.extras["approval_request_id"])
    assert (await _request(run_id)).proposed_effect["safety_level"] == "dangerous"
