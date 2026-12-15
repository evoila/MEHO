# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The re-check of the own approval of a step of an approved run.

The whole path: a service login starts the multi-step operation
``probe.composite.remote_steps``. Its first step waits for a person, who
approves it with a token, and the run goes on. Its second step,
``POST:/probe/things/{id}/fetch2`` (connector ``probe-1.x``), declares level
``dangerous`` and no approval flag. Its stored row has a caller-address
field ``url``. The same operation also runs as a child call of
``probe.composite.remote_child``. Both runs are stored under connector
``probe-1.x`` too, so a person's approval of the step can start the run
again.

The step is not on the card of the first step's approval, so it waits for
its own approval. The child call waits for its own approval too. The Admin
``admin-probe-5`` approves it:

* When the stored row of the operation gets the level ``destructive``
  before the run goes on, the child call does not run: a refusal because
  the risk level is now higher than the approved one.
* Without the level change, the step and the child call run.
* The step ``POST:/probe/things/{id}/fetch3`` declares level ``caution``.
  When its stored row gets the level ``dangerous`` before the run goes on,
  the step runs, because the Admin may approve that level. A child call of
  the same operation runs too.
* When the step goes on after its own approval, the check of the rights of
  the service login decides at the level the step check gave, the level
  on the step's own approval card.

All names and values are made up.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations import _validate, dispatch
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.caller_address import CALLER_ADDRESS_MARKER
from meho_backplane.operations.composite import (
    DispatchChild,
    composite_resume_state,
    enforce_subop_policy,
)
from tests import _composite_wait_audit_helpers as h
from tests import _custom_policy_remote_steps_helpers as r
from tests import _custom_policy_run_steps_helpers as c
from tests._custom_policy_run_steps_helpers import Step
from tests._people_behind_helpers import give_service_a_known_person

pytestmark = pytest.mark.asyncio

_CONNECTOR = "probe-1.x"
_RUN = "probe.composite.remote_steps"
_CHILD_RUN = "probe.composite.remote_child"
_FETCH2 = Step("POST:/probe/things/{id}/fetch2", "dangerous", False)
_FETCH3 = Step("POST:/probe/things/{id}/fetch3", "caution", False)
_ADDRESS_ROW: dict[str, Any] = {
    "schema": {
        "type": "object",
        "properties": {"url": {"type": "string", CALLER_ADDRESS_MARKER: True}},
    },
    "typed": True,
}
_ADMIN_SUB = "admin-probe-5"
#: The refusal of a step and of a child call whose stored level rose to ``destructive``.
_RISEN = (
    "the risk level of 'POST:/probe/things/{id}/fetch2' is now 'destructive', "
    "higher than the approved one"
)
_BOTH_PATHS = pytest.mark.parametrize("child", [False, True], ids=["step", "child-call"])


class _ProbeConnector(h.NoOpVaultConnector):
    product = "probe"
    version = "1.x"
    impl_id = "probe"


@pytest.fixture(autouse=True)
def _state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from c.reset(monkeypatch)


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as s:
        yield s


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = h.EMBEDDING
    service.encode.return_value = [h.EMBEDDING]
    service.dimension = 384
    return service


async def _first_step(operator: Operator, target: Any, run_op_id: str) -> Any:
    if composite_resume_state(run_op_id) is not None:
        return None
    gated = await enforce_subop_policy(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=h.STEP_A,
        safety_level="caution",
        requires_approval=False,
        target=target,
        params={"name": "vm-1"},
    )
    if gated is None:
        c.ran.append(h.STEP_A)
    return gated


async def remote_steps(operator: Any, target: Any, params: dict[str, Any]) -> Any:
    """A step that waits, then the step under test through the step gate."""
    gated = await _first_step(operator, target, _RUN)
    if gated is not None:
        return gated
    [step] = c.current
    gated = await enforce_subop_policy(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=step.op_id,
        safety_level=step.safety_level,
        requires_approval=step.requires_approval,
        target=target,
        params={},
        resume_state={"at": "fetch2"},
        after_main_effect=True,
    )
    if gated is not None:
        return gated
    c.ran.append(step.op_id)
    return {"done": True}


async def remote_child(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """A step that waits, then the step under test as a child call."""
    gated = await _first_step(operator, target, _CHILD_RUN)
    if gated is not None:
        return gated
    return await dispatch_child(connector_id=_CONNECTOR, op_id=c.current[0].op_id, params={})


def _run_row(op_id: str, handler: str) -> EndpointDescriptor:
    return EndpointDescriptor(
        tenant_id=None,
        product="probe",
        version="1.x",
        impl_id="probe",
        op_id=op_id,
        source_kind="composite",
        handler_ref=f"{__name__}.{handler}",
        summary="The run.",
        description="The run.",
        tags=[],
        parameter_schema={"type": "object"},
        safety_level="safe",
        requires_approval=False,
        is_enabled=True,
        embedding=h.EMBEDDING,
    )


def _admin() -> Operator:
    return Operator(
        sub=_ADMIN_SUB,
        name="Probe Admin",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=h.TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        approver=True,
    )


async def _start_and_approve_first(
    session: AsyncSession, stub: AsyncMock, *, child: bool, step: Step = _FETCH2
) -> Any:
    """Store the rows, start as a service login, approve the first step with a token, go on."""
    await h.register_child(stub)
    register_connector_v2(product="probe", version="1.x", impl_id="probe", cls=_ProbeConnector)
    async with get_sessionmaker()() as s, s.begin():
        s.add(r.probe_row(step, None, _ADDRESS_ROW))
    run_op_id = _CHILD_RUN if child else _RUN
    session.add(_run_row(run_op_id, "remote_child" if child else "remote_steps"))
    await session.commit()
    c.current.append(step)
    service = h.operator(sub=c.SERVICE_SUB, principal_kind=PrincipalKind.SERVICE)
    await give_service_a_known_person(h.TENANT_ID, c.SERVICE_SUB)
    first = await dispatch(
        operator=service, connector_id=_CONNECTOR, op_id=run_op_id, target=None, params={}
    )
    assert first.status == "awaiting_approval", first.error
    request = await h.approve(UUID(first.extras["approval_request_id"]), sub=c.APPROVER_SUB)
    return await resume_dispatch_after_approval(
        operator=c.token_approver(), request=request, params=None
    )


async def _approve_own_and_go_on(*, raise_level: bool, level: str = "destructive") -> Any:
    """The Admin approves the step's own request; the stored level may rise; the run goes on."""
    _, own = await c.requests()
    [step] = c.current
    assert own.op_id == step.op_id
    async with get_sessionmaker()() as s:
        await approve_request(s, own.id, operator=_admin(), params=None)
        await s.commit()
    if raise_level:
        async with get_sessionmaker()() as s, s.begin():
            await s.execute(
                update(EndpointDescriptor)
                .where(EndpointDescriptor.op_id == step.op_id)
                .values(safety_level=level)
            )
    return await resume_dispatch_after_approval(
        operator=_admin(), request=await h.request(own.id), params=None
    )


def _answer(result: Any) -> tuple[str, str | None, str | None]:
    return result.status, result.extras.get("error_code"), result.extras.get("reason_code")


@_BOTH_PATHS
async def test_without_a_level_change_the_approved_step_runs(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    child: bool,
) -> None:
    waiting = await _start_and_approve_first(session, stub_embedding_service, child=child)
    assert waiting.status == "awaiting_approval", waiting.error
    result = await _approve_own_and_go_on(raise_level=False)
    assert result.status == "ok", result.error
    assert c.ran == [h.STEP_A, _FETCH2.op_id]
    assert len(await c.requests()) == 2


async def test_the_step_not_on_the_card_waits(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """The person approved only the first step: the step is not on that card and waits."""
    result = await _start_and_approve_first(session, stub_embedding_service, child=False)
    assert result.status == "awaiting_approval", result.error
    assert c.ran == [h.STEP_A]
    assert len(await c.requests()) == 2


@pytest.mark.parametrize("raise_level", [True, False], ids=["level-raised", "no-change"])
async def test_a_child_call_waits_and_is_checked_as_on_main(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    raise_level: bool,
) -> None:
    """As on main: the child call's stored row waits; its re-check reads the stored level."""
    waiting = await _start_and_approve_first(session, stub_embedding_service, child=True)
    assert waiting.status == "awaiting_approval", waiting.error
    result = await _approve_own_and_go_on(raise_level=raise_level)
    if raise_level:
        assert _answer(result) == ("denied", "denied", "risk_raised"), result
        assert _RISEN in result.extras["reason"]
        assert c.ran == [h.STEP_A]
    else:
        assert result.status == "ok", result.error
        assert c.ran == [h.STEP_A, _FETCH2.op_id]


@_BOTH_PATHS
async def test_dangerous_above_the_card_runs_when_the_admin_may_approve_it(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    child: bool,
) -> None:
    """A ``caution`` step whose stored level rose to ``dangerous`` runs, as a child call does.

    The person approved only the first step, so the step is not on that
    card and waits for its own approval first.
    """
    waiting = await _start_and_approve_first(
        session, stub_embedding_service, child=child, step=_FETCH3
    )
    assert waiting.status == "awaiting_approval", waiting.error
    result = await _approve_own_and_go_on(raise_level=True, level="dangerous")
    assert len(await c.requests()) == 2
    assert result.status == "ok", result.error
    assert c.ran == [h.STEP_A, _FETCH3.op_id]


async def test_the_approved_step_is_checked_at_the_level_of_its_step_check(
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """First wait, approval, run: the rights check of the step gets the level of its card.

    The step waits for its own approval at the level of its step check. When
    the run goes on, the check of the rights of who asked decides at that
    same level, so it cannot judge the step at a lower one.
    """
    real_gate = _validate.policy_gate
    levels: list[str | None] = []

    async def _gate(**kwargs: Any) -> Any:
        if kwargs.get("decide_only") and kwargs["descriptor"].op_id == _FETCH2.op_id:
            level = kwargs.get("level")
            levels.append(None if level is None else level.level)
        return await real_gate(**kwargs)

    monkeypatch.setattr(_validate, "policy_gate", _gate)
    waiting = await _start_and_approve_first(session, stub_embedding_service, child=False)
    assert waiting.status == "awaiting_approval", waiting.error
    _, own = await c.requests()

    result = await _approve_own_and_go_on(raise_level=False)

    assert result.status == "ok", result.error
    assert c.ran == [h.STEP_A, _FETCH2.op_id]
    assert own.proposed_effect["safety_level"] == "dangerous"
    assert levels == ["dangerous"]
