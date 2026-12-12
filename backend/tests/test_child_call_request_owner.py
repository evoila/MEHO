# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The own approval request of a child call belongs to the caller who started the run.

The whole path: a caller starts a multi-step operation. Its first step
waits for a person. A person approves it, and the run goes on under that
approval (``resume_dispatch_after_approval``). Then a child call
(``dispatch_child``) waits for its own approval request.

* The child's request names the caller who started the run, for a service
  login, a person and a hosted agent run that a person started. An Admin
  approves it; the caller reads the result, and the first approver may not
  read it.
* Who may approve the child's request is checked against the caller who
  started the run: the first approver may approve it like any other
  approver of that risk level.
* The permission check of a child call with a write on a second target
  names and checks the caller who started the run, and the child runs to
  the end after an Admin approves it.
* The record of a person or a service login who started the run stays
  under the internal key: the MCP and REST approval reads show no
  permission check for a child call that has none of its own.
* A run approved as a whole (its own request, not a step's) works the same
  way: a child call or a step of the step gate that waits belongs to the
  caller who started it.

All names and values are made up.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from contextlib import AbstractContextManager, nullcontext
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
import structlog
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.delegation import ACTOR_SUB_KEY, delegated_operator
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors import OperationResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor
from meho_backplane.operations import _preview
from meho_backplane.operations._preview import PreviewContext
from meho_backplane.operations.approval_queue import (
    ResultAccessForbiddenError,
    approve_request,
    read_approval_result,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.composite import (
    DispatchChild,
    enforce_subop_policy,
)
from meho_backplane.operations.secondary_target_policy import (
    SecondaryTargetWrite,
    requester_policy_preflight,
    secondary_target_refusal,
)
from tests import _composite_wait_audit_helpers as h
from tests import _custom_policy_run_steps_helpers as c
from tests._custom_policy_run_steps_helpers import Step
from tests._people_behind_helpers import (
    give_agent_a_known_person,
    give_service_a_known_person,
)

pytestmark = pytest.mark.asyncio

#: A child call that waits: it has the "always ask" mark.
_CAUTION_CHILD = Step("probe.things.label", "caution", True)

_PERSON_SUB = "person-starter-5"
_AGENT_SUB = "agent:probe-hosted"
_ADMIN_SUB = "admin-probe-8"
_OTHER_SUB = "person-other-9"
_STARTERS = ("service", "person", "hosted")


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


def _person(sub: str, role: TenantRole = TenantRole.OPERATOR) -> Operator:
    return h.operator(sub=sub).model_copy(update={"tenant_role": role})


async def _starter(kind: str, role: TenantRole) -> tuple[Operator, AbstractContextManager[Any]]:
    """The caller who starts the run, and the binding its call runs in."""
    if kind == "service":
        await give_service_a_known_person(h.TENANT_ID, c.SERVICE_SUB)
        return h.operator(sub=c.SERVICE_SUB, principal_kind=PrincipalKind.SERVICE), nullcontext()
    if kind == "hosted":
        await give_agent_a_known_person(h.TENANT_ID, _AGENT_SUB)
        hosted = structlog.contextvars.bound_contextvars(**{ACTOR_SUB_KEY: _AGENT_SUB})
        return delegated_operator(_person(_PERSON_SUB, role)), hosted
    if kind == "console":
        return _person(_PERSON_SUB, role).model_copy(update={"web_session": True}), nullcontext()
    return _person(_PERSON_SUB, role), nullcontext()


async def _approve(request_id: UUID, who: Operator) -> ApprovalRequest:
    async with get_sessionmaker()() as s:
        await approve_request(s, request_id, operator=who, params=None)
        await s.commit()
    return await h.request(request_id)


async def _child_waits(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub: AsyncMock,
    *,
    starter: str = "service",
    role: TenantRole = TenantRole.OPERATOR,
    step: Step | None = None,
    first_role: TenantRole = TenantRole.OPERATOR,
) -> tuple[Operator, ApprovalRequest]:
    """Start the run, approve its first step, and let the run go on to the child call.

    Returns the caller who started the run and the child's own request.
    """
    step = step or _CAUTION_CHILD
    await c.register(session, stub, step, child=True)
    caller, binding = await _starter(starter, role)
    with binding:
        first = await h.run(c.CHILD_RUN, caller)
    assert first.status == "awaiting_approval", first.error
    approved = await h.approve(
        UUID(first.extras["approval_request_id"]), sub=c.APPROVER_SUB, role=first_role
    )
    resumed = await resume_dispatch_after_approval(
        operator=c.token_approver(), request=approved, params=None
    )
    assert resumed.status == "awaiting_approval", resumed.error
    own = await c.assert_waits(step, child=True)
    assert str(own.id) == resumed.extras["approval_request_id"]
    return caller, own


async def _read_result(request_id: UUID, who: Operator) -> ApprovalRequest:
    async with get_sessionmaker()() as s:
        row = await read_approval_result(s, operator=who, request_id=request_id)
        await s.commit()
    return row


# -- the owner of the child's request -----------------------------------------------


@pytest.mark.parametrize("starter", _STARTERS)
async def test_child_request_belongs_to_the_caller_who_started_the_run(
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    starter: str,
) -> None:
    """The child's request names the starter; after an Admin approves it, the starter reads it."""
    caller, own = await _child_waits(monkeypatch, session, stub_embedding_service, starter=starter)

    assert own.principal_sub == caller.sub
    assert own.principal_kind == caller.principal_kind.value
    assert own.principal_act == (_AGENT_SUB if starter == "hosted" else None)

    admin = _person(_ADMIN_SUB, TenantRole.TENANT_ADMIN)
    approved = await _approve(own.id, admin)
    ran: OperationResult = await resume_dispatch_after_approval(
        operator=admin, request=approved, params=None
    )
    assert ran.status == "ok", ran.error
    assert c.ran == [h.STEP_A, _CAUTION_CHILD.op_id]

    read = await _read_result(own.id, caller)
    assert read.resume_result is not None
    assert read.resume_result["status"] == "ok"
    with pytest.raises(ResultAccessForbiddenError):
        await _read_result(own.id, c.token_approver())


# -- who may approve the child's request --------------------------------------------


@pytest.mark.parametrize("approver", [c.APPROVER_SUB, _OTHER_SUB])
async def test_the_first_approver_or_another_operator_may_approve_the_caution_child(
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    approver: str,
) -> None:
    """The first approver is not the owner; like any Operator they may approve a caution child."""
    _, own = await _child_waits(monkeypatch, session, stub_embedding_service, starter="person")

    approved = await _approve(own.id, _person(approver))
    assert approved.reviewed_by == approver


# -- a run approved as a whole ------------------------------------------------------


_WHOLE_RUN = "vault.composite.child_after_whole_approval"


async def whole_run(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """No step of its own waits: the run itself waits, then a child call waits."""
    return await dispatch_child(connector_id=h.CONNECTOR_ID, op_id=_CAUTION_CHILD.op_id, params={})


async def _require_whole_approval(op_id: str) -> None:
    """Make every call of the multi-step operation *op_id* wait for approval as a whole."""
    async with get_sessionmaker()() as s:
        await s.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.op_id == op_id)
            .values(requires_approval=True)
        )
        await s.commit()


async def _approve_and_resume_whole_run(op_id: str, caller: Operator) -> tuple[Any, UUID]:
    """*caller* starts the run, another person approves it as a whole, and it runs again."""
    first = await h.run(op_id, caller)
    assert first.status == "awaiting_approval", first.error
    approved = await h.approve(UUID(first.extras["approval_request_id"]), sub=c.APPROVER_SUB)
    resumed = await resume_dispatch_after_approval(
        operator=c.token_approver(), request=approved, params=None
    )
    assert resumed.status == "awaiting_approval", resumed.error
    return resumed, approved.id


async def _assert_the_starter_approves_as_their_own(own: ApprovalRequest, caller: Operator) -> None:
    """The waiting request names the starter, so the starter's approve is of their own request."""
    assert own.op_id == _CAUTION_CHILD.op_id
    assert own.principal_sub == caller.sub
    approved = await _approve(own.id, caller)
    assert approved.status == "approved"
    assert approved.reviewed_by == caller.sub
    [decision] = [
        row.payload
        for row in await h.rows("approval.decision")
        if row.payload.get("approval_request_id") == str(own.id)
    ]
    assert decision["approver_relation"] == "own"
    assert decision["self_approved"] is True
    assert decision["approval_rule"] == "approve:operator_up_to_dangerous"


async def test_child_of_a_run_approved_as_a_whole_belongs_to_its_starter(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    """The run waits as a whole; after its approval the child's request names the starter."""
    await c.register(session, stub_embedding_service, _CAUTION_CHILD, child=True)
    await h.register_composite(session, _WHOLE_RUN, "whole_run", module=__name__)
    await _require_whole_approval(_WHOLE_RUN)
    caller = _person(_PERSON_SUB)

    resumed, _ = await _approve_and_resume_whole_run(_WHOLE_RUN, caller)

    own = await h.request(UUID(resumed.extras["approval_request_id"]))
    await _assert_the_starter_approves_as_their_own(own, caller)


async def test_child_of_a_run_approved_as_a_whole_with_a_waiting_step_belongs_to_its_starter(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    """The run waits as a whole; a step that waits in the re-run names the starter."""
    await h.register_child(stub_embedding_service)
    await h.register_composite(session, _WHOLE_STEP_RUN, "whole_step_run", module=__name__)
    await _require_whole_approval(_WHOLE_STEP_RUN)
    caller = _person(_PERSON_SUB)

    _, first_id = await _approve_and_resume_whole_run(_WHOLE_STEP_RUN, caller)

    [own] = [row for row in await c.requests() if row.id != first_id]
    await _assert_the_starter_approves_as_their_own(own, caller)


_WHOLE_STEP_RUN = "vault.composite.step_after_whole_approval"


async def whole_step_run(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """No step of its own waits: the run itself waits, then a step of the step gate waits."""
    return await enforce_subop_policy(
        operator=operator,
        connector_id=h.STEP_CONNECTOR_ID,
        op_id=_CAUTION_CHILD.op_id,
        safety_level=_CAUTION_CHILD.safety_level,
        requires_approval=_CAUTION_CHILD.requires_approval,
        target=target,
        params={},
    )


# -- the permission check of a child call with a write on a second target -----------

_SECOND_TARGET = SimpleNamespace(id=None, name="probe-second-target")
#: The answer of the second-target check of each run of the child.
_REFUSALS: list[str | None] = []


def _second_write() -> SecondaryTargetWrite:
    """The child's write on the second target: the child's own operation."""
    return SecondaryTargetWrite(h.CONNECTOR_ID, (c.current[0].op_id,), "probe target")


async def _second_target_preflight(ctx: PreviewContext) -> dict[str, Any]:
    return await requester_policy_preflight(ctx.operator, _second_write(), _SECOND_TARGET)


async def second_target_child(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    """The child checks its write on the second target as the Admin who runs it."""
    admin = _person(_ADMIN_SUB, TenantRole.TENANT_ADMIN)
    _REFUSALS.append(await secondary_target_refusal(admin, _second_write(), _SECOND_TARGET))
    c.ran.append(c.current[0].op_id)
    return {"done": True}


@pytest.mark.parametrize("starter", ["person", "service"])
async def test_child_permission_check_names_and_checks_the_caller_who_started_the_run(
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    starter: str,
) -> None:
    """The child's record names the starter; it runs to the end after an Admin approves it."""
    step = _CAUTION_CHILD
    admin = _person(_ADMIN_SUB, TenantRole.TENANT_ADMIN)
    _REFUSALS.clear()
    monkeypatch.setattr(c, "child_handler", second_target_child)
    monkeypatch.setitem(_preview._PERMISSION_PREFLIGHTS, step.op_id, _second_target_preflight)
    caller, own = await _child_waits(monkeypatch, session, stub_embedding_service, starter=starter)

    record = own.proposed_effect["permission_preflight"]["requester"]
    assert record["sub"] == caller.sub
    assert record["principal_kind"] == caller.principal_kind.value
    assert record["tenant_role"] == caller.tenant_role.value

    approved = await _approve(own.id, admin)
    ran = await resume_dispatch_after_approval(operator=admin, request=approved, params=None)

    assert ran.status == "ok", ran.error
    assert _REFUSALS == [None]
    assert c.ran == [h.STEP_A, step.op_id]


@pytest.mark.parametrize("starter", ["person", "service"])
async def test_child_record_of_a_person_or_service_starter_stays_internal(
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
    starter: str,
) -> None:
    """The starter's record stays under the internal key; the approval reads show no check."""
    from meho_backplane.api.v1.approvals import _proposed_effect_for
    from meho_backplane.mcp.tools.approvals import _effect_for

    caller, own = await _child_waits(monkeypatch, session, stub_embedding_service, starter=starter)

    stored = own.proposed_effect
    assert stored[_preview.REQUESTER_RECORD_KEY]["sub"] == caller.sub
    assert _preview.AGENT_REQUESTER_RECORD_KEY not in stored
    assert "permission_preflight" not in stored

    admin = _person(_ADMIN_SUB, TenantRole.TENANT_ADMIN)
    reads = (_effect_for(own, caller), _effect_for(own, None), _proposed_effect_for(admin, own))
    for shown in reads:
        assert shown is not None
        assert "permission_preflight" not in shown
        assert _preview.REQUESTER_RECORD_KEY not in shown
        assert _preview.AGENT_REQUESTER_RECORD_KEY not in shown


# -- a further child call of a run whose first request has no starter's record -----

_MID_RUN = "vault.composite.child_with_a_further_child"
_FURTHER = Step("probe.things.grant_write", "caution", True)


async def mid_run(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """The child: a multi-step operation whose first act is a further child call."""
    return await dispatch_child(connector_id=h.CONNECTOR_ID, op_id=_FURTHER.op_id, params={})


async def further_child(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    admin = _person("admin-third-7", TenantRole.TENANT_ADMIN)
    _REFUSALS.append(await secondary_target_refusal(admin, _second_write(), _SECOND_TARGET))
    c.ran.append(_FURTHER.op_id)
    return {"done": True}


async def test_further_child_of_an_old_first_request_is_never_checked_with_another_role(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock, session: AsyncSession
) -> None:
    """A first request without the starter's record: its child call is refused.

    An Admin approves and re-runs the first step of an Operator's run. The
    request has no readable record of who asked, so the child call cannot be
    judged as the one who asked: it is refused, the answer asks for a new
    request, and the starter is never checked with the Admin's role.
    """
    from meho_backplane.operations import secondary_target_policy as stp
    from meho_backplane.operations.typed_register import register_typed_operation

    _REFUSALS.clear()
    roles: list[tuple[str, str]] = []
    rebuild = stp._requester_operator

    def spy(requester: Any, subject: Any) -> Operator:
        rebuilt = rebuild(requester, subject)
        roles.append((rebuilt.sub, rebuilt.tenant_role.value))
        return rebuilt

    monkeypatch.setattr(stp, "_requester_operator", spy)
    for op_id in (_MID_RUN, _FURTHER.op_id):
        monkeypatch.setitem(_preview._PERMISSION_PREFLIGHTS, op_id, _second_target_preflight)
    await h.register_child(stub_embedding_service)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=_FURTHER.op_id,
        handler=further_child,
        summary="The further child call.",
        description="The further child call.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        safety_level=_FURTHER.safety_level,
        requires_approval=_FURTHER.requires_approval,
        tags=None,
    )
    await h.register_composite(session, _MID_RUN, "mid_run", module=__name__)
    await h.register_composite(session, c.CHILD_RUN, "child_run", module=c._MODULE)
    async with get_sessionmaker()() as s:
        await s.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.op_id == _MID_RUN)
            .values(requires_approval=True)
        )
        await s.commit()
    c.current.append(Step(_MID_RUN, "caution", True))
    first = await h.run(c.CHILD_RUN, _person(_PERSON_SUB))
    assert first.status == "awaiting_approval", first.error
    first_id = UUID(first.extras["approval_request_id"])
    admin = _person(_ADMIN_SUB, TenantRole.TENANT_ADMIN)
    approved = await _approve(first_id, admin)
    old_effect = dict(approved.proposed_effect or {})
    old_effect.pop(_preview.REQUESTER_RECORD_KEY, None)
    async with get_sessionmaker()() as s:
        await s.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == first_id)
            .values(proposed_effect=old_effect)
        )
        await s.commit()
    resumed = await resume_dispatch_after_approval(
        operator=admin, request=await h.request(first_id), params=None
    )
    assert resumed.status == "denied", resumed
    assert resumed.extras["reason_code"] == "requester_record_missing"
    assert "with a new request" in str(resumed.error)
    assert [row for row in await c.requests() if row.op_id == _MID_RUN] == []
    assert (_PERSON_SUB, TenantRole.TENANT_ADMIN.value) not in roles
