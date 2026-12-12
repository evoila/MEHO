# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A child call of an approved run is judged as the one who asked, with the Platform Admin flag.

The whole path: a caller starts a multi-step operation, its first step waits,
a person approves it, and the run goes on to a child call. The child is
judged as the one who asked, rebuilt from the request's record of who asked:

* a person whose record says Platform Admin is an Admin of the tenant;
* a person whose record has no such key has the recorded role;
* an agent whose record says Platform Admin (set by hand) is no Platform Admin;
* a child with the role floor of an Admin runs for a Platform Admin whose
  role group is Operators, and is refused when the record has no flag;
* a write child runs for a Platform Admin whose role group is Readers, and
  is refused when the record has no flag.

All names and values are made up.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors import OperationResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations import dispatcher, role_floors
from meho_backplane.operations._preview import AGENT_REQUESTER_RECORD_KEY, REQUESTER_RECORD_KEY
from meho_backplane.operations.approval_queue import resume_dispatch_after_approval
from tests import _composite_wait_audit_helpers as h
from tests import _custom_policy_run_steps_helpers as c
from tests._agent_grants import give_read_everything
from tests._custom_policy_run_steps_helpers import Step

#: A child call that runs at once for an Operator.
_CHILD = Step("probe.things.read_label", "safe", False)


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


@pytest.fixture
def judged_as(monkeypatch: pytest.MonkeyPatch) -> list[Operator]:
    """Every login a child call of the run is judged as."""
    seen: list[Operator] = []
    rebuild = dispatcher.run_step_caller

    def _recording(operator: Operator) -> Any:
        caller = rebuild(operator)
        if not isinstance(caller, str):
            seen.append(caller[0])
        return caller

    monkeypatch.setattr(dispatcher, "run_step_caller", _recording)
    return seen


async def _set_flag(request_id: UUID, value: bool | None) -> None:
    """Write *value* as the Platform Admin flag of the record of who asked; ``None`` removes it."""
    async with get_sessionmaker()() as s, s.begin():
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        effect = dict(row.proposed_effect or {})
        key = REQUESTER_RECORD_KEY if REQUESTER_RECORD_KEY in effect else AGENT_REQUESTER_RECORD_KEY
        record = dict(effect[key])
        if value is None:
            record.pop("platform_admin", None)
        else:
            record["platform_admin"] = value
        effect[key] = record
        row.proposed_effect = effect


async def _child_judged_as(
    session: AsyncSession,
    stub: AsyncMock,
    caller: Operator,
    flag: bool | None,
    *,
    method: str | None = None,
) -> OperationResult:
    """Start the run as *caller*, set the record's flag, approve it, and let the run go on.

    *method* stores an HTTP verb on the child's operation: ``POST`` makes it a write.
    """
    await c.register(session, stub, _CHILD, child=True, method=method)
    first = await h.run(c.CHILD_RUN, caller)
    assert first.status == "awaiting_approval", first.error
    request_id = UUID(first.extras["approval_request_id"])
    await _set_flag(request_id, flag)
    approved = await h.approve(request_id, sub=c.APPROVER_SUB, role=TenantRole.TENANT_ADMIN)
    return await resume_dispatch_after_approval(
        operator=c.token_approver(), request=approved, params=None
    )


def _person(*, platform_admin: bool, role: TenantRole = TenantRole.OPERATOR) -> Operator:
    return h.operator(sub="person-flag-1").model_copy(
        update={"platform_admin": platform_admin, "tenant_role": role}
    )


async def test_a_person_recorded_as_platform_admin_is_an_admin_of_the_tenant_in_the_child(
    session: AsyncSession, stub_embedding_service: AsyncMock, judged_as: list[Operator]
) -> None:
    await _child_judged_as(session, stub_embedding_service, _person(platform_admin=True), True)
    (judge,) = judged_as
    assert judge.sub == "person-flag-1"
    assert judge.platform_admin is True
    assert judge.effective_tenant_role is TenantRole.TENANT_ADMIN


async def test_a_record_with_no_flag_is_judged_as_the_recorded_role(
    session: AsyncSession, stub_embedding_service: AsyncMock, judged_as: list[Operator]
) -> None:
    await _child_judged_as(session, stub_embedding_service, _person(platform_admin=True), None)
    (judge,) = judged_as
    assert judge.platform_admin is False
    assert judge.effective_tenant_role is TenantRole.OPERATOR


async def test_an_agent_record_with_the_flag_set_by_hand_is_no_platform_admin(
    session: AsyncSession, stub_embedding_service: AsyncMock, judged_as: list[Operator]
) -> None:
    agent = h.operator(sub="agent:flag-2", principal_kind=PrincipalKind.AGENT)
    await give_read_everything(agent.tenant_id, agent.sub)
    await _child_judged_as(session, stub_embedding_service, agent, True)
    (judge,) = judged_as
    assert judge.principal_kind is PrincipalKind.AGENT
    assert judge.platform_admin is False
    assert judge.effective_tenant_role is TenantRole.OPERATOR


@pytest.mark.parametrize(("flag", "runs"), [(True, True), (None, False)])
async def test_a_child_with_the_admin_role_floor_runs_for_a_platform_admin(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    flag: bool | None,
    runs: bool,
) -> None:
    """The person's role group is Operators; the child needs the Admin role."""
    monkeypatch.setitem(role_floors._FLOORS, _CHILD.op_id, TenantRole.TENANT_ADMIN)
    person = _person(platform_admin=True)
    assert person.tenant_role is TenantRole.OPERATOR

    ran = await _child_judged_as(session, stub_embedding_service, person, flag)

    assert (_CHILD.op_id in c.ran) is runs, ran
    if not runs:
        assert "needs the tenant_admin role" in str(ran.error) + str(ran.extras), ran


@pytest.mark.parametrize(("flag", "runs"), [(True, True), (None, False)])
async def test_a_write_step_of_a_platform_admin_in_the_readers_group_runs(
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    flag: bool | None,
    runs: bool,
) -> None:
    """The person's role group is Readers; the approved run's child call is a write."""
    person = _person(platform_admin=True, role=TenantRole.READ_ONLY)

    ran = await _child_judged_as(session, stub_embedding_service, person, flag, method="POST")

    assert (_CHILD.op_id in c.ran) is runs, ran
