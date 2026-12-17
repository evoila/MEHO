# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""One approval of a multi-step operation covers the steps on its card, end to end.

A service login starts a made-up multi-step operation through the real
dispatch. The whole run waits once. Its card says ``dangerous``, also when
its highest declared step is stored at ``caution``: a run with a write step
counts at least as ``dangerous``. A person approves it, and the run goes
on: each step through the step gate, and one child call through
``dispatch_child``. The approve table of the policy plan
(``tests/policy_plan/plan_tables.yaml``) gives the answer of each role for a
``dangerous`` card:

* a person who may approve the card: every step on the card and the child
  call run once, and no second request is stored;
* a person who may not approve it: the approval is refused and nothing runs.

The audit rows name the rule and the kind of caller: the run's
``approval.request`` row and the child call's row.

Then the run goes on with a call that is not on the card, and that call
waits for its own approval (``not_on_the_approval_card``):

* a step that the card does not list;
* a step with a listed op id under another connector;
* a step declared after the approval;
* a second call of an approved step with other params, and the same call
  again on the same or another connector;
* any step of an approval whose card lists no steps;
* a step on a card with no level (``card_has_no_level``).

When the decision audit row records no role of the person who approved,
nothing goes ahead: not the run, and not an approved step.

All names and values are made up.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
import structlog
from scripts.write_policy_plan_tables import load_plan
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane import op_classes
from meho_backplane.auth.delegation import ACTOR_SUB_KEY
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor, TenantPolicy
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.mcp.handlers import handle_tools_call
from meho_backplane.operations import _preview, dispatch, governed_subops
from meho_backplane.operations._errors import READ_SCOPE_DENIED_CODE
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    ApprovalGroupForbiddenError,
    UnauthorizedApprovalError,
    approve_request,
    create_pending_request,
    rehydrate_run_target,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.composite import (
    COMPOSITE_DEPTH_TOP_LEVEL,
    DispatchChild,
    composite_depth_var,
    run_governed_subop,
)
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.operations.run_step_rules import WAIT_REASON_PREFIX
from meho_backplane.operations.service_read_scope_schemas import (
    ReadScopeEntry,
    ServiceReadScopeSet,
)
from meho_backplane.operations.service_read_scopes import ServiceReadScopeService
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.policy.document import document_of, parse_policy_file
from tests import _composite_wait_audit_helpers as h
from tests import _custom_policy_run_steps_helpers as c
from tests._declared_rows import store_step_row
from tests._people_behind_helpers import (
    give_agent_a_known_person,
    give_known_person,
    give_service_a_known_person,
)
from tests._step_lists import declare_steps
from tests._targets_helpers import _insert_target

_RUN = "vault.composite.card_grid"
_CONNECTOR = h.CONNECTOR_ID
_STEP = {"caution": "vault.grid.step_caution", "dangerous": "vault.grid.step_dangerous"}
_CHILD = "vault.grid.child"
_OFF = "vault.gridoff.step"
_SERVICE = "svc-grid-1"
_ROLES = {
    "Reader": TenantRole.READ_ONLY,
    "Operator": TenantRole.OPERATOR,
    "Admin": TenantRole.TENANT_ADMIN,
}
_NOT_ON_THE_CARD = f"{WAIT_REASON_PREFIX} (not_on_the_approval_card)"
#: The level on the card of a run with a write step.
_CARD = "dangerous"
#: The rule on the child call's row in the run after the approval, by the child's level.
#: The child is judged as the service login that asked, so at either level it goes ahead
#: under the approval.
_CHILD_RULE = {"caution": "gate:run", "dangerous": "gate:run"}

#: Every step and child call that ran, in order.
ran: list[str] = []


async def card_grid(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Each step of ``params["steps"]`` through the step gate, then the child call.

    A step is ``[connector id, op id, level, params]``.
    """
    for connector_id, op_id, level, step_params in params["steps"]:

        async def _send(op_id: str = op_id) -> dict[str, Any]:
            ran.append(op_id)
            return {"ok": True}

        step = await run_governed_subop(
            operator=operator,
            connector_id=connector_id,
            op_id=op_id,
            safety_level=level,
            requires_approval=False,
            target=target,
            params=step_params,
            call=_send,
        )
        if step.stopped is not None:
            return step.stopped
    result = await dispatch_child(connector_id=_CONNECTOR, op_id=_CHILD, params={"n": 1})
    if result.status != "ok":
        return result
    return {"done": True}


async def _child(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    ran.append(_CHILD)
    return {"done": True}


@pytest.fixture(autouse=True)
def _state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    ran.clear()
    parent_started.clear()
    yield from c.reset(monkeypatch)
    ran.clear()
    parent_started.clear()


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


async def _register(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock, card: str
) -> None:
    """The run declares its steps up to *card* and the child, each stored at its level."""
    steps = [_STEP["caution"]] + ([_STEP["dangerous"]] if card == "dangerous" else [])
    declare_steps(monkeypatch, _RUN, _CONNECTOR, (*steps, _CHILD))
    await h.register_child(stub)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=_CHILD,
        handler=_child,
        summary="The child call.",
        description="The child call.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level=card,
        embedding_service=stub,
    )
    for step in steps:
        level = "dangerous" if step == _STEP["dangerous"] else "caution"
        await h.store_step_rows(_CONNECTOR, (step,), level=level)
    await h.register_composite(session, _RUN, "card_grid", module=__name__)


async def _register_safe_run(session: AsyncSession, stub: AsyncMock) -> None:
    """The run and its one declared step, the ``safe`` child: the run itself runs at once.

    The child is a declared read, so the run has no write step on its list.
    """
    await h.register_child(stub)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=_CHILD,
        handler=_child,
        summary="The child call.",
        description="The child call.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="safe",
        effect="read",
        changes_rights=False,
        credential="none",
        embedding_service=stub,
    )
    await h.register_composite(session, _RUN, "card_grid", module=__name__)


def _step(op_id: str, level: str, **params: Any) -> list[Any]:
    return [_CONNECTOR, op_id, level, params or {"name": "vm-1"}]


async def _start(steps: list[list[Any]]) -> ApprovalRequest:
    """A service login starts the run; the whole run waits once."""
    service = h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    first = await dispatch(
        operator=service,
        connector_id=_CONNECTOR,
        op_id=_RUN,
        target=None,
        params={"steps": steps},
    )
    assert first.status == "awaiting_approval", first.error
    return await h.request(UUID(first.extras["approval_request_id"]))


def _approver(role: TenantRole) -> Operator:
    return h.operator(sub="grid-approver").model_copy(
        update={"tenant_role": role, "web_session": True}
    )


async def _approve(request: ApprovalRequest, role: TenantRole) -> ApprovalRequest:
    async with get_sessionmaker()() as s:
        await approve_request(s, request.id, operator=_approver(role), params=None)
        await s.commit()
    return await h.request(request.id)


async def _go_on(request: ApprovalRequest, role: TenantRole) -> Any:
    return await resume_dispatch_after_approval(
        operator=_approver(role), request=request, params=None
    )


async def _requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as s:
        stmt = select(ApprovalRequest).order_by(ApprovalRequest.created_at)
        return list((await s.execute(stmt)).scalars().all())


async def _request_row(request: ApprovalRequest) -> AuditLog:
    assert request.request_audit_id is not None
    found = await h.row(request.request_audit_id)
    assert found is not None
    assert found.path == "approval.request"
    return found


def _cells() -> list[Any]:
    """Each role and each highest step level, with the approve table cell of the card.

    The card of a run with a write step says ``dangerous``, so the cell is
    the one of a ``dangerous`` request of any agent.
    """
    cells = []
    for row in load_plan()["approve"]:
        if row["role"] in _ROLES and row["level"] == _CARD:
            yes = row["any_agent"] == "yes"
            cells += [
                pytest.param(
                    row["role"],
                    highest,
                    yes,
                    id=f"{row['role']}-{highest}-step-{'runs' if yes else 'refused'}",
                )
                for highest in _STEP
            ]
    return cells


# ---------------------------------------------------------------------------
# The grid: each role at each card level, by the approve table
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("role", "card", "yes"), _cells())
async def test_one_approval_runs_every_step_on_the_card_once(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    role: str,
    card: str,
    yes: bool,
) -> None:
    await _register(monkeypatch, session, stub_embedding_service, card)
    steps = [_step(_STEP["caution"], "caution")]
    if card == "dangerous":
        steps.append(_step(_STEP["dangerous"], "dangerous"))
    request = await _start(steps)
    assert request.proposed_effect["safety_level"] == _CARD
    row = await _request_row(request)
    assert row.policy_rule == "model:waits_for_person"
    assert row.caller_kind == "service_agent"

    if not yes:
        with pytest.raises((ApprovalGroupForbiddenError, UnauthorizedApprovalError)):
            await _approve(request, _ROLES[role])
        assert ran == []
        return
    result = await _go_on(await _approve(request, _ROLES[role]), _ROLES[role])

    assert result.status == "ok", result.error
    assert ran == [*(step[1] for step in steps), _CHILD]
    assert [r.id for r in await _requests()] == [request.id]
    [child_row] = await h.rows(_CHILD)
    assert child_row.payload["result_status"] == "ok"
    assert child_row.policy_rule == _CHILD_RULE[card]
    # The run after the approval runs as the person who approved, in the web console.
    assert child_row.caller_kind == "person"


# ---------------------------------------------------------------------------
# A call that is not on the card waits for its own approval
# ---------------------------------------------------------------------------


async def _off_card_waits(request: ApprovalRequest, op_id: str) -> None:
    """The run went on to *op_id*, which waits; its own request names the rule and the caller."""
    result = await _go_on(await _approve(request, TenantRole.TENANT_ADMIN), TenantRole.TENANT_ADMIN)
    assert result.status == "awaiting_approval", result.error
    first, own = await _requests()
    assert first.id == request.id
    assert own.op_id == op_id
    assert own.principal_kind == PrincipalKind.SERVICE.value
    row = await _request_row(own)
    assert row.payload["wait_reason"] == _NOT_ON_THE_CARD
    assert row.policy_rule == "model:waits_for_person"
    # The run after the approval runs as the person who approved, in the web console.
    assert row.caller_kind == "person"
    assert op_id not in ran


@pytest.mark.parametrize(
    "off",
    [
        pytest.param(_step(_OFF, "dangerous"), id="a-step-the-card-does-not-list"),
        pytest.param(
            ["vaultother-1.x", _STEP["dangerous"], "dangerous", {"name": "vm-1"}],
            id="a-listed-op-id-under-another-connector",
        ),
    ],
)
async def test_a_step_that_is_not_on_the_card_waits(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    off: list[Any],
) -> None:
    await _register(monkeypatch, session, stub_embedding_service, "dangerous")
    request = await _start([_step(_STEP["caution"], "caution"), off])

    await _off_card_waits(request, off[1])

    assert ran == [_STEP["caution"]]


async def test_a_step_declared_after_the_approval_waits(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    await _register(monkeypatch, session, stub_embedding_service, "dangerous")
    request = await _start([_step(_STEP["caution"], "caution"), _step(_OFF, "dangerous")])
    await h.store_step_rows(_CONNECTOR, (_OFF,), level="dangerous")
    [surface] = governed_subops._REGISTRY[_RUN].values()
    declare_steps(monkeypatch, _RUN, _CONNECTOR, (*surface.sub_op_ids, _OFF))

    await _off_card_waits(request, _OFF)


async def test_an_approval_whose_card_lists_no_steps_covers_no_step(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """A card stored before the card listed its steps."""
    await _register(monkeypatch, session, stub_embedding_service, "dangerous")
    request = await _start([_step(_STEP["dangerous"], "dangerous")])
    effect = dict(request.proposed_effect)
    card_steps = effect.pop("card_steps")
    assert card_steps == [
        [_CONNECTOR, _STEP["caution"]],
        [_CONNECTOR, _STEP["dangerous"]],
        [_CONNECTOR, _CHILD],
    ]
    async with get_sessionmaker()() as s, s.begin():
        await s.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == request.id)
            .values(proposed_effect=effect)
        )

    await _off_card_waits(await h.request(request.id), _STEP["dangerous"])


async def test_a_step_s_own_approval_covers_only_the_call_the_person_saw(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """The run itself runs at once; its undeclared step waits, then runs once for vm-a only."""
    declare_steps(monkeypatch, _RUN, _CONNECTOR, (_CHILD,))
    await _register_safe_run(session, stub_embedding_service)
    service = h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    steps = [_step(_OFF, "dangerous", name="vm-a"), _step(_OFF, "dangerous", name="vm-b")]
    first = await dispatch(
        operator=service, connector_id=_CONNECTOR, op_id=_RUN, target=None, params={"steps": steps}
    )
    assert first.status == "awaiting_approval", first.error
    [own] = await _requests()
    assert own.op_id == _OFF

    result = await _go_on(await _approve(own, TenantRole.TENANT_ADMIN), TenantRole.TENANT_ADMIN)

    assert result.status == "awaiting_approval", result.error
    assert ran == [_OFF]
    _, second = await _requests()
    assert second.op_id == _OFF
    assert second.params == {"name": "vm-b"}
    assert second.principal_kind == PrincipalKind.SERVICE.value
    row = await _request_row(second)
    assert row.payload["wait_reason"] == _NOT_ON_THE_CARD
    assert row.policy_rule == "model:waits_for_person"


@pytest.mark.parametrize(
    "connector_id", [_CONNECTOR, "vaultother-1.x"], ids=["same-connector", "another-connector"]
)
async def test_a_step_s_own_approval_covers_its_call_once(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    connector_id: str,
) -> None:
    """The same call again, on the same or another connector, waits for its own approval."""
    declare_steps(monkeypatch, _RUN, _CONNECTOR, (_CHILD,))
    await _register_safe_run(session, stub_embedding_service)
    service = h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    again = [connector_id, _OFF, "dangerous", {"name": "vm-a"}]
    steps = [_step(_OFF, "dangerous", name="vm-a"), again]
    first = await dispatch(
        operator=service, connector_id=_CONNECTOR, op_id=_RUN, target=None, params={"steps": steps}
    )
    assert first.status == "awaiting_approval", first.error
    [own] = await _requests()

    result = await _go_on(await _approve(own, TenantRole.TENANT_ADMIN), TenantRole.TENANT_ADMIN)

    assert result.status == "awaiting_approval", result.error
    assert ran == [_OFF]
    _, second = await _requests()
    assert (second.op_id, second.connector_id) == (_OFF, connector_id)
    row = await _request_row(second)
    assert row.payload["wait_reason"] == _NOT_ON_THE_CARD


# ---------------------------------------------------------------------------
# The approved call itself: the one call the person saw, once
# ---------------------------------------------------------------------------

#: How :func:`approved_step_run` sends its step after the approval.
resume_as: dict[str, Any] = {}

#: Each start of :func:`approved_step_run`.
parent_started: list[str] = []


async def approved_step_run(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """One ``dangerous`` step that waits on its own; after the approval it is sent as set."""
    parent_started.append(_RUN)
    again = resume_as.get("again", False)
    connector_id = resume_as.get("connector_id", _CONNECTOR) if again else _CONNECTOR
    step_target = resume_as.get("target", target) if again else target

    async def _send() -> Any:
        async def _call() -> dict[str, Any]:
            ran.append(connector_id)
            return {"ok": True}

        return await run_governed_subop(
            operator=operator,
            connector_id=connector_id,
            op_id=_OFF,
            safety_level=resume_as.get("level", "dangerous") if again else "dangerous",
            requires_approval=False,
            target=step_target,
            params={"name": "vm-a"},
            call=_call,
        )

    copies = resume_as.get("copies", 1) if again else 1
    for step in await asyncio.gather(*(_send() for _ in range(copies))):
        if step.stopped is not None:
            return step.stopped
    return {"done": True}


async def _approved_step_resumed(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> Any:
    """The step waits on its own, an Admin approves it, and the run goes on as set."""
    declare_steps(monkeypatch, _RUN, _CONNECTOR, (_CHILD,))
    await _register_safe_run(session, stub)
    async with get_sessionmaker()() as s, s.begin():
        await s.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.op_id == _RUN)
            .values(handler_ref=f"{__name__}.approved_step_run")
        )
    service = h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    first = await dispatch(
        operator=service, connector_id=_CONNECTOR, op_id=_RUN, target=None, params={}
    )
    assert first.status == "awaiting_approval", first.error
    [own] = await _requests()
    assert ran == []
    approved = await _approve(own, TenantRole.TENANT_ADMIN)
    monkeypatch.setitem(resume_as, "again", True)
    return await _go_on(approved, TenantRole.TENANT_ADMIN)


async def test_an_approved_step_sent_on_another_connector_does_not_run(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    monkeypatch.setitem(resume_as, "connector_id", "vaultother-1.x")

    result = await _approved_step_resumed(monkeypatch, session, stub_embedding_service)

    assert result.status == "denied", result
    assert "not the one the person approved" in str(result.error)
    assert ran == []


async def test_an_approved_step_on_another_target_does_not_go_ahead(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """The person approved the step with no target; the run sends it on another target."""
    monkeypatch.setitem(resume_as, "target", SimpleNamespace(id=uuid4(), name="other-target"))

    result = await _approved_step_resumed(monkeypatch, session, stub_embedding_service)

    assert result.status == "denied", result
    assert result.extras["reason_code"] == "not_the_approved_call"
    assert ran == []


async def test_two_copies_of_an_approved_step_run_once(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    monkeypatch.setitem(resume_as, "copies", 2)

    result = await _approved_step_resumed(monkeypatch, session, stub_embedding_service)

    assert result.status == "denied", result
    assert "approval of this call was used in this run" in str(result.error)
    assert ran == [_CONNECTOR]


async def selfsame_child(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """A ``dangerous`` run whose child call is the run's own call; the child records that it ran."""
    if composite_depth_var.get() != COMPOSITE_DEPTH_TOP_LEVEL:
        ran.append("child")
        return {"child": True}
    result = await dispatch_child(connector_id=_CONNECTOR, op_id=_SELFSAME, params={})
    return result if result.status != "ok" else {"done": True}


_SELFSAME = "vault.composite.selfsame"


async def test_the_approved_call_goes_ahead_once_also_for_a_child_call_like_it(
    session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """The child call is the run's own call; it waits for its own approval."""
    await h.register_child(stub_embedding_service)
    await h.register_composite(
        session, _SELFSAME, "selfsame_child", safety_level="dangerous", module=__name__
    )
    service = h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    first = await dispatch(
        operator=service, connector_id=_CONNECTOR, op_id=_SELFSAME, target=None, params={}
    )
    assert first.status == "awaiting_approval", first.error
    [request] = await _requests()

    result = await _go_on(await _approve(request, TenantRole.TENANT_ADMIN), TenantRole.TENANT_ADMIN)

    assert result.status == "awaiting_approval", result.error
    assert ran == []
    _, own = await _requests()
    assert own.op_id == _SELFSAME
    assert (await _request_row(own)).payload["wait_reason"] == _NOT_ON_THE_CARD


async def test_a_step_s_own_approval_covers_one_call_and_a_later_call_waits_again(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """An Operator approves the ``caution`` card; the listed step is ``dangerous`` when called.

    The step waits for its own approval: an Operator's approval covers no rise
    to ``dangerous``. An Admin approves that one call, and it runs once. A
    second call of the same step, with the same connector, target and params,
    waits again for its own approval. The step and the child are declared
    reads, so the run has no write step on its list and its card is ``caution``.
    """
    await _register(monkeypatch, session, stub_embedding_service, "caution")
    for op_id in (_STEP["caution"], _CHILD):
        await store_step_row(_CONNECTOR, op_id, "read")
    raised = _step(_STEP["caution"], "dangerous")
    request = await _start([raised, raised])
    assert request.proposed_effect["safety_level"] == "caution"

    first = await _go_on(await _approve(request, TenantRole.OPERATOR), TenantRole.OPERATOR)

    assert first.status == "awaiting_approval", first.error
    assert ran == []
    _, own = await _requests()
    assert (await _request_row(own)).payload["wait_reason"] == (
        f"{WAIT_REASON_PREFIX} (level_above_the_approval)"
    )

    second = await _go_on(await _approve(own, TenantRole.TENANT_ADMIN), TenantRole.TENANT_ADMIN)

    assert second.status == "awaiting_approval", second.error
    assert ran == [_STEP["caution"]]
    *_, again = await _requests()
    assert again.id != own.id
    assert (again.op_id, again.connector_id) == (own.op_id, own.connector_id)
    assert again.params_hash == own.params_hash
    assert (await _request_row(again)).payload["wait_reason"] == _NOT_ON_THE_CARD


async def test_a_listed_step_the_approver_may_approve_goes_ahead_on_every_call(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """The card covers a listed step, not one call of it: both calls run under one approval."""
    await _register(monkeypatch, session, stub_embedding_service, "caution")
    listed = _step(_STEP["caution"], "caution")
    request = await _start([listed, listed])

    result = await _go_on(await _approve(request, TenantRole.OPERATOR), TenantRole.OPERATOR)

    assert result.status == "ok", result.error
    assert ran == [_STEP["caution"], _STEP["caution"], _CHILD]
    assert [r.id for r in await _requests()] == [request.id]


# ---------------------------------------------------------------------------
# What cannot be told does not go ahead
# ---------------------------------------------------------------------------


async def _without_the_approver_role(request: ApprovalRequest) -> None:
    """The decision audit row of *request* records no role of the person who approved."""
    async with get_sessionmaker()() as s, s.begin():
        rows = await s.execute(select(AuditLog).where(AuditLog.path == "approval.decision"))
        (row,) = [
            r for r in rows.scalars() if r.payload.get("approval_request_id") == str(request.id)
        ]
        row.payload = {k: v for k, v in row.payload.items() if k != "approver_role"}


async def _approved_step(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> ApprovalRequest:
    """The run itself runs at once; its undeclared step waits, and an Admin approves it."""
    declare_steps(monkeypatch, _RUN, _CONNECTOR, (_CHILD,))
    await _register_safe_run(session, stub)
    service = h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    first = await dispatch(
        operator=service,
        connector_id=_CONNECTOR,
        op_id=_RUN,
        target=None,
        params={"steps": [_step(_OFF, "dangerous")]},
    )
    assert first.status == "awaiting_approval", first.error
    [own] = await _requests()
    assert own.op_id == _OFF
    return await _approve(own, TenantRole.TENANT_ADMIN)


async def test_a_step_waits_for_its_own_approval_while_the_stored_policy_cannot_be_read(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """A Platform Admin approved the run; its declared caution step waits for its own approval."""
    await _register(monkeypatch, session, stub_embedding_service, "caution")
    request = await _start([_step(_STEP["caution"], "caution")])
    platform_admin = _approver(TenantRole.TENANT_ADMIN).model_copy(update={"platform_admin": True})
    async with get_sessionmaker()() as s:
        await approve_request(s, request.id, operator=platform_admin, params=None)
        await s.commit()
    async with get_sessionmaker()() as s, s.begin():
        s.add(
            TenantPolicy(
                tenant_id=h.TENANT_ID,
                document={"approvals": {"levels": {"dangerous": 42}}},
                set_by_sub="fixture",
            )
        )

    result = await resume_dispatch_after_approval(
        operator=platform_admin, request=await h.request(request.id), params=None
    )

    assert result.status == "awaiting_approval", result
    assert result.op_id == _STEP["caution"]
    assert ran == []


@pytest.mark.parametrize("approved", ["the-run", "a-step-of-the-run"])
async def test_a_decision_with_no_recorded_role_lets_nothing_go_ahead(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    approved: str,
) -> None:
    if approved == "the-run":
        await _register(monkeypatch, session, stub_embedding_service, "caution")
        request = await _start([_step(_STEP["caution"], "caution")])
        request = await _approve(request, TenantRole.TENANT_ADMIN)
    else:
        request = await _approved_step(monkeypatch, session, stub_embedding_service)
    await _without_the_approver_role(request)

    result = await _go_on(request, TenantRole.TENANT_ADMIN)

    assert result.status == "denied", result
    assert "does not record the role of the person who approved it" in result.extras["reason"]
    assert ran == []


async def test_a_card_with_no_level_covers_no_step(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """An Admin approves; the card's levels are gone when the run goes on: nothing runs."""
    await _register(monkeypatch, session, stub_embedding_service, "dangerous")
    request = await _start(
        [_step(_STEP["caution"], "caution"), _step(_STEP["dangerous"], "dangerous")]
    )
    await _approve(request, TenantRole.TENANT_ADMIN)
    effect = dict(request.proposed_effect)
    effect.pop("safety_level")
    effect.pop("registered_level")
    async with get_sessionmaker()() as s, s.begin():
        await s.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == request.id)
            .values(proposed_effect=effect)
        )

    result = await _go_on(await h.request(request.id), TenantRole.TENANT_ADMIN)

    assert result.status == "denied", result
    assert result.extras["reason_code"] == "card_has_no_level"
    assert ran == []


async def test_a_card_lists_only_the_steps_the_operation_declares() -> None:
    """A ``card_steps`` key in the given card is not kept for an operation with no steps."""
    params = {"name": "vm-1"}
    async with get_sessionmaker()() as s:
        request = await create_pending_request(
            s,
            operator=h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE),
            connector_id=_CONNECTOR,
            op_id=_OFF,
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            proposed_effect={"op_id": _OFF, "card_steps": [[_CONNECTOR, _STEP["dangerous"]]]},
        )
        await s.commit()

    assert "card_steps" not in (await h.request(request.id)).proposed_effect


# ---------------------------------------------------------------------------
# A step is judged as the one who asked for the run
# ---------------------------------------------------------------------------


async def test_a_caution_step_not_on_the_card_waits_after_a_console_resume(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """A person resumes a service login's run: the step is judged as the service login."""
    await _register(monkeypatch, session, stub_embedding_service, "caution")
    await h.store_step_rows(_CONNECTOR, (_OFF,), level="caution")
    request = await _start([_step(_STEP["caution"], "caution"), _step(_OFF, "caution")])

    await _off_card_waits(request, _OFF)

    assert ran == [_STEP["caution"]]


async def test_a_caution_step_not_on_the_card_waits_in_the_agent_s_own_wait(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed

    await _register(monkeypatch, session, stub_embedding_service, "caution")
    await h.store_step_rows(_CONNECTOR, (_OFF,), level="caution")
    agent = h.operator(sub="agent-grid-1", principal_kind=PrincipalKind.AGENT)
    await give_known_person(agent)
    steps = [_step(_STEP["caution"], "caution"), _step(_OFF, "caution")]
    first = await dispatch(
        operator=agent, connector_id=_CONNECTOR, op_id=_RUN, target=None, params={"steps": steps}
    )
    assert first.status == "awaiting_approval", first.error
    request = await _approve(
        await h.request(UUID(first.extras["approval_request_id"])), TenantRole.TENANT_ADMIN
    )

    envelope = await _resume_approved_or_already_resumed(
        operator=agent,
        call_arguments={
            "connector_id": _CONNECTOR,
            "op_id": _RUN,
            "params": {"steps": steps},
            "target": None,
        },
        awaiting_envelope={"op_id": _RUN, "extras": {}},
        approval_request_id=request.id,
    )

    assert envelope["status"] == "awaiting_approval", envelope
    _, own = await _requests()
    assert own.op_id == _OFF
    assert (await _request_row(own)).payload["wait_reason"] == _NOT_ON_THE_CARD
    assert ran == [_STEP["caution"]]


# ---------------------------------------------------------------------------
# Who asked, the parent of an approved step, and the level of a step
# ---------------------------------------------------------------------------


async def _approved_step_request(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> ApprovalRequest:
    """The run of a service login runs at once; its step waits on its own; an Admin approves it."""
    declare_steps(monkeypatch, _RUN, _CONNECTOR, (_CHILD,))
    await _register_safe_run(session, stub)
    async with get_sessionmaker()() as s, s.begin():
        await s.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.op_id == _RUN)
            .values(handler_ref=f"{__name__}.approved_step_run")
        )
    service = h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    first = await dispatch(
        operator=service, connector_id=_CONNECTOR, op_id=_RUN, target=None, params={}
    )
    assert first.status == "awaiting_approval", first.error
    [own] = await _requests()
    return await _approve(own, TenantRole.TENANT_ADMIN)


async def test_an_approved_step_with_no_record_of_who_asked_does_not_run(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """The step's request keeps no readable record of who asked: the step is refused."""
    approved = await _approved_step_request(monkeypatch, session, stub_embedding_service)
    effect = {
        key: value
        for key, value in dict(approved.proposed_effect).items()
        if key not in {_preview.REQUESTER_RECORD_KEY, _preview.AGENT_REQUESTER_RECORD_KEY}
    }
    async with get_sessionmaker()() as s, s.begin():
        await s.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == approved.id)
            .values(proposed_effect=effect)
        )
    monkeypatch.setitem(resume_as, "again", True)

    result = await _go_on(await h.request(approved.id), TenantRole.TENANT_ADMIN)

    assert result.status == "denied", result
    assert result.extras["reason_code"] == "requester_record_missing"
    assert ran == []


async def test_an_approved_step_is_checked_as_the_service_login_that_asked(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """An Admin resumes; the step is a safe read outside the service login's read scope."""
    # The step's stored row says ``safe``: the step gate takes the higher of
    # it and the level the handler passes (#7998), so the first run still
    # waits at ``dangerous`` and the resume checks a ``safe`` read.
    await h.store_step_rows(_CONNECTOR, (_OFF,), level="safe")
    approved = await _approved_step_request(monkeypatch, session, stub_embedding_service)
    await ServiceReadScopeService().set(
        h.TENANT_ID,
        _SERVICE,
        "op-admin",
        ServiceReadScopeSet(entries=[ReadScopeEntry(target_id=uuid4())]),
    )
    monkeypatch.setitem(resume_as, "again", True)
    monkeypatch.setitem(resume_as, "level", "safe")

    result = await _go_on(await h.request(approved.id), TenantRole.TENANT_ADMIN)

    assert result.status == "denied", result
    assert READ_SCOPE_DENIED_CODE in result.extras["reason"]
    assert ran == []


_HOST_CONNECTOR = "hostbox-1.x"
_HOST_RUN = "hostbox.run"
_HOST_STEP = "hostbox.step"
_HOST_CHILD = "hostbox.child"

#: The host each run of :func:`host_step_run` reached: ``("parent", fqdn)`` and ``("step", fqdn)``.
hosts: list[tuple[str, Any]] = []


async def host_step_run(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """The parent records its host; its ``dangerous`` step runs on the target ``step_on`` names."""
    hosts.append(("parent", getattr(target, "fqdn", None)))
    step_target = target
    if params.get("step_on"):
        async with get_sessionmaker()() as s:
            step_target = (
                await s.execute(select(TargetORM).where(TargetORM.name == params["step_on"]))
            ).scalar_one()

    if resume_as.get("again") and resume_as.get("step_fqdn"):
        # The step is built again with the same target, operation and params,
        # but another host.
        step_target.fqdn = resume_as["step_fqdn"]

    async def _call() -> dict[str, Any]:
        hosts.append(("step", getattr(step_target, "fqdn", None)))
        return {"ok": True}

    step = await run_governed_subop(
        operator=operator,
        connector_id=_HOST_CONNECTOR,
        op_id=_HOST_STEP,
        safety_level="dangerous",
        requires_approval=False,
        target=step_target,
        params={"name": "vm-a"},
        call=_call,
    )
    return step.stopped if step.stopped is not None else {"done": True}


async def _register_host_run(session: AsyncSession, stub: AsyncMock) -> None:
    """The run on the ``hostbox`` product, and its one declared ``safe`` step.

    The step is a declared read, so the run has no write step on its list.
    """
    register_connector_v2(product="hostbox", version="", impl_id="", cls=h.NoOpVaultConnector)
    await register_typed_operation(
        product="hostbox",
        version="1.x",
        impl_id="hostbox",
        op_id=_HOST_CHILD,
        handler=_child,
        summary="The child call.",
        description="The child call.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="safe",
        effect="read",
        changes_rights=False,
        credential="none",
        embedding_service=stub,
    )
    run = (
        await session.execute(select(EndpointDescriptor).where(EndpointDescriptor.op_id == _RUN))
    ).scalar_one()
    session.add(
        EndpointDescriptor(
            **{
                column.key: getattr(run, column.key)
                for column in EndpointDescriptor.__table__.columns
                if column.key not in {"id", "product", "impl_id", "op_id", "handler_ref"}
            },
            id=uuid4(),
            product="hostbox",
            impl_id="hostbox",
            op_id=_HOST_RUN,
            handler_ref=f"{__name__}.host_step_run",
        )
    )
    await session.commit()


_HOST_DIRECT = "hostbox.direct"
_H = "agent-call.invalid"


async def _host_direct(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    hosts.append(("direct", getattr(target, "name", None), getattr(target, "fqdn", None)))
    return {"ok": True}


async def _direct_call_waits(stub: AsyncMock, call_name: str) -> tuple[Operator, Any, Any]:
    """box-a (alias ``box-alias``) and box-b (alias ``box-a``); a direct call with host H waits.

    Returns the service login, the call, and its waiting answer with its approved request.
    """
    service = await _register_direct(stub)
    call = {
        "connector_id": _HOST_CONNECTOR,
        "op_id": _HOST_DIRECT,
        "params": {},
        "target": {"name": call_name, "fqdn": _H},
    }
    hosts.clear()
    waiting = await call_operation(service, call)
    assert waiting["status"] == "awaiting_approval", waiting
    [own] = await _requests()
    assert (own.proposed_effect or {})["call_target"] == {"fqdn": _H}
    return service, call, (waiting, await _approve(own, TenantRole.TENANT_ADMIN))


async def _register_direct(stub: AsyncMock) -> Operator:
    """The direct operation, box-a and box-b; the service login that calls it."""
    register_connector_v2(product="hostbox", version="", impl_id="", cls=h.NoOpVaultConnector)
    await register_typed_operation(
        product="hostbox",
        version="1.x",
        impl_id="hostbox",
        op_id=_HOST_DIRECT,
        handler=_host_direct,
        summary="A direct call.",
        description="A direct call.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="dangerous",
        requires_approval=True,
        embedding_service=stub,
    )
    for name, alias in (("box-a", "box-alias"), ("box-b", "box-a")):
        await _insert_target(
            tenant_id=h.TENANT_ID,
            name=name,
            aliases=[alias],
            product="hostbox",
            fqdn=f"{name[-1]}-stored.invalid",
        )
    service = h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    return service


@pytest.mark.parametrize(
    ("call_name", "wait_host", "runs"),
    [
        ("box-a", _H, [("direct", "box-a", _H)]),
        ("box-alias", _H, [("direct", "box-a", _H)]),
        ("box-a", None, [("direct", "box-a", _H)]),
        ("box-a", "other-host.invalid", []),
    ],
)
async def test_the_agents_wait_runs_a_direct_call_with_the_recorded_host(
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    call_name: str,
    wait_host: str | None,
    runs: list[tuple[str, str, str]],
) -> None:
    """A real park, approval, wait and run; another host in the wait is refused.

    box-a is a name of one target and an alias of another: the call goes to
    the target with that name, and so does its run.
    """
    from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed

    service, call, (waiting, own) = await _direct_call_waits(stub_embedding_service, call_name)
    target = {"name": call_name, **({"fqdn": wait_host} if wait_host else {})}

    result = await _resume_approved_or_already_resumed(
        operator=service,
        call_arguments={**call, "target": target},
        awaiting_envelope=waiting,
        approval_request_id=own.id,
    )

    assert result["status"] == ("ok" if runs else "denied"), result
    assert hosts == runs


async def test_a_per_call_host_with_a_user_part_is_refused_and_stored_nowhere(
    session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """The value is refused before anything waits; no request, card or audit row holds it.

    The call goes through the ``call_operation`` tool, whose audit row says
    that the host was refused (``target_host``).
    """
    service = await _register_direct(stub_embedding_service)
    value = "@".join((":".join(("someone", "x" * 6)), "box-a.example.test"))
    call = {
        "connector_id": _HOST_CONNECTOR,
        "op_id": _HOST_DIRECT,
        "params": {},
        "target": {"name": "box-a", "fqdn": value},
    }

    tool_answer = await handle_tools_call(service, {"name": "call_operation", "arguments": call})
    answer = json.loads(tool_answer["content"][0]["text"])

    assert answer["extras"]["error_code"] == "target_host_invalid", answer
    assert value not in str(answer)
    assert await _requests() == []
    async with get_sessionmaker()() as s:
        rows = (await s.execute(select(AuditLog))).scalars().all()
    assert all(value not in str(row.payload) for row in rows)
    (tool_row,) = [row for row in rows if row.path == "/mcp/tools/call/call_operation"]
    assert tool_row.payload["target_host"] == "refused"
    assert hosts == []


@pytest.mark.parametrize("resume", ["wait", "console"])
async def test_a_request_with_no_record_of_its_target_is_refused(
    session: AsyncSession, stub_embedding_service: AsyncMock, resume: str
) -> None:
    """A request that records no target and host does not run; the answer asks for a new one."""
    from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed

    service, call, (waiting, own) = await _direct_call_waits(stub_embedding_service, "box-a")
    effect = {k: v for k, v in dict(own.proposed_effect or {}).items() if k != "call_target"}
    async with get_sessionmaker()() as s:
        await s.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == own.id)
            .values(proposed_effect=effect)
        )
        await s.commit()
    own = await h.request(own.id)

    if resume == "wait":
        answer = await _resume_approved_or_already_resumed(
            operator=service,
            call_arguments=call,
            awaiting_envelope=waiting,
            approval_request_id=own.id,
        )
        code, audit_id = answer["extras"]["error_code"], answer["audit_id"]
    else:
        result = await _go_on(own, TenantRole.TENANT_ADMIN)
        code, audit_id = (result.extras or {})["error_code"], result.audit_id

    assert code == "target_not_recorded"
    row = await h.row(UUID(str(audit_id)))
    assert row is not None and row.payload["result_status"] == "target_not_recorded"
    assert hosts == []


async def test_the_console_resume_runs_a_direct_call_with_the_recorded_host(
    session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    own = (await _direct_call_waits(stub_embedding_service, "box-a"))[2][1]

    result = await _go_on(own, TenantRole.TENANT_ADMIN)

    assert result.status == "ok", result
    assert hosts == [("direct", "box-a", _H)]


@pytest.mark.parametrize(
    ("step_on", "step_host"), [(None, "agent-call.invalid"), ("box-b", "b-stored.invalid")]
)
async def test_the_agents_wait_runs_the_approved_step_with_the_host_of_its_own_target(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    step_on: str | None,
    step_host: str,
) -> None:
    """A real park, approval, wait and run: no part of the run is replaced.

    The agent's call names box-a with a per-call host. The parent runs again
    on box-a with that host. A step on box-a runs with that host too; a step
    on box-b runs with box-b's stored host.
    """
    from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed

    declare_steps(monkeypatch, _HOST_RUN, _HOST_CONNECTOR, (_HOST_CHILD,))
    await _register_safe_run(session, stub_embedding_service)
    await _register_host_run(session, stub_embedding_service)
    for name in ("box-a", "box-b"):
        await _insert_target(
            tenant_id=h.TENANT_ID, name=name, product="hostbox", fqdn=f"{name[-1]}-stored.invalid"
        )
    service = h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    call = {
        "connector_id": _HOST_CONNECTOR,
        "op_id": _HOST_RUN,
        "params": {"step_on": step_on} if step_on else {},
        "target": {"name": "box-a", "fqdn": "agent-call.invalid"},
    }
    hosts.clear()
    waiting = await call_operation(service, call)
    assert waiting["status"] == "awaiting_approval", waiting
    [own] = await _requests()
    assert own.op_id == _HOST_STEP
    await _approve(own, TenantRole.TENANT_ADMIN)
    hosts.clear()

    result = await _resume_approved_or_already_resumed(
        operator=service,
        call_arguments=call,
        awaiting_envelope=waiting,
        approval_request_id=own.id,
    )

    assert result["status"] == "ok", result
    assert hosts == [("parent", "agent-call.invalid"), ("step", step_host)]


async def _host_step_waits(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub: AsyncMock,
    *,
    step_on: str | None,
    call_host: str | None,
) -> tuple[Operator, dict[str, Any], Any, ApprovalRequest]:
    """box-a and box-b; a run on box-a whose step waits, approved by an Admin."""
    declare_steps(monkeypatch, _HOST_RUN, _HOST_CONNECTOR, (_HOST_CHILD,))
    await _register_safe_run(session, stub)
    await _register_host_run(session, stub)
    for name in ("box-a", "box-b"):
        await _insert_target(
            tenant_id=h.TENANT_ID, name=name, product="hostbox", fqdn=f"{name[-1]}-stored.invalid"
        )
    service = h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    target: dict[str, Any] = {"name": "box-a", **({"fqdn": call_host} if call_host else {})}
    call = {
        "connector_id": _HOST_CONNECTOR,
        "op_id": _HOST_RUN,
        "params": {"step_on": step_on} if step_on else {},
        "target": target,
    }
    hosts.clear()
    waiting = await call_operation(service, call)
    assert waiting["status"] == "awaiting_approval", waiting
    [own] = await _requests()
    approved = await _approve(own, TenantRole.TENANT_ADMIN)
    hosts.clear()
    return service, call, waiting, approved


async def test_a_step_is_checked_on_its_own_target_and_its_parent_runs_on_its_own(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """The step on box-b: its checks read box-b; its parent runs on box-a with the named host."""
    waits = await _host_step_waits(
        monkeypatch, session, stub_embedding_service, step_on="box-b", call_host=_H
    )
    service, own = waits[0], waits[3]

    targets, refusal = await rehydrate_run_target(service, own)

    assert refusal is None and targets is not None
    assert (targets.own.name, targets.own.fqdn) == ("box-b", "b-stored.invalid")
    assert (targets.run.name, targets.run.fqdn) == ("box-a", _H)


@pytest.mark.parametrize("resume", ["wait", "console"])
async def test_a_changed_stored_host_of_a_parent_that_named_none_stops_the_run(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    resume: str,
) -> None:
    """The call named no host: the stored host of now is compared, and a changed one stops it."""
    from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed

    service, call, waiting, own = await _host_step_waits(
        monkeypatch, session, stub_embedding_service, step_on="box-b", call_host=None
    )
    async with get_sessionmaker()() as s:
        await s.execute(
            update(TargetORM).where(TargetORM.name == "box-a").values(fqdn="moved.invalid")
        )
        await s.commit()

    if resume == "wait":
        answer = await _resume_approved_or_already_resumed(
            operator=service,
            call_arguments=call,
            awaiting_envelope=waiting,
            approval_request_id=own.id,
        )
        code = answer["extras"]["error_code"]
    else:
        result = await _go_on(await h.request(own.id), TenantRole.TENANT_ADMIN)
        code = (result.extras or {})["error_code"]

    assert code == "target_changed_since_approval"
    assert hosts == []


async def test_a_step_built_again_with_another_host_is_not_the_approved_call(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """The same target, operation and params, but another host: the step does not run."""
    from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed

    service, call, waiting, own = await _host_step_waits(
        monkeypatch, session, stub_embedding_service, step_on=None, call_host=_H
    )
    monkeypatch.setitem(resume_as, "again", True)
    monkeypatch.setitem(resume_as, "step_fqdn", "other.invalid")

    result = await _resume_approved_or_already_resumed(
        operator=service, call_arguments=call, awaiting_envelope=waiting, approval_request_id=own.id
    )

    assert result["status"] != "ok", result
    assert [entry for entry in hosts if entry[0] == "step"] == []


async def test_the_parent_of_an_approved_step_does_not_start_without_a_recorded_decision(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """The step's request has no request audit row, so no decision can be found for it."""
    approved = await _approved_step_request(monkeypatch, session, stub_embedding_service)
    async with get_sessionmaker()() as s, s.begin():
        await s.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == approved.id)
            .values(request_audit_id=None)
        )
    parent_started.clear()
    monkeypatch.setitem(resume_as, "again", True)

    result = await _go_on(await h.request(approved.id), TenantRole.TENANT_ADMIN)

    assert result.status == "denied", result
    assert result.extras["reason_code"] == "approver_role_not_recorded"
    assert parent_started == []
    assert ran == []


async def test_the_parent_of_an_approved_step_does_not_start_when_the_policy_refuses_the_approver(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """An Admin approved the step; then a stored policy lets only a Platform Admin approve it."""
    approved = await _approved_step_request(monkeypatch, session, stub_embedding_service)
    stricter = parse_policy_file(
        b"policy: v1\napprovals:\n  levels:\n    dangerous: Platform Admin\n"
    )
    assert stricter.model is not None, stricter.mistakes
    async with get_sessionmaker()() as s, s.begin():
        s.add(
            TenantPolicy(
                tenant_id=h.TENANT_ID, document=document_of(stricter.model), set_by_sub="fixture"
            )
        )
    parent_started.clear()
    monkeypatch.setitem(resume_as, "again", True)

    result = await _go_on(await h.request(approved.id), TenantRole.TENANT_ADMIN)

    assert result.status == "denied", result
    assert result.extras["reason_code"] == "approver_may_not_approve_now"
    assert parent_started == []
    assert ran == []


async def test_the_parent_of_an_approved_step_does_not_start_when_the_decision_has_no_role(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """The decision row of the step's request records no role of the person who approved."""
    approved = await _approved_step_request(monkeypatch, session, stub_embedding_service)
    await _without_the_approver_role(approved)
    parent_started.clear()
    monkeypatch.setitem(resume_as, "again", True)

    result = await _go_on(await h.request(approved.id), TenantRole.TENANT_ADMIN)

    assert result.status == "denied", result
    assert result.extras["reason_code"] == "approver_role_not_recorded"
    assert parent_started == []
    assert ran == []


async def test_a_person_s_self_approval_in_the_console_judges_the_steps_as_the_token_call(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """An Admin asks with a token and approves the same request in the web console.

    The steps are judged as the call that asked (a person's token), not as a
    click in the web console: a ``caution`` step not on the card waits.
    """
    await _register(monkeypatch, session, stub_embedding_service, "caution")
    await h.store_step_rows(_CONNECTOR, (_OFF,), level="caution")
    token_call = h.operator(sub="admin-self-1").model_copy(
        update={
            "tenant_role": TenantRole.TENANT_ADMIN,
            "token_checked": True,
            "self_approver": True,
        }
    )
    steps = [_step(_STEP["caution"], "caution"), _step(_OFF, "caution")]
    first = await dispatch(
        operator=token_call,
        connector_id=_CONNECTOR,
        op_id=_RUN,
        target=None,
        params={"steps": steps},
    )
    assert first.status == "awaiting_approval", first.error
    request = await h.request(UUID(first.extras["approval_request_id"]))
    console = token_call.model_copy(update={"web_session": True, "token_checked": False})
    async with get_sessionmaker()() as s:
        await approve_request(s, request.id, operator=console, params=None)
        await s.commit()

    result = await resume_dispatch_after_approval(
        operator=console, request=await h.request(request.id), params=None
    )

    assert result.status == "awaiting_approval", result.error
    _, own = await _requests()
    assert own.op_id == _OFF
    assert (await _request_row(own)).payload["wait_reason"] == _NOT_ON_THE_CARD
    assert _OFF not in ran


async def test_a_root_shell_step_waits_in_a_hosted_agent_run_with_no_approval(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """A root shell step of a hosted agent run with no approval counts as ``dangerous``.

    A person started the run; no approval is bound. The ``safe`` step with the
    root shell mark is judged as the agent, so it waits for a person.
    """
    monkeypatch.setattr(op_classes, "_ROOT_SHELL", {*op_classes._ROOT_SHELL, _OFF})
    declare_steps(monkeypatch, _RUN, _CONNECTOR, (_CHILD,))
    await _register_safe_run(session, stub_embedding_service)
    person = h.operator(sub="person-hosted-1")
    await give_known_person(person)
    await give_agent_a_known_person(person.tenant_id, "agent-hosted-1")

    with structlog.contextvars.bound_contextvars(**{ACTOR_SUB_KEY: "agent-hosted-1"}):
        result = await dispatch(
            operator=person,
            connector_id=_CONNECTOR,
            op_id=_RUN,
            target=None,
            params={"steps": [_step(_OFF, "safe")]},
        )

    assert result.status == "awaiting_approval", result.error
    assert ran == []


async def test_a_step_with_a_level_name_outside_the_four_does_not_run(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub_embedding_service: AsyncMock
) -> None:
    """A step declared at a level MEHO does not know does not run after an approval.

    In the run after an approval, such a level counts as ``destructive``.
    """
    await _register(monkeypatch, session, stub_embedding_service, "caution")
    request = await _start(
        [_step(_STEP["caution"], "caution"), [_CONNECTOR, _OFF, "severe", {"name": "vm-1"}]]
    )

    result = await _go_on(await _approve(request, TenantRole.TENANT_ADMIN), TenantRole.TENANT_ADMIN)

    assert result.status in ("awaiting_approval", "denied"), result
    assert _OFF not in ran
