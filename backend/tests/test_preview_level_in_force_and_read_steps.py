# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The preview gives the level and the step answers that the call gives.

* **The level in force (#8077).** A multi-step operation registered at
  ``caution`` with a write step is decided at ``dangerous``. The preview
  answer holds that level in ``safety_level`` and the row's own level in
  ``registered_level``, as the approval card does. One test for each answer:
  runs at once (a service login with standing grants), waits (a person), and
  refused (an agent with a ``deny`` grant).
* **A read step that an agent grant makes wait (#8027).** For an agent's
  call the preview checks the declared read steps too, each at its own
  level. A grant that asks approval for one read step makes the preview say
  "waits" and name the step, and the real call waits too. A grant that runs
  the read step, or no rule for it, keeps "runs at once". A typed read step
  and a ``GET:`` step count the same. A read declared by another version of
  the connector is no read for this call.
* **A read step that an agent grant refuses (#8027).** A ``deny`` grant on
  a read step, or no grant that covers it, makes the preview say ``deny``,
  as the real call is refused.
* **The step's own row (#7998).** The step preview and the live step gate
  both take the level of a step from the step's own stored row, next to
  the level a handler passes: a ``destructive`` row is checked at
  ``destructive``. A step with no stored row counts at least
  ``dangerous``, and an override row on the step counts in both.
* **A second tenant.** Grants and stored rows of another tenant change no
  answer.

All names and values are made up.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentPermission,
    EndpointDescriptor,
    OperationPolicyOverride,
    PermissionVerdict,
    ServicePrincipalGrant,
)
from meho_backplane.op_classes import _DECLARED
from meho_backplane.operations import dispatch
from meho_backplane.operations._preview_steps import preview_step_verdict
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.composite import run_governed_subop
from meho_backplane.operations.step_level import step_check
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.operations.write_steps import (
    WRITE_STEP_LEVEL,
    WriteStep,
    declared_read_steps,
    declared_write_steps,
)
from meho_backplane.policy.stamp import take_rule
from tests import _composite_wait_audit_helpers as h
from tests import _custom_policy_run_steps_helpers as c
from tests._declared_rows import store_step_row
from tests._grant_rows import seed_grant_row
from tests._people_behind_helpers import give_service_a_known_person
from tests._step_lists import declare_steps

_CONNECTOR = h.CONNECTOR_ID
_OTHER_CONNECTOR = "vault-2.x"
_OTHER_TENANT = UUID("00000000-0000-0000-0000-0000000080b7")
_WRITE_RUN = "vault.composite.lvl_write_run"
_READ_RUN = "vault.composite.lvl_read_run"
_WRITE = "vault.lvl.disk_add"
_TYPED_READ = "vault.lvl.disk_list"
_GET_READ = "GET:/v1/lvl/disks"
_READS = (_TYPED_READ, _GET_READ)
_SERVICE = "svc-lvl-1"
_AGENT = "agent:lvl-runner"

#: Every step that ran, in order.
ran: list[str] = []


async def _run_steps(operator: Operator, target: Any, steps: tuple[str, ...], level: str) -> Any:
    for op_id in steps:

        async def _send(op_id: str = op_id) -> dict[str, Any]:
            ran.append(op_id)
            return {"ok": True}

        step = await run_governed_subop(
            operator=operator,
            connector_id=_CONNECTOR,
            op_id=op_id,
            safety_level=level,
            requires_approval=False,
            target=target,
            params={"name": "disk-1"},
            call=_send,
        )
        if step.stopped is not None:
            return step.stopped
    return {"done": True}


async def write_run(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """One write step, checked at the level a connector package passes."""
    return await _run_steps(operator, target, (_WRITE,), WRITE_STEP_LEVEL)


async def read_run(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """Two read steps, each checked at its own level."""
    return await _run_steps(operator, target, _READS, "safe")


async def _read(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"items": []}


@pytest.fixture(autouse=True)
def _state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    ran.clear()
    declared = dict(_DECLARED)
    yield from c.reset(monkeypatch)
    _DECLARED.clear()
    _DECLARED.update(declared)
    ran.clear()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as s:
        yield s


@pytest.fixture
def stub() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = h.EMBEDDING
    service.encode.return_value = [h.EMBEDDING]
    service.dimension = 384
    return service


async def _register_write_run(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock, step_level: str
) -> None:
    """The run at ``caution``, with one write step whose stored row is at *step_level*."""
    declare_steps(monkeypatch, _WRITE_RUN, _CONNECTOR, (_WRITE,))
    await h.register_child(stub)
    await h.store_step_rows(_CONNECTOR, (_WRITE,), level=step_level)
    await h.register_composite(
        session, _WRITE_RUN, "write_run", safety_level="caution", module=__name__
    )


async def _register_read_run(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    """The run at ``safe``, with a typed read step and a ``GET:`` step, both declared reads."""
    declare_steps(monkeypatch, _READ_RUN, _CONNECTOR, _READS)
    await h.register_child(stub)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=_TYPED_READ,
        handler=_read,
        summary="A read step.",
        description="A read step of a made-up multi-step operation.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="safe",
        effect="read",
        changes_rights=False,
        credential="none",
        embedding_service=stub,
    )
    await h.store_step_rows(_CONNECTOR, (_GET_READ,), level="safe")
    await store_step_row(_CONNECTOR, _GET_READ, "read")
    await h.register_composite(session, _READ_RUN, "read_run", safety_level="safe", module=__name__)


def _service() -> Operator:
    return h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)


def _person() -> Operator:
    return h.operator(sub="lvl-person").model_copy(
        update={"tenant_role": TenantRole.OPERATOR, "web_session": True}
    )


def _agent(tenant_id: UUID = h.TENANT_ID) -> Operator:
    return Operator(
        sub=str(uuid4()),
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
        client_id=_AGENT,
    )


async def _agent_grant(
    op_pattern: str, verdict: PermissionVerdict, tenant_id: UUID = h.TENANT_ID
) -> None:
    async with get_sessionmaker()() as s, s.begin():
        s.add(
            AgentPermission(
                tenant_id=tenant_id,
                principal_sub=_AGENT,
                op_pattern=op_pattern,
                verdict=verdict.value,
                target_scope="*",
                created_by_sub="test-admin",
            )
        )


async def _service_grant(op_id: str) -> None:
    await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=h.TENANT_ID,
        principal_sub=_SERVICE,
        op_id=op_id,
        connector_id=_CONNECTOR,
    )


async def _preview(operator: Operator, op_id: str) -> dict[str, Any]:
    return await preview_dispatch(
        operator=operator, connector_id=_CONNECTOR, op_id=op_id, target=None, params={}
    )


async def _call(operator: Operator, op_id: str) -> Any:
    return await dispatch(
        operator=operator, connector_id=_CONNECTOR, op_id=op_id, target=None, params={}
    )


# ---------------------------------------------------------------------------
# #8077: the preview carries the level in force for every answer
# ---------------------------------------------------------------------------


async def test_a_call_that_runs_at_once_shows_the_level_in_force(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_write_run(monkeypatch, session, stub, "caution")
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    for op_id in (_WRITE_RUN, _WRITE):
        await _service_grant(op_id)

    preview = await _preview(_service(), _WRITE_RUN)

    assert preview["policy_verdict"] == "auto-execute", preview["policy_reason"]
    assert (preview["safety_level"], preview["registered_level"]) == ("dangerous", "caution")
    # The call gives the same answer: it runs, with no approval request.
    result = await _call(_service(), _WRITE_RUN)
    assert result.status == "ok", result.error
    assert ran == [_WRITE]


async def test_a_call_that_waits_shows_the_level_of_its_card(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_write_run(monkeypatch, session, stub, "caution")

    preview = await _preview(_person(), _WRITE_RUN)

    assert preview["policy_verdict"] == "needs-approval"
    assert (preview["safety_level"], preview["registered_level"]) == ("dangerous", "caution")
    result = await _call(_person(), _WRITE_RUN)
    assert result.status == "awaiting_approval", result.error
    request = await h.request(UUID(result.extras["approval_request_id"]))
    effect = request.proposed_effect
    assert (effect["safety_level"], effect["registered_level"]) == ("dangerous", "caution")


async def test_a_refused_call_shows_the_level_in_force(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_write_run(monkeypatch, session, stub, "caution")
    await _agent_grant(_WRITE_RUN, PermissionVerdict.DENY)

    preview = await _preview(_agent(), _WRITE_RUN)

    assert preview["policy_verdict"] == "deny"
    assert (preview["safety_level"], preview["registered_level"]) == ("dangerous", "caution")
    result = await _call(_agent(), _WRITE_RUN)
    assert result.status == "denied"
    assert ran == []


async def test_a_call_at_its_registered_level_shows_the_same_level_twice(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_read_run(monkeypatch, session, stub)

    preview = await _preview(_person(), _READ_RUN)

    assert preview["policy_verdict"] == "auto-execute"
    assert (preview["safety_level"], preview["registered_level"]) == ("safe", "safe")


# ---------------------------------------------------------------------------
# #8027: a read step that an agent grant makes wait
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("read_step", _READS, ids=["typed-read", "get-step"])
async def test_an_agent_grant_that_asks_approval_for_a_read_step_makes_the_preview_wait(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock, read_step: str
) -> None:
    await _register_read_run(monkeypatch, session, stub)
    await _agent_grant("vault.*", PermissionVerdict.AUTO_EXECUTE)
    await _agent_grant("GET:*", PermissionVerdict.AUTO_EXECUTE)
    await _agent_grant(read_step, PermissionVerdict.NEEDS_APPROVAL)

    preview = await _preview(_agent(), _READ_RUN)

    assert preview["policy_verdict"] == "needs-approval", preview["policy_reason"]
    assert read_step in preview["policy_reason"]
    [other] = [step for step in _READS if step != read_step]
    assert other not in preview["policy_reason"]
    # The read step is checked at its own level, not at the level of a write step.
    assert preview["safety_level"] == "safe"
    # The real call waits at that step too.
    result = await _call(_agent(), _READ_RUN)
    assert result.status == "awaiting_approval", result.error
    assert read_step not in ran


@pytest.mark.parametrize("by_name", [False, True], ids=["wildcard-grant", "step-grant"])
async def test_a_read_step_that_the_agent_may_run_keeps_runs_at_once(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock, by_name: bool
) -> None:
    await _register_read_run(monkeypatch, session, stub)
    if by_name:
        for op_id in (_READ_RUN, *_READS):
            await _agent_grant(op_id, PermissionVerdict.AUTO_EXECUTE)
    else:
        await _agent_grant("vault.*", PermissionVerdict.AUTO_EXECUTE)
        await _agent_grant("GET:*", PermissionVerdict.AUTO_EXECUTE)

    preview = await _preview(_agent(), _READ_RUN)

    assert preview["policy_verdict"] == "auto-execute", preview["policy_reason"]
    # The real call runs every read step too.
    result = await _call(_agent(), _READ_RUN)
    assert result.status == "ok", result.error
    assert ran == list(_READS)


@pytest.mark.parametrize("read_step", _READS, ids=["typed-read", "get-step"])
async def test_a_read_step_an_agent_grant_denies_previews_as_deny(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock, read_step: str
) -> None:
    await _register_read_run(monkeypatch, session, stub)
    await _agent_grant("vault.*", PermissionVerdict.AUTO_EXECUTE)
    await _agent_grant("GET:*", PermissionVerdict.AUTO_EXECUTE)
    await _agent_grant(read_step, PermissionVerdict.DENY)

    preview = await _preview(_agent(), _READ_RUN)

    assert preview["policy_verdict"] == "deny", preview["policy_reason"]
    assert read_step in preview["policy_reason"]
    # The real call is refused at that step too: the step never runs.
    result = await _call(_agent(), _READ_RUN)
    assert result.status == "denied", result.error
    assert read_step not in ran


async def test_a_read_step_no_grant_covers_previews_as_deny(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    """A grant on the operation alone does not cover its read steps."""
    await _register_read_run(monkeypatch, session, stub)
    await _agent_grant(_READ_RUN, PermissionVerdict.AUTO_EXECUTE)

    preview = await _preview(_agent(), _READ_RUN)

    assert preview["policy_verdict"] == "deny", preview["policy_reason"]
    assert _TYPED_READ in preview["policy_reason"]
    result = await _call(_agent(), _READ_RUN)
    assert result.status == "denied", result.error
    assert ran == []


async def test_a_read_step_is_checked_only_for_an_agent(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    """A person's preview of a run with only read steps asks no step check."""
    await _register_read_run(monkeypatch, session, stub)

    assert (
        await preview_step_verdict(
            operator=_person(), op_id=_READ_RUN, connector_id=_CONNECTOR, target=None
        )
        is None
    )


async def test_the_grant_of_another_tenant_does_not_make_the_read_step_wait(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_read_run(monkeypatch, session, stub)
    await _agent_grant("vault.*", PermissionVerdict.AUTO_EXECUTE)
    await _agent_grant("GET:*", PermissionVerdict.AUTO_EXECUTE)
    await _agent_grant(_TYPED_READ, PermissionVerdict.NEEDS_APPROVAL, tenant_id=_OTHER_TENANT)

    preview = await _preview(_agent(), _READ_RUN)

    assert preview["policy_verdict"] == "auto-execute", preview["policy_reason"]


async def test_a_read_declared_by_another_version_is_no_read_for_this_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    declare_steps(monkeypatch, _READ_RUN, _CONNECTOR, (_GET_READ,))
    await store_step_row(_CONNECTOR, _GET_READ, "read")

    step = WriteStep(_CONNECTOR, _GET_READ)
    tenant = h.TENANT_ID
    assert await declared_read_steps(tenant, _READ_RUN, _CONNECTOR) == [step]
    assert await declared_write_steps(tenant, _READ_RUN, _CONNECTOR) == []
    # The other version declares no read: for a call on it the step is a write.
    assert await declared_read_steps(tenant, _READ_RUN, _OTHER_CONNECTOR) == []
    assert await declared_write_steps(tenant, _READ_RUN, _OTHER_CONNECTOR) == [step]


async def test_a_read_step_is_a_write_for_a_tenant_whose_own_row_declares_no_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The second tenant's own row of the step declares no effect: the step is a write for it."""
    declare_steps(monkeypatch, _READ_RUN, _CONNECTOR, (_GET_READ,))
    await store_step_row(_CONNECTOR, _GET_READ, "read")
    await store_step_row(_CONNECTOR, _GET_READ, None, tenant_id=_OTHER_TENANT)

    step = WriteStep(_CONNECTOR, _GET_READ)
    assert await declared_read_steps(h.TENANT_ID, _READ_RUN, _CONNECTOR) == [step]
    assert await declared_read_steps(_OTHER_TENANT, _READ_RUN, _CONNECTOR) == []
    assert await declared_write_steps(_OTHER_TENANT, _READ_RUN, _CONNECTOR) == [step]


# ---------------------------------------------------------------------------
# #7998: the step preview reads the level of a step from its own row
# ---------------------------------------------------------------------------


async def test_the_step_preview_checks_a_step_at_its_own_stored_level(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_write_run(monkeypatch, session, stub, "destructive")
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    for op_id in (_WRITE_RUN, _WRITE):
        await _service_grant(op_id)

    waiting = await preview_step_verdict(
        operator=_service(), op_id=_WRITE_RUN, connector_id=_CONNECTOR, target=None
    )

    # The handler passes ``dangerous``; the row of the step says ``destructive``,
    # and no grant covers a ``destructive`` call.
    assert waiting is not None
    assert waiting[0] is PermissionVerdict.NEEDS_APPROVAL
    assert _WRITE in waiting[1]
    rule = take_rule()
    assert rule is not None
    assert rule.level == "destructive"


async def test_a_step_row_of_another_tenant_does_not_raise_the_step(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_write_run(monkeypatch, session, stub, "caution")
    async with get_sessionmaker()() as s, s.begin():
        s.add(
            EndpointDescriptor(
                tenant_id=_OTHER_TENANT,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id=_WRITE,
                source_kind="typed",
                summary="Made-up step of another tenant.",
                description="Changes something.",
                parameter_schema={"type": "object"},
                safety_level="destructive",
                requires_approval=True,
            )
        )
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    for op_id in (_WRITE_RUN, _WRITE):
        await _service_grant(op_id)

    preview = await _preview(_service(), _WRITE_RUN)

    assert preview["policy_verdict"] == "auto-execute", preview["policy_reason"]
    assert preview["safety_level"] == "dangerous"
    # The live step gate reads only this tenant's row too: the step runs.
    result = await _call(_service(), _WRITE_RUN)
    assert result.status == "ok", result.error
    assert ran == [_WRITE]


# ---------------------------------------------------------------------------
# #7998: the live step gate reads the step's own row next to the handler
# ---------------------------------------------------------------------------


async def test_the_live_step_gate_checks_a_step_at_its_own_stored_level(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    """The handler passes ``dangerous``; the step's row says ``destructive``.

    The preview says "waits", and the step gate makes the step wait too:
    it never runs at the lower level the handler passes.
    """
    await _register_write_run(monkeypatch, session, stub, "destructive")
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    for op_id in (_WRITE_RUN, _WRITE):
        await _service_grant(op_id)

    preview = await _preview(_service(), _WRITE_RUN)
    result = await _call(_service(), _WRITE_RUN)

    assert preview["policy_verdict"] == "needs-approval", preview["policy_reason"]
    assert result.status == "awaiting_approval", result.error
    assert ran == []
    request = await h.request(UUID(result.extras["approval_request_id"]))
    assert request.proposed_effect["safety_level"] == "destructive"


async def test_an_override_that_raises_a_step_counts_in_the_preview_and_the_step_gate(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_write_run(monkeypatch, session, stub, "caution")
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    for op_id in (_WRITE_RUN, _WRITE):
        await _service_grant(op_id)
    async with get_sessionmaker()() as s, s.begin():
        s.add(
            OperationPolicyOverride(
                tenant_id=h.TENANT_ID,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id=_WRITE,
                safety_level="destructive",
                set_by_sub="test-admin",
            )
        )

    preview = await _preview(_service(), _WRITE_RUN)
    result = await _call(_service(), _WRITE_RUN)

    assert preview["policy_verdict"] == "needs-approval", preview["policy_reason"]
    assert result.status == "awaiting_approval", result.error
    assert ran == []


async def test_the_step_gate_counts_a_step_with_no_stored_row_at_least_dangerous() -> None:
    """A handler that passes ``safe`` for a step MEHO has no row for gets no lower check."""
    check = await step_check(
        h.TENANT_ID,
        _CONNECTOR,
        "vault.lvl.never_stored",
        None,
        machine=True,
        declared=("safe", False),
    )

    assert check.stored is False
    assert check.row.safety_level == WRITE_STEP_LEVEL
    assert check.level in ("dangerous", "destructive")


async def test_the_step_gate_counts_a_level_it_does_not_know_as_destructive() -> None:
    check = await step_check(
        h.TENANT_ID,
        _CONNECTOR,
        "vault.lvl.never_stored",
        None,
        machine=True,
        declared=("not-a-level", False),
    )

    assert check.row.safety_level == "destructive"


async def test_the_step_gate_keeps_the_approval_flag_of_the_stored_row(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_write_run(monkeypatch, session, stub, "caution")
    async with get_sessionmaker()() as s, s.begin():
        row = await s.scalar(
            select(EndpointDescriptor).where(
                EndpointDescriptor.op_id == _WRITE, EndpointDescriptor.tenant_id.is_(None)
            )
        )
        assert row is not None
        row.requires_approval = True

    check = await step_check(
        h.TENANT_ID, _CONNECTOR, _WRITE, None, machine=True, declared=("dangerous", False)
    )

    assert check.row.requires_approval is True
    assert check.row.safety_level == "dangerous"
