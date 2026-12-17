# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A multi-step operation with a write step counts at least as ``dangerous``.

The step gate checks a write step at ``dangerous``, whatever the stored row
of the step says. So the level in force of the operation is at least
``dangerous`` when it declares a write step, and its approval card shows the
level its steps are checked at:

* a service login starts a made-up multi-step operation, registered at
  ``caution`` or ``dangerous``, whose two write steps have stored rows at
  ``caution``. The run waits once, and its card says ``dangerous``. The
  approve table of the policy plan (``tests/policy_plan/plan_tables.yaml``)
  says who may approve a ``dangerous`` request of an agent. An Operator
  approves, and both steps run with no second wait. A Reader's approval is
  refused and nothing runs;
* a multi-step operation whose steps are all declared reads keeps its
  level: at ``caution`` a person in the web console runs it at once, and a
  service login's card says ``caution``;
* a step of a step counts too;
* a credential step does not raise the operation. It waits for its own
  approval on every call and no card covers it, so counting it would make
  the run wait twice. A run whose only step is a credential write runs at
  its own level, and the step waits once. This holds with no stored row
  for the step, and with a stored row at every level. The declared steps
  of a credential step still count.

All names and values are made up.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any, Literal
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from scripts.write_policy_plan_tables import load_plan
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor
from meho_backplane.op_classes import _DECLARED, declare_op_classes
from meho_backplane.operations import dispatch
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.approval_queue import (
    ApprovalGroupForbiddenError,
    UnauthorizedApprovalError,
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.call_level import call_level
from meho_backplane.operations.composite import run_governed_subop
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.operations.write_steps import WRITE_STEP_LEVEL, write_steps
from tests import _composite_wait_audit_helpers as h
from tests import _custom_policy_run_steps_helpers as c
from tests._people_behind_helpers import give_service_a_known_person
from tests._step_lists import declare_steps

_CONNECTOR = h.CONNECTOR_ID
_WRITE_RUN = "vault.composite.wstep_write_run"
_READ_RUN = "vault.composite.wstep_read_run"
_OUTER_RUN = "vault.composite.wstep_outer_run"
_CREDENTIAL_RUN = "vault.composite.wstep_credential_run"
_WRITES = ("vault.wstep.disk_add", "vault.wstep.nic_add")
_READS = ("vault.wstep.disk_list", "vault.wstep.nic_list")
_SECRET_READ = "vault.wstep.key_show"
_SECRET_WRITE = "vault.wstep.key_set"
_SERVICE = "svc-wstep-1"
_ROLES = {
    "Reader": TenantRole.READ_ONLY,
    "Operator": TenantRole.OPERATOR,
    "Admin": TenantRole.TENANT_ADMIN,
}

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
            params={"name": "vm-1"},
            call=_send,
        )
        if step.stopped is not None:
            return step.stopped
    return {"done": True}


async def write_run(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """Two write steps, each checked at the level a connector package passes."""
    return await _run_steps(operator, target, _WRITES, WRITE_STEP_LEVEL)


async def read_run(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """Two read steps."""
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


async def _declare_read(
    stub: AsyncMock, op_id: str, credential: Literal["none", "read"] = "none"
) -> None:
    """A registered read: its stored row declares the effect ``read``."""
    async with get_sessionmaker()() as s, s.begin():
        await _register_read(s, stub, op_id, credential)


async def _register_read(
    s: AsyncSession, stub: AsyncMock, op_id: str, credential: Literal["none", "read"]
) -> None:
    await register_typed_operation(
        session=s,
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=op_id,
        handler=_read,
        summary="A read step.",
        description="A read step of a made-up multi-step operation.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="safe",
        effect="read",
        changes_rights=False,
        credential=credential,
        embedding_service=stub,
    )


async def _register_write_run(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock, registered: str
) -> None:
    """The run at *registered*, with two write steps whose stored rows say ``caution``."""
    declare_steps(monkeypatch, _WRITE_RUN, _CONNECTOR, _WRITES)
    await h.register_child(stub)
    await h.store_step_rows(_CONNECTOR, _WRITES, level="caution")
    await h.register_composite(
        session, _WRITE_RUN, "write_run", safety_level=registered, module=__name__
    )


async def _register_read_run(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock, registered: str
) -> None:
    """The run at *registered*, with two steps that are declared reads."""
    declare_steps(monkeypatch, _READ_RUN, _CONNECTOR, _READS)
    await h.register_child(stub)
    for op_id in _READS:
        await _declare_read(stub, op_id)
    await h.register_composite(
        session, _READ_RUN, "read_run", safety_level=registered, module=__name__
    )


def _service() -> Operator:
    return h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)


def _person(role: TenantRole) -> Operator:
    return h.operator(sub="wstep-person").model_copy(
        update={"tenant_role": role, "web_session": True}
    )


async def _start(op_id: str) -> ApprovalRequest:
    """A service login starts the run; the whole run waits once."""
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    first = await dispatch(
        operator=_service(), connector_id=_CONNECTOR, op_id=op_id, target=None, params={}
    )
    assert first.status == "awaiting_approval", first.error
    return await h.request(UUID(first.extras["approval_request_id"]))


async def _wait_reason(request: ApprovalRequest) -> str:
    assert request.request_audit_id is not None
    found = await h.row(request.request_audit_id)
    assert found is not None
    return str(found.payload["wait_reason"])


async def _requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as s:
        stmt = select(ApprovalRequest).order_by(ApprovalRequest.created_at)
        return list((await s.execute(stmt)).scalars().all())


async def _stored(op_id: str) -> EndpointDescriptor:
    async with get_sessionmaker()() as s:
        row = await s.scalar(select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id))
        assert row is not None
        s.expunge(row)
        return row


def _may_approve(role: str, level: str) -> bool:
    """The approve table of the plan: *role* and an agent's request at *level*."""
    (row,) = [r for r in load_plan()["approve"] if r["role"] == role and r["level"] == level]
    return bool(row["any_agent"] == "yes")


# ---------------------------------------------------------------------------
# A write step: the card says ``dangerous``, and one approval covers the steps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("role", list(_ROLES))
@pytest.mark.parametrize("registered", ["caution", "dangerous"])
async def test_the_card_of_a_run_with_a_write_step_says_dangerous_and_one_approval_covers_it(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub: AsyncMock,
    registered: str,
    role: str,
) -> None:
    await _register_write_run(monkeypatch, session, stub, registered)

    request = await _start(_WRITE_RUN)

    assert request.proposed_effect["safety_level"] == "dangerous"
    assert request.proposed_effect["registered_level"] == registered
    reason = await _wait_reason(request)
    assert "(level in force: dangerous; " in reason
    # The reason is named only when the write step raises the level.
    assert ("declared_write_step" in reason) is (registered == "caution")

    person = _person(_ROLES[role])
    if not _may_approve(role, "dangerous"):
        with pytest.raises((ApprovalGroupForbiddenError, UnauthorizedApprovalError)):
            async with get_sessionmaker()() as s:
                await approve_request(s, request.id, operator=person, params=None)
        assert ran == []
        return
    async with get_sessionmaker()() as s:
        await approve_request(s, request.id, operator=person, params=None)
        await s.commit()
    result = await resume_dispatch_after_approval(
        operator=person, request=await h.request(request.id), params=None
    )

    assert result.status == "ok", result.error
    assert ran == list(_WRITES)
    # No step waited for a second approval.
    assert [r.id for r in await _requests()] == [request.id]


def test_an_operator_may_approve_the_dangerous_card_by_the_plan() -> None:
    """A control: the cells the test above reads."""
    assert _may_approve("Operator", "dangerous") is True
    assert _may_approve("Admin", "dangerous") is True
    assert _may_approve("Reader", "dangerous") is False


async def test_a_person_s_call_of_a_caution_run_with_a_write_step_waits(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    """A person in the web console runs ``caution`` at once; this run is ``dangerous``."""
    await _register_write_run(monkeypatch, session, stub, "caution")

    result = await dispatch(
        operator=_person(TenantRole.OPERATOR),
        connector_id=_CONNECTOR,
        op_id=_WRITE_RUN,
        target=None,
        params={},
    )

    assert result.status == "awaiting_approval", result.error
    assert ran == []
    [request] = await _requests()
    assert request.op_id == _WRITE_RUN
    assert request.proposed_effect["safety_level"] == "dangerous"


@pytest.mark.parametrize("machine", [True, False])
async def test_the_level_code_names_the_write_step_rule(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock, machine: bool
) -> None:
    await _register_write_run(monkeypatch, session, stub, "caution")

    level = await call_level(h.TENANT_ID, await _stored(_WRITE_RUN), None, machine=machine)

    assert (level.level, level.always_waits) == ("dangerous", False)
    assert level.reasons == ("code_level", f"highest_step:{_WRITES[0]}", "declared_write_step")


async def test_a_write_step_never_lowers_a_destructive_run(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_write_run(monkeypatch, session, stub, "destructive")

    level = await call_level(h.TENANT_ID, await _stored(_WRITE_RUN), None)

    assert level.level == "destructive"
    assert "declared_write_step" not in level.reasons


# ---------------------------------------------------------------------------
# Only read steps: the operation keeps its level
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("registered", ["safe", "caution", "dangerous"])
async def test_a_run_with_only_read_steps_keeps_its_level(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock, registered: str
) -> None:
    await _register_read_run(monkeypatch, session, stub, registered)
    assert await write_steps(h.TENANT_ID, _READ_RUN) == []

    level = await call_level(h.TENANT_ID, await _stored(_READ_RUN), None)

    assert level.level == registered
    assert level.reasons == ("code_level",)


async def test_a_person_runs_a_caution_run_with_only_read_steps_at_once(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_read_run(monkeypatch, session, stub, "caution")

    result = await dispatch(
        operator=_person(TenantRole.OPERATOR),
        connector_id=_CONNECTOR,
        op_id=_READ_RUN,
        target=None,
        params={},
    )

    assert result.status == "ok", result.error
    assert ran == list(_READS)
    assert await _requests() == []


async def test_the_card_of_a_caution_run_with_only_read_steps_says_caution(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    await _register_read_run(monkeypatch, session, stub, "caution")

    request = await _start(_READ_RUN)

    assert request.proposed_effect["safety_level"] == "caution"
    assert "declared_write_step" not in await _wait_reason(request)


# ---------------------------------------------------------------------------
# A step of a step, and a credential step
# ---------------------------------------------------------------------------


async def test_a_write_step_of_a_step_counts(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    """The outer run declares the read run as its one step."""
    await _register_read_run(monkeypatch, session, stub, "safe")
    await h.register_composite(
        session, _OUTER_RUN, "read_run", safety_level="safe", module=__name__
    )
    declare_steps(monkeypatch, _OUTER_RUN, _CONNECTOR, (_READ_RUN,))
    outer = await _stored(_OUTER_RUN)
    # The read run declares no effect of its own, so it counts as a write step.
    assert await write_steps(h.TENANT_ID, _OUTER_RUN) == [_READ_RUN]
    assert (await call_level(h.TENANT_ID, outer, None)).level == "dangerous"

    # As a declared read with only read steps, it raises nothing.
    async with get_sessionmaker()() as s, s.begin():
        read_run = await s.scalar(
            select(EndpointDescriptor).where(EndpointDescriptor.op_id == _READ_RUN)
        )
        assert read_run is not None
        read_run.effect, read_run.changes_rights, read_run.credential = "read", False, "none"
    assert await write_steps(h.TENANT_ID, _OUTER_RUN) == []
    assert (await call_level(h.TENANT_ID, outer, None)).level == "safe"

    # A write step of the read run counts for the outer run too.
    declare_steps(monkeypatch, _READ_RUN, _CONNECTOR, (*_READS, _WRITES[0]))
    await h.store_step_rows(_CONNECTOR, _WRITES[:1], level="caution")
    assert await write_steps(h.TENANT_ID, _OUTER_RUN) == [_WRITES[0]]
    level = await call_level(h.TENANT_ID, outer, None)
    assert level.level == "dangerous"
    assert level.reasons[-1] == "declared_write_step"


async def test_a_credential_step_does_not_raise_the_operation(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    """No card covers a credential step, so the card's level does not count it.

    A credential write is a write step for the step check of the preview.
    It waits for its own approval on every call, so it does not raise the
    operation: the run would wait twice, for the card and for the step.
    """
    declare_op_classes(credential_read=[_SECRET_READ], credential_write=[_SECRET_WRITE])
    await h.register_child(stub)
    await _declare_read(stub, _SECRET_READ, credential="read")
    await h.store_step_rows(_CONNECTOR, (_SECRET_WRITE,), level="safe")
    await h.register_composite(
        session, _CREDENTIAL_RUN, "read_run", safety_level="safe", module=__name__
    )
    run = await _stored(_CREDENTIAL_RUN)

    for step, listed in ((_SECRET_READ, []), (_SECRET_WRITE, [_SECRET_WRITE])):
        declare_steps(monkeypatch, _CREDENTIAL_RUN, _CONNECTOR, (step,))
        assert await write_steps(h.TENANT_ID, _CREDENTIAL_RUN) == listed
        level = await call_level(h.TENANT_ID, run, None)
        assert level.level == "safe", step
        assert "declared_write_step" not in level.reasons

    # With a plain write step next to it, the operation is ``dangerous``.
    declare_steps(monkeypatch, _CREDENTIAL_RUN, _CONNECTOR, (_SECRET_WRITE, _WRITES[0]))
    await h.store_step_rows(_CONNECTOR, _WRITES[:1], level="caution")
    both = await call_level(h.TENANT_ID, run, None)
    assert both.level == "dangerous"
    assert both.reasons[-1] == "declared_write_step"


async def credential_run(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """One step that writes a credential."""
    return await _run_steps(operator, target, (_SECRET_WRITE,), WRITE_STEP_LEVEL)


@pytest.mark.parametrize("stored_level", ["caution", "dangerous", None])
async def test_a_run_with_only_a_credential_write_step_waits_once_for_that_step(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub: AsyncMock,
    stored_level: str | None,
) -> None:
    """A person runs the ``caution`` run at once; its credential step waits once, then runs.

    The same for a step stored at ``dangerous``, and with no stored row for
    the step: a step that waits for its own approval does not count.
    """
    declare_op_classes(credential_write=[_SECRET_WRITE])
    declare_steps(monkeypatch, _CREDENTIAL_RUN, _CONNECTOR, (_SECRET_WRITE,))
    await h.register_child(stub)
    if stored_level is not None:
        await h.store_step_rows(_CONNECTOR, (_SECRET_WRITE,), level=stored_level)
    await h.register_composite(
        session, _CREDENTIAL_RUN, "credential_run", safety_level="caution", module=__name__
    )
    level = await call_level(h.TENANT_ID, await _stored(_CREDENTIAL_RUN), None, machine=False)
    assert (level.level, level.reasons) == ("caution", ("code_level",))
    person = _person(TenantRole.TENANT_ADMIN)

    first = await dispatch(
        operator=person, connector_id=_CONNECTOR, op_id=_CREDENTIAL_RUN, target=None, params={}
    )

    # The run itself did not wait: only the step keeps its own approval.
    assert first.status == "awaiting_approval", first.error
    assert ran == []
    [own] = await _requests()
    assert own.op_id == _SECRET_WRITE
    assert own.proposed_effect["safety_level"] == "dangerous"

    async with get_sessionmaker()() as s:
        await approve_request(s, own.id, operator=person, params=None)
        await s.commit()
    after_step = await resume_dispatch_after_approval(
        operator=person, request=await h.request(own.id), params=None
    )

    # It ran once, and nothing waited a second time.
    assert after_step.status == "ok", after_step.error
    assert ran == [_SECRET_WRITE]
    assert [r.id for r in await _requests()] == [own.id]


async def test_the_declared_steps_of_a_stored_credential_step_still_count(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock
) -> None:
    """The credential step is stored at ``dangerous`` and lists a plain write step."""
    declare_op_classes(credential_write=[_SECRET_WRITE])
    declare_steps(monkeypatch, _CREDENTIAL_RUN, _CONNECTOR, (_SECRET_WRITE,))
    await h.register_child(stub)
    await h.store_step_rows(_CONNECTOR, (_SECRET_WRITE,), level="dangerous")
    await h.register_composite(
        session, _CREDENTIAL_RUN, "credential_run", safety_level="caution", module=__name__
    )
    run = await _stored(_CREDENTIAL_RUN)
    # The credential step alone does not count, at the level of its stored row either.
    alone = await call_level(h.TENANT_ID, run, None)
    assert (alone.level, alone.reasons) == ("caution", ("code_level",))

    declare_steps(monkeypatch, _SECRET_WRITE, _CONNECTOR, _WRITES[:1])
    await h.store_step_rows(_CONNECTOR, _WRITES[:1], level="caution")

    with_a_child = await call_level(h.TENANT_ID, run, None)

    assert with_a_child.level == "dangerous"
    assert with_a_child.reasons == (
        "code_level",
        f"highest_step:{_WRITES[0]}",
        "declared_write_step",
    )


@pytest.mark.parametrize("caller", ["service", "person"])
async def test_the_preview_of_a_run_with_a_write_step_names_the_level_of_the_card(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, stub: AsyncMock, caller: str
) -> None:
    await _register_write_run(monkeypatch, session, stub, "caution")
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    who = _service() if caller == "service" else _person(TenantRole.OPERATOR)

    preview = await preview_dispatch(
        operator=who, connector_id=_CONNECTOR, op_id=_WRITE_RUN, target=None, params={}
    )

    assert preview["policy_verdict"] == "needs-approval"
    assert preview["policy_reason"] == (
        "a person approves this call (level in force: dangerous; code_level, "
        f"highest_step:{_WRITES[0]}, declared_write_step; rule model:waits_for_person)"
    )
    # ``safety_level`` is the level in force, as on the card, and
    # ``registered_level`` the level the operation was registered with (#8077).
    # ``meho operation preview`` prints "Risk level: dangerous (registered at
    # caution)." (``TestPolicyLine`` in the CLI).
    assert (preview["safety_level"], preview["registered_level"]) == ("dangerous", "caution")
