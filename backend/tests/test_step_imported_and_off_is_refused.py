# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step whose imported operation is off refuses the whole multi-step call.

An imported row (``source_kind='ingested'``) is off after the import until a
person switches it on, and a person can switch it off again. The row does not
tell the two apart, so both refuse with the one reason that is true of both:
"this operation is imported and not switched on". Nothing is sent and no
approval request is made. A switched-on imported step runs as before. A
built-in row that the tenant turned off with its own setting keeps its own
reason, and ``meho policy explain`` names the step.

The tests import a small spec through the real import entry point, drive
``dispatch`` and the real resume after an approval, and switch a row off
through the review service, as a person does.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import select, update

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor
from meho_backplane.operations import DispatchChild, dispatch, register_composite_operation
from meho_backplane.operations._lookup import IMPORTED_NOT_SWITCHED_ON, TURNED_OFF
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.governed_subops import register_governed_subops
from meho_backplane.operations.ingest import parse_openapi, register_ingested_operations
from meho_backplane.operations.ingest.service import ReviewService
from meho_backplane.policy.explain import CallQuestion, explain_call

from .test_step_operation_not_available_is_not_sent import (
    _CONNECTOR,
    _SENT,
    _approval_requests,
    _caller,
    _embedding,
    _env,
    _facts,
    _refusal,
    _send_step,
    _turn,
    stored,
)

__all__ = ["_env", "stored"]

_LIST = "GET:/things"
_DELETE = "DELETE:/things/{id}"
_LOOK = "offstep.multi.look_things"
_REMOVE = "offstep.multi.remove_thing"

_SPEC = """
openapi: 3.0.3
info: {title: offstep, version: "1.0"}
paths:
  /things:
    get:
      operationId: listThings
      summary: List the things.
      responses: {"200": {description: ok}}
  /things/{id}:
    delete:
      operationId: deleteThing
      summary: Delete one thing.
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses: {"204": {description: gone}}
"""


async def look_things(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the imported read step."""
    del dispatch_child
    return await _send_step(operator, target, _LIST, "safe")


async def remove_thing(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the imported delete step."""
    del dispatch_child
    return await _send_step(operator, target, _DELETE, "dangerous")


async def _multi(op_id: str, handler: Any, step: str, level: str, effect: str) -> None:
    await register_composite_operation(
        product="offstep",
        version="1.x",
        impl_id="offstep",
        op_id=op_id,
        handler=handler,
        summary="Made-up multi-step operation.",
        description="Made-up multi-step operation.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level=level,
        requires_approval=False,
        embedding_service=_embedding(),
        **_facts(effect),
    )
    register_governed_subops(composite_op_id=op_id, connector_id=_CONNECTOR, sub_op_ids=(step,))


@pytest.fixture
async def imported(stored: None) -> None:
    """The spec is imported for the whole install and nobody reviewed it."""
    del stored
    await register_ingested_operations(
        product="offstep",
        version="1.x",
        impl_id="offstep",
        spec_source="offstep.yaml",
        operations=parse_openapi(
            "https://specs.example.test/offstep.yaml", spec_source="offstep.yaml", content=_SPEC
        ),
        embedding_service=_embedding(),
        register_shim=False,
    )
    await _multi(_LOOK, look_things, _LIST, "safe", "read")
    await _multi(_REMOVE, remove_thing, _DELETE, "dangerous", "change")


async def _switch_on(op_id: str) -> None:
    async with get_sessionmaker()() as session:
        await session.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.source_kind == "ingested", EndpointDescriptor.op_id == op_id)
            .values(is_enabled=True)
        )
        await session.commit()


async def _person_switches_off(op_id: str) -> None:
    """A Platform Admin switches the imported operation off in the connector review."""
    person = Operator(
        sub="review-person",
        raw_jwt="<test-raw-jwt>",
        tenant_id=_caller("admin").tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        platform_admin=True,
    )
    await ReviewService(person).edit_op(_CONNECTOR, op_id, tenant_id=None, is_enabled=False)


async def _is_on(op_id: str) -> bool:
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.source_kind == "ingested", EndpointDescriptor.op_id == op_id
                )
            )
        ).scalar_one()
    return bool(row.is_enabled)


async def _call(op_id: str) -> Any:
    return await dispatch(
        operator=_caller("operator"), connector_id=_CONNECTOR, op_id=op_id, target=None, params={}
    )


async def _approve_and_resume(waiting: Any) -> Any:
    assert waiting.status == "awaiting_approval", waiting
    approver = _caller("admin").model_copy(update={"sub": "second-admin"})
    async with get_sessionmaker()() as session:
        request = await approve_request(
            session,
            uuid.UUID(waiting.extras["approval_request_id"]),
            operator=approver,
            params=None,
        )
        await session.commit()
    return await resume_dispatch_after_approval(operator=approver, request=request, params=None)


async def _step_request(op_id: str) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        return (
            await session.execute(select(ApprovalRequest).where(ApprovalRequest.op_id == op_id))
        ).scalar_one()


async def _answers(multi: str, step: str) -> tuple[str, str, Any, Any, list[str]]:
    """The call waits; after its approval the step waits for its own approval."""
    waiting = await _call(multi)
    resumed = await _approve_and_resume(waiting)
    request = await _step_request(step)
    effect = request.proposed_effect or {}
    return (
        waiting.status,
        resumed.status,
        effect.get("safety_level"),
        effect.get("registered_level"),
        list(_SENT),
    )


_STEP = {_LOOK: _LIST, _REMOVE: _DELETE}


async def _assert_refused(multi: str, why: str) -> None:
    result = await _call(multi)

    assert result.status == "denied", result
    assert _refusal(multi, _STEP[multi], why) in str(result.error), result
    assert _SENT == []
    assert await _approval_requests() == 0, "no approval request is made"


@pytest.mark.parametrize("multi", [_LOOK, _REMOVE])
@pytest.mark.usefixtures("imported")
async def test_an_imported_step_never_switched_on_refuses_the_whole_call(multi: str) -> None:
    assert not await _is_on(_STEP[multi])

    await _assert_refused(multi, IMPORTED_NOT_SWITCHED_ON)


@pytest.mark.parametrize("multi", [_LOOK, _REMOVE])
@pytest.mark.usefixtures("imported")
async def test_switched_off_by_a_person_same_refusal_as_never_on_meho_cannot_tell_apart(
    multi: str,
) -> None:
    await _switch_on(_STEP[multi])
    await _person_switches_off(_STEP[multi])
    assert not await _is_on(_STEP[multi])

    await _assert_refused(multi, IMPORTED_NOT_SWITCHED_ON)


@pytest.mark.usefixtures("imported")
async def test_an_imported_step_switched_on_waits_for_its_own_approval_as_before() -> None:
    """The call waits; after its approval the step waits for its own approval."""
    await _switch_on(_LIST)

    assert await _answers(_LOOK, _LIST) == (
        "awaiting_approval",
        "awaiting_approval",
        "dangerous",
        "safe",
        [],
    )


@pytest.mark.parametrize("switched_on", [True, False])
@pytest.mark.usefixtures("imported")
async def test_a_built_in_step_the_tenant_turned_off_keeps_its_own_reason(
    switched_on: bool,
) -> None:
    """The tenant's own setting turns the install-wide imported row off."""
    if switched_on:
        await _switch_on(_LIST)
    _turn(_LIST, enabled=False)

    await _assert_refused(_LOOK, TURNED_OFF)


@pytest.mark.usefixtures("imported")
async def test_policy_explain_names_the_step_that_is_not_switched_on() -> None:
    answer = await explain_call(
        CallQuestion(asker=_caller("operator"), me=True, connector_id=_CONNECTOR, op_id=_LOOK)
    )

    assert answer.answer == "deny", answer
    assert answer.today is not None, answer
    assert _refusal(_LOOK, _LIST, IMPORTED_NOT_SWITCHED_ON) in str(answer.today.reason), answer
