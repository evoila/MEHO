# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step the tenant may not use is refused on every path of a multi-step call.

The early refusal reads every step list of the call before it starts: the
steps of a multi-step operation on a list too, each step on the connector
of its list and on the connector of the call, and it runs again before an
approved run starts. The hard rule refuses such a step at the step. A row
of another tenant never counts, and an operation that MEHO left out at
start gets its own reason.

The tests drive ``dispatch`` and the real resume after an approval. The
tenant turns an operation off on the REST route of the tenant settings,
with a signed login of an Admin (the helpers of
``test_step_operation_not_available_is_not_sent.py``).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor, Tenant
from meho_backplane.operations import (
    DispatchChild,
    _lookup,
    dispatch,
    register_composite_operation,
    register_typed_operation,
)
from meho_backplane.operations._left_out import LeftOutOp, publish_left_out_ops
from meho_backplane.operations._lookup import LEFT_OUT_AT_START, NOT_USABLE_HERE, TURNED_OFF
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approval_rerun import (
    RERUN_AUDIT_PATH,
    RerunRightsRefusedError,
    rerun_failed_request,
)
from meho_backplane.operations.governed_subops import register_governed_subops
from meho_backplane.operations.ingest.service import ReviewService

from .test_step_operation_not_available_is_not_sent import (
    _CONNECTOR,
    _READ_MULTI,
    _READ_STEP,
    _SENT,
    _WRITE_MULTI,
    _WRITE_STEP,
    _approval_requests,
    _caller,
    _direct,
    _embedding,
    _env,
    _facts,
    _OffStepConnector,
    _refusal,
    _send_step,
    _store_typed,
    _turn,
    stored,
)

__all__ = ["_env", "stored"]

_PRIVATE_STEP = "offstep.thing.private"
_PRIVATE_MULTI = "offstep.multi.private"
_INNER_STEP = "offstep.thing.inner"
_INNER_MULTI = "offstep.multi.inner"
_OUTER_MULTI = "offstep.multi.outer"
_TRIM = "offstep.thing.trim"
_TIDY = "offstep.multi.tidy"
_NEW_VERSION = "offstep-2.x"
_FIRST = "offstep.thing.first"
_SECOND = "offstep.thing.second"
_TWO_CHANGES = "offstep.multi.two"


async def _multi(
    op_id: str,
    handler: Any,
    steps: tuple[str, ...],
    *,
    level: str = "safe",
    effect: str = "read",
    version: str = "1.x",
    list_on: str = _CONNECTOR,
) -> None:
    await register_composite_operation(
        product="offstep",
        version=version,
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
    register_governed_subops(composite_op_id=op_id, connector_id=list_on, sub_op_ids=steps)


async def _call(op_id: str, who: str = "operator") -> Any:
    return await dispatch(
        operator=_caller(who), connector_id=_CONNECTOR, op_id=op_id, target=None, params={}
    )


async def _approve_and_resume(waiting: Any, approver_sub: str) -> Any:
    assert waiting.status == "awaiting_approval", waiting
    approver = _caller("admin").model_copy(update={"sub": approver_sub})
    async with get_sessionmaker()() as session:
        request = await approve_request(
            session,
            uuid.UUID(waiting.extras["approval_request_id"]),
            operator=approver,
            params=None,
        )
        await session.commit()
    return await resume_dispatch_after_approval(operator=approver, request=request, params=None)


# A row of another tenant ----------------------------------------------------


async def private_step(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send a step whose operation has no built-in row."""
    del dispatch_child
    return await _send_step(operator, target, _PRIVATE_STEP, "safe")


async def _row_of_another_tenant() -> None:
    other = uuid.uuid4()
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session:
        session.add(Tenant(id=other, slug="tenant-b", name="tenant-b", created_at=now))
        session.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=other,
                product="offstep",
                version="1.x",
                impl_id="offstep",
                op_id=_PRIVATE_STEP,
                source_kind="ingested",
                method="GET",
                path="/made-up",
                summary="Made-up.",
                description="Made-up.",
                tags=[],
                parameter_schema={"type": "object"},
                safety_level="safe",
                requires_approval=False,
                is_enabled=True,
                embedding=[0.1] * 384,
                created_at=now,
                updated_at=now,
            )
        )
        await session.commit()


@pytest.mark.usefixtures("stored")
async def test_a_row_of_another_tenant_does_not_change_the_answer() -> None:
    await _multi(_PRIVATE_MULTI, private_step, (_PRIVATE_STEP,))
    alone = await _call(_PRIVATE_MULTI)
    await _row_of_another_tenant()

    with_other = await _call(_PRIVATE_MULTI)

    assert (with_other.status, (with_other.extras or {}).get("error_code")) == (
        alone.status,
        (alone.extras or {}).get("error_code"),
    )
    assert "is not available" not in str(with_other.error), with_other


# A step inside a multi-step operation on the list -------------------------


async def inner(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the inner step."""
    del dispatch_child
    return await _send_step(operator, target, _INNER_STEP, "safe")


async def outer(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the read step, then call the inner multi-step operation."""
    await _send_step(operator, target, _READ_STEP, "safe")
    return await dispatch_child(connector_id=_CONNECTOR, op_id=_INNER_MULTI, params={})


@pytest.mark.usefixtures("stored")
async def test_a_turned_off_step_of_a_nested_list_refuses_the_whole_call() -> None:
    await _store_typed(_INNER_STEP, "safe", "read")
    await _multi(_INNER_MULTI, inner, (_INNER_STEP,))
    await _multi(_OUTER_MULTI, outer, (_READ_STEP, _INNER_MULTI))
    _turn(_INNER_STEP, enabled=False)

    result = await _call(_OUTER_MULTI)

    assert result.status == "denied", result
    assert _refusal(_OUTER_MULTI, _INNER_STEP, TURNED_OFF) in str(result.error)
    assert _SENT == []
    assert await _approval_requests() == 0


@pytest.mark.usefixtures("stored")
async def test_step_lists_that_lead_back_end() -> None:
    """Two multi-step operations list each other; the link back comes first, and the walk ends."""
    await _store_typed(_INNER_STEP, "safe", "read")
    await _multi(_INNER_MULTI, inner, (_OUTER_MULTI, _INNER_STEP))
    await _multi(_OUTER_MULTI, outer, (_READ_STEP, _INNER_MULTI))
    _turn(_INNER_STEP, enabled=False)

    result = await _call(_OUTER_MULTI)

    assert _refusal(_OUTER_MULTI, _INNER_STEP, TURNED_OFF) in str(result.error), result
    assert _SENT == []


# One nested operation, listed on two versions ----------------------------------

_DEEP = "offstep.thing.deep"
_NEST = "offstep.multi.nest"
_TOP = "offstep.multi.top"


async def nest(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the deep step."""
    del dispatch_child
    return await _send_step(operator, target, _DEEP, "safe")


async def top(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Call the nested multi-step operation."""
    return await dispatch_child(connector_id=_CONNECTOR, op_id=_NEST, params={})


@pytest.mark.parametrize("first", [_CONNECTOR, _NEW_VERSION], ids=["old_first", "new_first"])
@pytest.mark.usefixtures("stored")
async def test_a_nested_step_off_on_one_version_refuses_the_call(first: str) -> None:
    """The parent lists the nested operation under both versions; its step is off only on one."""
    register_connector_v2(
        product="offstep", version="2.x", impl_id="offstep", cls=_OffStepConnector
    )
    for version in ("1.x", "2.x"):
        await register_typed_operation(
            product="offstep",
            version=version,
            impl_id="offstep",
            op_id=_DEEP,
            handler=_direct,
            summary="Made-up operation.",
            description="Made-up operation.",
            parameter_schema={"type": "object"},
            safety_level="safe",
            requires_approval=False,
            when_to_use=None,
            embedding_service=_embedding(),
            **_facts("read"),
        )
        await _multi(_NEST, nest, (_DEEP,), version=version)
    second = _NEW_VERSION if first == _CONNECTOR else _CONNECTOR
    await _multi(_TOP, top, (_NEST,), list_on=first)
    register_governed_subops(composite_op_id=_TOP, connector_id=second, sub_op_ids=(_NEST,))
    _turn(_DEEP, enabled=False, connector_id=_NEW_VERSION)

    result = await _call(_TOP)

    assert result.status == "denied", result
    assert _refusal(_TOP, _DEEP, TURNED_OFF) in str(result.error)
    assert _SENT == []
    assert await _approval_requests() == 0


# One list for two versions ----------------------------------------------------


async def tidy(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the trim step."""
    del dispatch_child
    return await _send_step(operator, target, _TRIM, "dangerous")


@pytest.mark.usefixtures("stored")
async def test_a_step_turned_off_on_the_called_version_refuses_the_call() -> None:
    """The list is under the new version; the call and the turned-off step are on the old one."""
    register_connector_v2(
        product="offstep", version="2.x", impl_id="offstep", cls=_OffStepConnector
    )
    for version in ("1.x", "2.x"):
        await register_typed_operation(
            product="offstep",
            version=version,
            impl_id="offstep",
            op_id=_TRIM,
            handler=_direct,
            summary="Made-up operation.",
            description="Made-up operation.",
            parameter_schema={"type": "object"},
            safety_level="dangerous",
            requires_approval=False,
            when_to_use=None,
            embedding_service=_embedding(),
            **_facts("change"),
        )
        await _multi(
            _TIDY,
            tidy,
            (_TRIM,),
            level="dangerous",
            effect="change",
            version=version,
            list_on=_NEW_VERSION,
        )
    _turn(_TRIM, enabled=False)

    result = await _call(_TIDY)

    assert result.status == "denied", result
    assert _refusal(_TIDY, _TRIM, TURNED_OFF) in str(result.error)
    assert _SENT == []
    assert await _approval_requests() == 0


# An approved run -------------------------------------------------------------


async def two_changes(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send two write steps, one after the other."""
    del dispatch_child
    for step in (_FIRST, _SECOND):
        sent = await _send_step(operator, target, step, "dangerous")
        if not (isinstance(sent, dict) and sent.get("done")):
            return sent
    return {"done": True}


@pytest.mark.usefixtures("stored")
async def test_a_step_turned_off_while_the_call_waits_stops_the_approved_run() -> None:
    for step in (_FIRST, _SECOND):
        await _store_typed(step, "dangerous", "change")
    await _multi(_TWO_CHANGES, two_changes, (_FIRST, _SECOND), level="dangerous", effect="change")
    waiting = await _call(_TWO_CHANGES)
    _turn(_SECOND, enabled=False)

    resumed = await _approve_and_resume(waiting, "second-admin")

    assert resumed.status == "denied", resumed
    assert _refusal(_TWO_CHANGES, _SECOND, TURNED_OFF) in str(resumed.error)
    assert _SENT == [], "neither step runs"
    async with get_sessionmaker()() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == _TWO_CHANGES)))
            .scalars()
            .all()
        )
    denied = [row for row in rows if row.policy_rule is not None]
    assert [row.policy_rule for row in denied] == ["gate:step_not_available"], [
        (row.policy_rule, row.payload) for row in rows
    ]


@pytest.mark.usefixtures("stored")
async def test_a_step_turned_off_after_its_own_approval_is_not_sent() -> None:
    """The write step waits for its own approval; the tenant turns it off after that approval."""
    waiting = await _call(_WRITE_MULTI)
    step_waits = await _approve_and_resume(waiting, "second-admin")
    assert step_waits.status == "awaiting_approval", step_waits
    approver = _caller("admin").model_copy(update={"sub": "third-admin"})
    async with get_sessionmaker()() as session:
        step_request = await approve_request(
            session,
            uuid.UUID(step_waits.extras["approval_request_id"]),
            operator=approver,
            params=None,
        )
        await session.commit()
    _turn(_WRITE_STEP, enabled=False)

    resumed = await resume_dispatch_after_approval(
        operator=approver, request=step_request, params=None
    )

    assert resumed.status == "denied", resumed
    assert repr(_WRITE_STEP) in str(resumed.error), resumed
    assert TURNED_OFF in str(resumed.error), resumed
    assert _SENT == []


# An operation left out at start ---------------------------------------------


@pytest.mark.usefixtures("stored")
async def test_a_step_left_out_at_start_names_that_reason() -> None:
    publish_left_out_ops([LeftOutOp("offstep", "1.x", "offstep", _READ_STEP, None)])
    try:
        result = await _call(_READ_MULTI)
    finally:
        publish_left_out_ops([])

    assert result.status == "denied", result
    assert _refusal(_READ_MULTI, _READ_STEP, LEFT_OUT_AT_START) in str(result.error)
    assert _SENT == []


@pytest.mark.usefixtures("stored")
async def test_a_refused_approved_run_gives_the_sentence_and_the_code_of_a_first_call() -> None:
    waiting = await _call(_WRITE_MULTI)
    _turn(_WRITE_STEP, enabled=False)
    first_call = await _call(_WRITE_MULTI)

    resumed = await _approve_and_resume(waiting, "second-admin")

    sentence = f"denied: policy_denied: {_refusal(_WRITE_MULTI, _WRITE_STEP, TURNED_OFF)}"
    assert (first_call.error, resumed.error) == (sentence, sentence), (first_call, resumed)
    assert resumed.extras["reason_code"] == "step_not_available", resumed
    assert _SENT == []


@pytest.mark.usefixtures("stored")
async def test_a_rerun_with_a_step_turned_off_is_refused_with_the_first_call_sentence() -> None:
    waiting = await _call(_WRITE_MULTI)
    request_id = uuid.UUID(waiting.extras["approval_request_id"])
    approver = _caller("admin").model_copy(update={"sub": "second-admin"})
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=approver, params=None)
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        request.resumed_at = datetime.now(UTC)
        request.resume_result = {"status": "error", "op_id": _WRITE_MULTI, "error": "made-up"}
        await session.commit()
    _turn(_WRITE_STEP, enabled=False)

    with pytest.raises(RerunRightsRefusedError) as refused:
        await rerun_failed_request(operator=_caller("operator"), request_id=request_id)

    assert refused.value.reason == (
        f"policy_denied: {_refusal(_WRITE_MULTI, _WRITE_STEP, TURNED_OFF)}"
    )
    async with get_sessionmaker()() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == RERUN_AUDIT_PATH)))
            .scalars()
            .all()
        )
    assert [(row.status_code, row.payload.get("refusal")) for row in rows] == [
        (403, "rights_refused")
    ], [row.payload for row in rows]
    assert _SENT == []


# A row no named reason covers ---------------------------------------------


@pytest.mark.usefixtures("stored")
async def test_a_row_no_named_reason_covers_is_refused_made_by_hiding_it_from_the_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No real door makes such a row: every named check passes for a row the lookup finds.

    So the test makes the lookup miss the stored, switched-on read step. A
    check that cannot tell why refuses with its own reason.
    """
    found_by_lookup = _lookup.usable_row

    async def lookup_misses_the_step(session: Any, **key: Any) -> Any:
        if key["op_id"] == _READ_STEP:
            return None
        return await found_by_lookup(session, **key)

    monkeypatch.setattr(_lookup, "usable_row", lookup_misses_the_step)

    result = await _call(_READ_MULTI)

    assert result.status == "denied", result
    assert _refusal(_READ_MULTI, _READ_STEP, NOT_USABLE_HERE) in str(result.error), result
    assert _SENT == []


# A built-in step that is off for the whole install --------------------------


async def _off_for_the_whole_install(op_id: str) -> None:
    """A Platform Admin switches the built-in operation off for every tenant."""
    person = Operator(
        sub="platform-person",
        raw_jwt="<test-raw-jwt>",
        tenant_id=_caller("admin").tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        platform_admin=True,
    )
    await ReviewService(person).edit_op(_CONNECTOR, op_id, tenant_id=None, is_enabled=False)


@pytest.mark.usefixtures("stored")
async def test_a_step_off_for_the_whole_install_does_not_name_the_tenant() -> None:
    await _off_for_the_whole_install(_READ_STEP)

    result = await _call(_READ_MULTI)

    assert result.status == "denied", result
    assert _refusal(_READ_MULTI, _READ_STEP, NOT_USABLE_HERE) in str(result.error), result
    assert TURNED_OFF not in str(result.error), result
    assert _SENT == []


@pytest.mark.usefixtures("stored")
async def test_a_step_off_for_the_install_and_by_the_tenant_names_the_tenant() -> None:
    await _off_for_the_whole_install(_READ_STEP)
    _turn(_READ_STEP, enabled=False)

    result = await _call(_READ_MULTI)

    assert result.status == "denied", result
    assert _refusal(_READ_MULTI, _READ_STEP, TURNED_OFF) in str(result.error), result
    assert _SENT == []
