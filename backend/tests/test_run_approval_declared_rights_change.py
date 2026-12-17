# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A run approval list never covers a change of rights.

* An operation that MEHO marks as a change of rights: nobody approves a
  list with it, not an Operator, an Admin or a Platform Admin.
* An imported operation that declares "changes rights" is ``destructive``
  on every target. A list that names it is refused when it is asked for,
  with a target and without one, and so is a standing grant. A list that
  an Operator, an Admin or a Platform Admin approved before the operation
  declared "changes rights" covers no call of it after: the call waits
  for a person. The approval card says why the level was raised, and an
  Operator may not approve the call; an Admin may.
* Each tenant's own facts count: the same operation that declares no
  change of rights in a second tenant can still be listed there.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import update

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor, PermissionVerdict, Target
from meho_backplane.operations import dispatch
from meho_backplane.operations._lookup import lookup_descriptor
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.approval_queue import ApprovalGroupForbiddenError, approve_request
from meho_backplane.operations.run_approval_schemas import RunApprovalCreate, RunApprovalEntry
from meho_backplane.operations.run_approvals import (
    RunApprovalGroupError,
    RunApprovalService,
    RunApprovalValidationError,
)
from meho_backplane.operations.service_grants import cover_refusal_by_level
from meho_backplane.policy.stamp import take_rule
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.ui.routes.approvals.raised_level import raised_line, read_recorded_reasons
from tests._confirmed_facts import confirmed_facts
from tests.test_run_approvals import (
    _CONNECTOR,
    _RUN,
    _TENANT_A,
    _TENANT_B,
    _descriptors,
    _known_person_behind,
    _operator,
    _person,
    _request_rights_change_list,
    _settings_env,
    _target,
    _use_rows,
    run_ref,
)

__all__ = ["_descriptors", "_known_person_behind", "_settings_env", "run_ref"]

_RIGHTS_OP = "POST:/vcenter/vm/{vm}/permissions"
_APPROVERS = ["operator", "admin", "platform-admin"]


def _approver(who: str, tenant_id: uuid.UUID = _TENANT_A) -> Operator:
    if who == "operator":
        return _person(tenant_id)
    platform_admin = who == "platform-admin"
    role = TenantRole.OPERATOR if platform_admin else TenantRole.TENANT_ADMIN
    return _operator(
        tenant_id=tenant_id, sub="admin-approver", kind=PrincipalKind.USER, role=role
    ).model_copy(update={"platform_admin": platform_admin})


async def _seed(*, changes_rights: bool, tenant_id: uuid.UUID | None = None) -> None:
    """An imported ``dangerous`` change of a VM, with its facts confirmed."""
    async with get_sessionmaker()() as session:
        session.add(
            EndpointDescriptor(
                product="vmware",
                version="9.0",
                impl_id="vmware-rest",
                op_id=_RIGHTS_OP,
                method="POST",
                source_kind="ingested",
                safety_level="dangerous",
                requires_approval=False,
                parameter_schema={},
                tenant_id=tenant_id,
                **{**confirmed_facts("POST"), "changes_rights": changes_rights},
            )
        )
        await session.commit()


async def _declare_changes_rights() -> None:
    """A person confirms that the operation changes rights."""
    async with get_sessionmaker()() as session:
        await session.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.op_id == _RIGHTS_OP)
            .values(changes_rights=True)
        )
        await session.commit()


async def _row(tenant_id: uuid.UUID = _TENANT_A) -> EndpointDescriptor:
    row = await lookup_descriptor(
        tenant_id=tenant_id,
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        op_id=_RIGHTS_OP,
    )
    assert row is not None
    assert row.source_kind == "ingested"
    return row


def _ask(target: Target | None) -> RunApprovalCreate:
    entry = RunApprovalEntry(
        connector_id=_CONNECTOR,
        op_id=_RIGHTS_OP,
        target_id=None if target is None else target.id,
    )
    return RunApprovalCreate(work_ref=_RUN, entries=[entry], reason="one run")


@pytest.mark.asyncio
@pytest.mark.parametrize("who", _APPROVERS)
async def test_nobody_approves_a_list_with_an_operation_meho_marks_as_a_change_of_rights(
    who: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    approval_id = await _request_rights_change_list(monkeypatch)

    with pytest.raises(RunApprovalGroupError) as refused:
        await RunApprovalService().approve(_approver(who), approval_id)

    assert refused.value.message.startswith("rights_change_required: entries[0]")
    assert "MEHO marks this operation as a change of rights" in refused.value.message
    assert (await RunApprovalService().get(_TENANT_A, approval_id)).status == "pending"


@pytest.mark.asyncio
@pytest.mark.parametrize("named_target", [True, False])
async def test_a_list_with_an_imported_change_of_rights_is_refused_when_asked(
    named_target: bool,
) -> None:
    await _seed(changes_rights=True)
    target = await _target("rights-box-ask") if named_target else None

    with (
        bound_target_view(WHOLE_TENANT),
        pytest.raises(RunApprovalValidationError) as refused,
    ):
        await RunApprovalService().request(_operator(), _ask(target))

    assert "is destructive" in str(refused.value)
    assert "imported_changes_rights" in str(refused.value)


@pytest.mark.asyncio
async def test_no_standing_grant_covers_an_imported_change_of_rights() -> None:
    await _seed(changes_rights=True)
    row = await _row()

    refusal = await cover_refusal_by_level(_TENANT_A, _RIGHTS_OP, row)

    assert refusal is not None
    assert "is destructive" in refusal
    assert "imported_changes_rights" in refusal


@pytest.mark.asyncio
@pytest.mark.parametrize("who", _APPROVERS)
async def test_a_list_approved_before_the_operation_changed_rights_covers_no_call(
    who: str, run_ref: str
) -> None:
    await _seed(changes_rights=False)
    target = await _target(f"rights-box-{who}")
    service = RunApprovalService()
    with bound_target_view(WHOLE_TENANT):
        read = await service.request(_operator(), _ask(target))
        assert (await service.approve(_approver(who), read.id)).status == "approved"

    # The list covers the call while the operation declares no change of rights.
    verdict, _ = await policy_gate(
        operator=_operator(), descriptor=await _row(), target=target, connector_id=_CONNECTOR
    )
    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert len(await _use_rows(read.id)) == 1

    await _declare_changes_rights()
    row = await _row()
    assert row.changes_rights is True

    verdict, reason = await policy_gate(
        operator=_operator(), descriptor=row, target=target, connector_id=_CONNECTOR
    )
    rule = take_rule()

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None
    assert "destructive" in reason
    assert rule is not None
    assert rule.label() == "model:destructive_waits"
    assert rule.level == "destructive"

    result = await dispatch(
        operator=_operator(), connector_id=_CONNECTOR, op_id=_RIGHTS_OP, target=target, params={}
    )

    assert result.status == "awaiting_approval", result
    assert len(await _use_rows(read.id)) == 1


@pytest.mark.asyncio
async def test_the_card_says_why_the_call_waits_and_an_operator_may_not_approve_it(
    run_ref: str,
) -> None:
    await _seed(changes_rights=True)
    target = await _target("rights-box-card")

    result = await dispatch(
        operator=_operator(), connector_id=_CONNECTOR, op_id=_RIGHTS_OP, target=target, params={}
    )

    assert result.status == "awaiting_approval", result
    request_id = uuid.UUID(str(result.extras["approval_request_id"]))
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        await read_recorded_reasons(session, tenant_id=_TENANT_A, rows=[request])
    assert request.proposed_effect is not None
    assert request.proposed_effect["safety_level"] == "destructive"
    assert request.proposed_effect["registered_level"] == "dangerous"
    assert raised_line(request) == "Raised: the operation changes rights"

    operator = _person().model_copy(update={"web_session": True})
    async with get_sessionmaker()() as session:
        with pytest.raises(ApprovalGroupForbiddenError):
            await approve_request(session, request_id, operator=operator)
        await session.rollback()
    admin = _approver("admin").model_copy(update={"web_session": True})
    async with get_sessionmaker()() as session:
        approved = await approve_request(session, request_id, operator=admin)
        await session.commit()
    assert approved.status == "approved"


@pytest.mark.asyncio
async def test_each_tenant_s_own_facts_decide_whether_it_changes_rights() -> None:
    await _seed(changes_rights=True, tenant_id=_TENANT_A)
    await _seed(changes_rights=False, tenant_id=_TENANT_B)
    assert (await _row(_TENANT_A)).changes_rights is True
    assert (await _row(_TENANT_B)).changes_rights is False

    with bound_target_view(WHOLE_TENANT):
        with pytest.raises(RunApprovalValidationError, match="imported_changes_rights"):
            await RunApprovalService().request(_operator(), _ask(None))
        read = await RunApprovalService().request(_operator(tenant_id=_TENANT_B), _ask(None))

    assert read.status == "pending"
    assert read.tenant_id == _TENANT_B
