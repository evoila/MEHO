# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A run approval list and a change of rights: marked by MEHO, or only declared.

* An operation that MEHO marks as a change of rights: nobody approves a
  list with it, not an Operator, an Admin or a Platform Admin.
* An imported operation that declares "changes rights" goes by its level
  in force. At ``dangerous`` a list that an Operator, an Admin or a
  Platform Admin approved covers its call, through the policy gate and
  through dispatch.
* On a target marked high risk the same operation is ``destructive``: the
  list covers no call of it, and the call waits for a person.
"""

from __future__ import annotations

import uuid

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict, Target
from meho_backplane.operations import dispatch
from meho_backplane.operations._lookup import lookup_descriptor
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.run_approval_schemas import RunApprovalCreate, RunApprovalEntry
from meho_backplane.operations.run_approvals import RunApprovalGroupError, RunApprovalService
from meho_backplane.policy.stamp import take_rule
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from tests.test_approve_rule_run_approvals import _RIGHTS_OP, _mark_high_risk, _seed_rights_op
from tests.test_run_approvals import (
    _CONNECTOR,
    _RUN,
    _TENANT_A,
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

_APPROVERS = ["operator", "admin", "platform-admin"]


def _approver(who: str) -> Operator:
    if who == "operator":
        return _person()
    platform_admin = who == "platform-admin"
    role = TenantRole.OPERATOR if platform_admin else TenantRole.TENANT_ADMIN
    return _operator(sub="admin-approver", kind=PrincipalKind.USER, role=role).model_copy(
        update={"platform_admin": platform_admin}
    )


async def _rights_row() -> EndpointDescriptor:
    row = await lookup_descriptor(
        tenant_id=_TENANT_A,
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        op_id=_RIGHTS_OP,
    )
    assert row is not None
    assert row.source_kind == "ingested"
    assert row.changes_rights is True
    return row


async def _approved_list(target: Target, who: str) -> uuid.UUID:
    service = RunApprovalService()
    entry = RunApprovalEntry(connector_id=_CONNECTOR, op_id=_RIGHTS_OP, target_id=target.id)
    with bound_target_view(WHOLE_TENANT):
        read = await service.request(
            _operator(), RunApprovalCreate(work_ref=_RUN, entries=[entry], reason="one run")
        )
        approved = await service.approve(_approver(who), read.id)
    assert approved.status == "approved"
    return read.id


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
@pytest.mark.parametrize("who", _APPROVERS)
async def test_a_list_covers_a_declared_change_of_rights_at_dangerous(
    who: str, run_ref: str
) -> None:
    await _seed_rights_op()
    target = await _target(f"rights-box-{who}")
    row = await _rights_row()
    approval_id = await _approved_list(target, who)

    verdict, reason = await policy_gate(
        operator=_operator(), descriptor=row, target=target, connector_id=_CONNECTOR
    )
    rule = take_rule()

    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert reason == f"run approval {approval_id} covers this call"
    assert rule is not None
    assert rule.label() == "model:run_approval_runs"
    assert rule.level == "dangerous"

    result = await dispatch(
        operator=_operator(), connector_id=_CONNECTOR, op_id=_RIGHTS_OP, target=target, params={}
    )

    # Past the policy gate: the call does not wait, and dispatch writes its own use row.
    assert result.status != "awaiting_approval", result
    assert len(await _use_rows(approval_id)) == 2


@pytest.mark.asyncio
async def test_a_list_covers_no_declared_change_of_rights_on_a_high_risk_target(
    run_ref: str,
) -> None:
    await _seed_rights_op()
    target = await _target("rights-box-high-risk")
    row = await _rights_row()
    approval_id = await _approved_list(target, "admin")
    await _mark_high_risk(target)
    async with get_sessionmaker()() as session:
        marked = await session.get(Target, target.id)
        assert marked is not None
        session.expunge(marked)
    assert marked.high_risk is True

    verdict, reason = await policy_gate(
        operator=_operator(), descriptor=row, target=marked, connector_id=_CONNECTOR
    )
    rule = take_rule()

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None
    assert "destructive" in reason
    assert rule is not None
    assert rule.label() == "model:destructive_waits"
    assert await _use_rows(approval_id) == []
