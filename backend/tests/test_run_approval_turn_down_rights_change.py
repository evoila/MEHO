# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The turn-down of a pending run approval asks what its approve asks, for every entry.

One function decides both. A person who may not approve the list may not
turn it down, and the list stays pending. The cases here are the checks
next to the approve rule for the level: an entry that is a change of
rights, and an entry whose operation needs a higher role.

Nobody approves a list with a change of rights, so nobody turns it down:
not an Operator, not an Admin and not a Platform Admin. The list stays
pending and covers no call, until the add-on ends its run.
"""

from __future__ import annotations

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.operations.run_approval_schemas import RunApprovalCreate, RunApprovalEntry
from meho_backplane.operations.run_approvals import (
    RunApprovalGroupError,
    RunApprovalRoleFloorError,
    RunApprovalService,
)
from tests.test_run_approvals import (
    _RUN,
    _TENANT_A,
    _WRITE_OP,
    _descriptors,
    _known_person_behind,
    _operator,
    _person,
    _request_rights_change_list,
    _settings_env,
)

__all__ = ["_descriptors", "_known_person_behind", "_settings_env"]


def _admin(*, platform_admin: bool = False) -> Operator:
    role = TenantRole.OPERATOR if platform_admin else TenantRole.TENANT_ADMIN
    return _operator(sub="admin-approver", kind=PrincipalKind.USER, role=role).model_copy(
        update={"platform_admin": platform_admin}
    )


@pytest.mark.asyncio
async def test_an_operator_may_not_turn_down_a_list_with_a_change_of_rights(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The approve rule lets an Operator decide the entry's level; the rights rule does not."""
    approval_id = await _request_rights_change_list(monkeypatch)
    service = RunApprovalService()

    with pytest.raises(RunApprovalGroupError, match="rights_change_required") as approve:
        await service.approve(_person(), approval_id)
    assert "A run approval list never covers it" in approve.value.message

    with pytest.raises(RunApprovalGroupError, match="rights_change_required") as turn_down:
        await service.revoke(_person(), approval_id, "not now")

    assert f"entries[0] ({_WRITE_OP!r})" in turn_down.value.message
    assert "nobody approves or turns down this list" in turn_down.value.message
    assert (await service.get(_TENANT_A, approval_id)).status == "pending"


@pytest.mark.asyncio
@pytest.mark.parametrize("platform_admin", [False, True], ids=["admin", "platform-admin"])
async def test_an_admin_may_not_turn_down_a_list_with_a_change_of_rights(
    platform_admin: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An admin may not approve such a list, so an admin may not turn it down."""
    approval_id = await _request_rights_change_list(monkeypatch)
    service = RunApprovalService()
    admin = _admin(platform_admin=platform_admin)

    with pytest.raises(RunApprovalGroupError, match="rights_change_required"):
        await service.approve(admin, approval_id)
    with pytest.raises(RunApprovalGroupError, match="rights_change_required") as turn_down:
        await service.revoke(admin, approval_id, "not now")

    assert f"entries[0] ({_WRITE_OP!r})" in turn_down.value.message
    assert "nobody approves or turns down this list" in turn_down.value.message
    stored = await service.get(_TENANT_A, approval_id)
    assert stored.status == "pending"
    assert stored.revoked_by_sub is None


@pytest.mark.asyncio
async def test_the_add_on_ends_a_list_that_nobody_may_turn_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The list is not stuck: the login that asked ends its run."""
    approval_id = await _request_rights_change_list(monkeypatch)
    service = RunApprovalService()

    with pytest.raises(RunApprovalGroupError, match="rights_change_required"):
        await service.revoke(_admin(), approval_id, None)

    assert (await service.end(_operator(), approval_id)).status == "ended"


@pytest.mark.asyncio
async def test_an_operator_may_not_turn_down_a_list_whose_operation_needs_an_admin() -> None:
    """The same answer for the approve and for the turn-down, and an admin turns it down."""
    service = RunApprovalService()
    read = await service.request(
        _operator(),
        RunApprovalCreate(
            work_ref=_RUN,
            entries=[RunApprovalEntry(connector_id="meho", op_id="targets.register")],
            reason="register one target",
        ),
    )

    with pytest.raises(RunApprovalRoleFloorError, match="role_floor_required") as approve:
        await service.approve(_person(), read.id)
    with pytest.raises(RunApprovalRoleFloorError, match="role_floor_required") as turn_down:
        await service.revoke(_person(), read.id, None)

    assert turn_down.value.message == approve.value.message
    assert (await service.get(_TENANT_A, read.id)).status == "pending"
    assert (await service.revoke(_admin(), read.id, None)).status == "revoked"
