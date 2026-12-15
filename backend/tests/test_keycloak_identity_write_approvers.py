# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Who may approve the Keycloak writes that change tenant rights.

MEHO reads tenant rights from the login token. Five Keycloak writes change
what goes into that token, or who can sign in as whom: user create,
password reset, client create, client update and protocol-mapper create.

These tests take each op's risk level from the connector's registration
table, park a request at that level (the way the dispatcher stamps it), and
check the approval rules:

* a reviewer (an operator, or a read-only person with the approver flag)
  cannot approve another person's request;
* in MEHO's own login realm only a platform admin can; outside it a tenant
  admin can too; a MEHO-SA-Operator who is not an admin cannot,
  because all five are changes of rights
  (``connectors/keycloak/rights_changes.py``), which only an admin
  approves, in the web console;
* the requester cannot approve their own request.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.keycloak.ops_write import WRITE_OPS
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    ApprovalGroupForbiddenError,
    ApprovalRoleFloorError,
    RightsChangeApprovalError,
    approve_request,
    create_pending_request,
)
from tests.test_api_v1_approvals_fresh_sign_in import (
    _TENANT_A,
    _settings_env,  # noqa: F401 -- autouse fixture: pins the env these tests need
)

_IDENTITY_WRITES = (
    "keycloak.user.create",
    "keycloak.user.reset_password",
    "keycloak.client.create",
    "keycloak.client.update",
    "keycloak.protocol_mapper.create",
)
_LEVELS = {op.op_id: op.safety_level for op in WRITE_OPS}
_PARAMS: dict[str, Any] = {"id": "user-1", "representation": {"username": "new-user"}}
_REQUESTER = "person-requester"
_OTHER = "person-other"


def _person(
    sub: str,
    *,
    role: TenantRole = TenantRole.OPERATOR,
    sa_operator: bool = False,
    approver: bool = False,
    platform_admin: bool = False,
) -> Operator:
    """A person in the web console, where a change of rights is approved."""
    return Operator(
        sub=sub,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=role,
        approver=approver,
        self_approver=sa_operator,
        platform_admin=platform_admin,
        web_session=True,
    )


async def _park(op_id: str, *, platform_admin: bool = False, login_realm: bool = True) -> uuid.UUID:
    """Park *op_id* by the requester, with the level its registration declares.

    The card says whether the write is in MEHO's own login realm and,
    unless *platform_admin*, that it gives no platform admin rights.
    """
    grant = {"user_id": "user-1", "login_realm": login_realm, "platform_admin": platform_admin}
    effect = {"op_id": op_id, "safety_level": _LEVELS[op_id], "preview": {"grant": grant}}
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=_person(_REQUESTER),
            connector_id="keycloak-admin-26.x",
            op_id=op_id,
            target=None,
            params=_PARAMS,
            params_hash=compute_params_hash(_PARAMS),
            proposed_effect=effect,
        )
        await session.commit()
        return request.id


async def _approve(request_id: uuid.UUID, operator: Operator) -> None:
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=operator, params=_PARAMS)
        await session.commit()


async def _status(request_id: uuid.UUID) -> str:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        return row.status


@pytest.mark.parametrize("op_id", _IDENTITY_WRITES)
def test_identity_writes_register_as_dangerous(op_id: str) -> None:
    assert _LEVELS[op_id] == "dangerous"


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _IDENTITY_WRITES)
@pytest.mark.parametrize(
    "reviewer",
    [_person(_OTHER), _person(_OTHER, role=TenantRole.READ_ONLY, approver=True)],
    ids=["operator", "read-only-approver"],
)
async def test_a_reviewer_cannot_approve_an_identity_write(op_id: str, reviewer: Operator) -> None:
    request_id = await _park(op_id)

    with pytest.raises((ApprovalGroupForbiddenError, RightsChangeApprovalError)):
        await _approve(request_id, reviewer)

    assert await _status(request_id) == ApprovalRequestStatus.PENDING.value


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _IDENTITY_WRITES)
async def test_in_the_login_realm_only_a_platform_admin_approves_an_identity_write(
    op_id: str,
) -> None:
    request_id = await _park(op_id)

    with pytest.raises(ApprovalRoleFloorError):
        await _approve(request_id, _person(_OTHER, role=TenantRole.TENANT_ADMIN))
    assert await _status(request_id) == ApprovalRequestStatus.PENDING.value

    platform_admin = _person(_OTHER, role=TenantRole.TENANT_ADMIN, platform_admin=True)
    await _approve(request_id, platform_admin)
    assert await _status(request_id) == ApprovalRequestStatus.APPROVED.value


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _IDENTITY_WRITES)
async def test_outside_the_login_realm_a_tenant_admin_approves_an_identity_write(
    op_id: str,
) -> None:
    request_id = await _park(op_id, login_realm=False)

    await _approve(request_id, _person(_OTHER, role=TenantRole.TENANT_ADMIN))

    assert await _status(request_id) == ApprovalRequestStatus.APPROVED.value


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _IDENTITY_WRITES)
async def test_a_tenant_admin_cannot_approve_one_that_gives_platform_admin_rights(
    op_id: str,
) -> None:
    request_id = await _park(op_id, platform_admin=True)

    with pytest.raises(ApprovalRoleFloorError):
        await _approve(request_id, _person(_OTHER, role=TenantRole.TENANT_ADMIN))

    assert await _status(request_id) == ApprovalRequestStatus.PENDING.value


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _IDENTITY_WRITES)
async def test_an_sa_operator_who_is_not_an_admin_cannot_approve_a_change_of_rights(
    op_id: str,
) -> None:
    request_id = await _park(op_id)

    with pytest.raises(RightsChangeApprovalError):
        await _approve(request_id, _person(_OTHER, sa_operator=True))

    assert await _status(request_id) == ApprovalRequestStatus.PENDING.value


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _IDENTITY_WRITES)
async def test_the_requester_cannot_approve_their_own_identity_write(op_id: str) -> None:
    request_id = await _park(op_id)

    with pytest.raises(RightsChangeApprovalError):
        await _approve(request_id, _person(_REQUESTER))
    assert await _status(request_id) == ApprovalRequestStatus.PENDING.value
