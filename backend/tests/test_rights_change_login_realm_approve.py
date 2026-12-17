# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Who approves a waiting change of rights in MEHO's own login realm, and for an agent.

In MEHO's own login realm:

* a tenant admin who is not a platform admin never approves a change that
  can give platform admin rights, for a change of one login or group and
  for one that is not;
* one platform admin is enough (#7651): the platform admin who asked
  approves the change in the web console, whatever way they asked (a
  token, the command line, MCP or their own agent), also a change of the
  approval sign-in. The command line gets the same answer for their own
  request as for another person's;
* nobody approves a ``secret.move`` that sets the password of their own
  login, also not a platform admin;
* an agent login never approves, and a login of another tenant does not
  find the request.

For a request of an agent:

* an admin behind the agent approves its change of rights in the web
  console (``test_people_behind_approve.py``);
* in MEHO's own login realm only a platform admin behind the agent does;
* a plain operator behind the agent never approves a change of rights;
* a platform admin behind the agent approves its change of the approval
  sign-in too.

Every case is checked on the approve, on the "may I approve?" answer, on
web push and on the policy evaluator. Fixture values are made up.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.keycloak.ops_write_grant import GRANT_OPS
from meho_backplane.connectors.keycloak.rights_changes import RIGHTS_CHANGE_OPS
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    ApprovalNotFoundError,
    ApprovalRoleFloorError,
    NonHumanApprovalError,
    RightsChangeApprovalError,
    approve_request,
    create_pending_request,
)
from meho_backplane.operations.grant_approval import (
    ASKED_IN_WEB_CONSOLE,
    RIGHTS_CHANGE_CONSOLE_ONLY,
)
from tests._fresh_sign_in_proof import fresh_proof
from tests.test_people_behind_approve import (
    _PARAMS,
    _SETTER_UP,
    _TENANT,
    _agent,
    _approve,
    _login,
    _register_agent,
    _settings_env,  # noqa: F401 -- autouse fixture: pins the env these tests need
    _surfaces_agree,
)

#: A change of one login or group.
_MEMBER_ADD = "keycloak.group.member.add"
#: A change of rights that is not a change of one login or group.
_MAPPER_CREATE = "keycloak.protocol_mapper.create"


def test_the_two_writes_are_changes_of_rights() -> None:
    assert _MEMBER_ADD in GRANT_OPS
    assert _MAPPER_CREATE in RIGHTS_CHANGE_OPS
    assert _MAPPER_CREATE not in GRANT_OPS


def _card(op_id: str) -> dict[str, Any]:
    """An approval card in the login realm, for a change that can give platform admin rights."""
    grant: dict[str, Any] = {
        "login_realm": True,
        "platform_admin": True,
        "harmless_keys_only": False,
    }
    if op_id == _MEMBER_ADD:
        grant.update(user_id="11111111-1111-1111-1111-111111111111")
        grant.update(group_id="22222222-2222-2222-2222-222222222222")
    preview: dict[str, Any] = {"grant": grant}
    if op_id == _MAPPER_CREATE:
        # An ordinary claim on an ordinary client: it cannot change the approval sign-in.
        preview.update(
            client_id="example-app",
            new_mapper={
                "protocolMapper": "oidc-hardcoded-claim-mapper",
                "config": {"claim.name": "team"},
            },
        )
    return {
        "op_id": op_id,
        "safety_level": "dangerous",
        "registered_level": "dangerous",
        "preview": preview,
    }


async def _park(requester: Operator, op_id: str) -> uuid.UUID:
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=requester,
            connector_id="keycloak-admin-26.x",
            op_id=op_id,
            target=None,
            params=_PARAMS,
            params_hash=compute_params_hash(_PARAMS),
            proposed_effect=_card(op_id),
            rights_change=True,
        )
        await session.commit()
        return request.id


def _admin(sub: str, *, platform: bool, web: bool = True) -> Operator:
    return _login(sub, role=TenantRole.TENANT_ADMIN).model_copy(
        update={"platform_admin": platform, "web_session": web}
    )


@pytest.mark.parametrize("op_id", [_MEMBER_ADD, _MAPPER_CREATE])
async def test_a_tenant_admin_cannot_approve_a_change_that_can_give_platform_admin(
    op_id: str,
) -> None:
    request_id = await _park(_login("requester-person"), op_id)
    tenant_admin = _admin("tenant-admin", platform=False)

    assert not await _surfaces_agree(request_id, tenant_admin)
    with pytest.raises(ApprovalRoleFloorError) as exc:
        await _approve(request_id, tenant_admin)
    assert "platform admin" in exc.value.reason_text

    platform_admin = _admin("platform-admin", platform=True)
    assert await _surfaces_agree(request_id, platform_admin)
    assert (await _approve(request_id, platform_admin)).status == "approved"


@pytest.mark.parametrize("op_id", [_MEMBER_ADD, _MAPPER_CREATE])
async def test_a_tenant_admin_s_own_waiting_change_needs_a_platform_admin(op_id: str) -> None:
    tenant_admin = _admin("tenant-admin", platform=False)
    request_id = await _park(tenant_admin, op_id)

    assert not await _surfaces_agree(request_id, tenant_admin)
    with pytest.raises(ApprovalRoleFloorError):
        await _approve(request_id, tenant_admin)
    assert (await _approve(request_id, _admin("platform-admin", platform=True))).status == (
        "approved"
    )


async def _decision_row(request_id: uuid.UUID) -> dict[str, Any]:
    """The payload of the ``approval.decision`` audit row of *request_id*."""
    async with get_sessionmaker()() as session:
        rows = (
            await session.scalars(select(AuditLog).where(AuditLog.path == "approval.decision"))
        ).all()
    found = [
        row.payload
        for row in rows
        if (row.payload or {}).get("approval_request_id") == str(request_id)
    ]
    assert len(found) == 1
    return found[0]


#: How a platform admin asks with their own login and no web console:
#: the client of the token they sent.
_TOKEN_DOORS = {"token (REST)": None, "command line": "meho-cli", "MCP": "meho-mcp"}


@pytest.mark.parametrize("door", list(_TOKEN_DOORS))
@pytest.mark.parametrize("op_id", [_MEMBER_ADD, _MAPPER_CREATE])
async def test_the_only_platform_admin_approves_a_change_they_asked_with_a_token(
    op_id: str, door: str
) -> None:
    """One platform admin is enough: no second platform admin is needed (#7651)."""
    requester = _admin("platform-requester", platform=True, web=False).model_copy(
        update={"client_id": _TOKEN_DOORS[door]}
    )
    request_id = await _park(requester, op_id)
    in_the_console = requester.model_copy(update={"web_session": True, "client_id": None})

    assert await _surfaces_agree(request_id, in_the_console)
    decided = await _approve(request_id, in_the_console)
    assert decided.status == "approved"

    row = await _decision_row(request_id)
    assert row["self_approved"] is True
    assert row["reviewed_by"] == "platform-requester"
    assert row["approver_platform_admin"] is True
    assert row["approver_role"] == "Platform Admin"
    assert row["approval_rule"] == "approve:admin_all"
    if op_id == _MEMBER_ADD:
        assert row["grant_in_login_realm"] is True


@pytest.mark.parametrize("op_id", [_MEMBER_ADD, _MAPPER_CREATE])
async def test_the_command_line_gives_the_same_answer_for_the_own_request_as_for_another(
    op_id: str,
) -> None:
    """The command line refuses every change of rights alike; it never names who asked."""
    requester = _admin("platform-requester", platform=True, web=False)
    own = await _park(requester, op_id)
    another = await _park(_login("requester-person"), op_id)

    answers = []
    for request_id in (own, another):
        assert not await _surfaces_agree(request_id, requester)
        with pytest.raises(RightsChangeApprovalError) as exc:
            await _approve(request_id, requester)
        answers.append(exc.value.reason_text)
    assert answers == [RIGHTS_CHANGE_CONSOLE_ONLY, RIGHTS_CHANGE_CONSOLE_ONLY]


async def test_a_request_that_waited_before_the_upgrade_is_approved_by_the_platform_admin() -> None:
    """A request parked by the old version, asked with a token, has the console fact false."""
    requester = _admin("platform-requester", platform=True, web=False)
    request_id = await _park(requester, _MEMBER_ADD)
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        assert row.proposed_effect[ASKED_IN_WEB_CONSOLE] is False
        effect = dict(row.proposed_effect)
        effect.pop(ASKED_IN_WEB_CONSOLE)
        row.proposed_effect = effect
        await session.commit()

    in_the_console = requester.model_copy(update={"web_session": True})
    assert await _surfaces_agree(request_id, in_the_console)
    assert (await _approve(request_id, in_the_console)).status == "approved"


@pytest.mark.parametrize("op_id", [_MEMBER_ADD, _MAPPER_CREATE])
async def test_a_tenant_admin_never_approves_another_person_s_change_in_the_login_realm(
    op_id: str,
) -> None:
    request_id = await _park(_admin("platform-requester", platform=True, web=False), op_id)
    tenant_admin = _admin("tenant-admin", platform=False)

    assert not await _surfaces_agree(request_id, tenant_admin)
    with pytest.raises(ApprovalRoleFloorError) as exc:
        await _approve(request_id, tenant_admin)
    assert "A person who is a platform admin must approve it" in exc.value.reason_text
    assert "second" not in exc.value.reason_text


@pytest.mark.parametrize("op_id", [_MEMBER_ADD, _MAPPER_CREATE])
async def test_an_agent_login_never_approves_a_change_in_the_login_realm(op_id: str) -> None:
    request_id = await _park(_admin("platform-requester", platform=True, web=False), op_id)
    agent = _agent().model_copy(update={"platform_admin": True, "web_session": True})

    assert not await _surfaces_agree(request_id, agent)
    with pytest.raises(NonHumanApprovalError):
        await _approve(request_id, agent)
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        assert row.status == "pending"


async def test_a_platform_admin_never_approves_a_new_password_of_their_own_login() -> None:
    """The ``FOR_LOGIN`` refusal stays: a person changes their own password on the login page."""
    platform_admin = _admin("11111111-1111-1111-1111-111111111111", platform=True, web=False)
    move = {"from": "vault:secret/meho/example#password", "to": "keycloak:kc/meho/x#password"}
    effect = _card(_MEMBER_ADD)
    effect["op_id"] = "secret.move"
    effect["preview"]["grant"].update(for_login=True)
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=platform_admin,
            connector_id="secret-broker",
            op_id="secret.move",
            target=None,
            params=move,
            params_hash=compute_params_hash(move),
            proposed_effect=effect,
            rights_change=True,
        )
        await session.commit()
        request_id = request.id
    in_the_console = platform_admin.model_copy(update={"web_session": True})

    with pytest.raises(ApprovalRoleFloorError) as exc:
        async with get_sessionmaker()() as session:
            await approve_request(
                session,
                request_id,
                operator=in_the_console,
                params=move,
                approval_auth=fresh_proof(),
            )
    assert "sets the password of your own login" in exc.value.reason_text


async def test_a_login_of_another_tenant_does_not_find_the_request() -> None:
    request_id = await _park(_admin("platform-requester", platform=True, web=False), _MEMBER_ADD)
    other_tenant = uuid.UUID("00000000-0000-0000-0000-0000000b0202")
    assert other_tenant != _TENANT
    stranger = _admin("tenant-admin-elsewhere", platform=False).model_copy(
        update={"tenant_id": other_tenant}
    )

    with pytest.raises(ApprovalNotFoundError):
        await _approve(request_id, stranger)


@pytest.mark.parametrize("op_id", [_MEMBER_ADD, _MAPPER_CREATE])
async def test_in_the_login_realm_only_a_platform_admin_behind_the_agent_approves(
    op_id: str,
) -> None:
    await _register_agent()
    request_id = await _park(_agent(), op_id)
    tenant_admin_behind = _admin(_SETTER_UP, platform=False)
    platform_admin_behind = _admin(_SETTER_UP, platform=True)

    assert not await _surfaces_agree(request_id, tenant_admin_behind)
    with pytest.raises(ApprovalRoleFloorError):
        await _approve(request_id, tenant_admin_behind)

    assert await _surfaces_agree(request_id, platform_admin_behind)
    decided = await _approve(request_id, platform_admin_behind)
    assert decided.status == "approved"
    assert str(decided.__dict__["_approval_rule"]) == "approve:admin_all"


@pytest.mark.parametrize("op_id", ["x.write", _MEMBER_ADD])
async def test_an_operator_behind_the_agent_never_approves_its_change_of_rights(
    op_id: str,
) -> None:
    await _register_agent()
    request_id = await _park(_agent(), op_id)
    operator_behind = _login(_SETTER_UP).model_copy(
        update={"web_session": True, "self_approver": True}
    )

    assert not await _surfaces_agree(request_id, operator_behind)
    with pytest.raises(RightsChangeApprovalError):
        await _approve(request_id, operator_behind)


@pytest.mark.parametrize("asker", ["own agent", "own token"])
async def test_a_platform_admin_approves_their_own_sign_in_change(asker: str) -> None:
    """Asked through their own agent or with their own token: one platform admin is enough."""
    await _register_agent()
    effect = _card("keycloak.client.update")
    effect["preview"].update(
        client_id="meho-web-approve",
        new_values={"authenticationFlowBindingOverrides": {"browser": ""}},
    )
    requester = _agent() if asker == "own agent" else _admin(_SETTER_UP, platform=True, web=False)
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=requester,
            connector_id="keycloak-admin-26.x",
            op_id="keycloak.client.update",
            target=None,
            params=_PARAMS,
            params_hash=compute_params_hash(_PARAMS),
            proposed_effect=effect,
            rights_change=True,
        )
        await session.commit()
        request_id = request.id
    platform_admin = _admin(_SETTER_UP, platform=True)

    assert await _surfaces_agree(request_id, platform_admin)
    assert (await _approve(request_id, platform_admin)).status == "approved"
    row = await _decision_row(request_id)
    assert row["self_approved"] is True
    assert row["approver_platform_admin"] is True
