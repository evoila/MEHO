# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A Platform Admin can ask for an operation with a role floor in every tenant.

``targets.register`` needs the Admin role from the person who asks
(:mod:`meho_backplane.operations.role_floors`). The check reads the role
every role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`): a
Platform Admin counts as an Admin in every tenant, whatever their role
group there is.

Each call goes through a real door of the app, with a signed token and the
real ``dispatch``: ``POST /api/v1/operations/call`` and MCP
``call_operation`` over ``POST /mcp``.

* A Platform Admin whose group in the tenant is Operators or Readers gets
  the answer an Admin of the tenant gets: the request waits for approval.
* Their own request follows the approve rule for one's own request.
* Controls: an Operator and a Reader who are no Platform Admin are refused
  and nothing is stored. An agent login and a service login wait for a
  person who has the role, also with the platform admin claim.
* The MCP door reads the same role. It refuses a Reader who is no Platform
  Admin, and a machine login in the Readers group, before the call reaches
  the role floor.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.targets.ops import TARGETS_REGISTER_OP_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, Target
from meho_backplane.operations.role_floors import (
    READER_CHANGE_CODE,
    READER_CHANGE_SENTENCE,
    asker_floor_denial,
    role_floor_for,
)
from meho_backplane.policy.store import connector_id_of
from tests._hard_to_undo_helpers import TENANT, add_connector
from tests._oidc_jwt_helpers import mint_token
from tests._policy_doors_helpers import (
    CALLER_KIND,
    Answer,
    Doors,
    audit_rows,
    check_call_row,
    doors_env,
    seed_tenant,
)
from tests.approval_table import register_all_descriptors
from tests.test_policy_switch_cells_routes import _MCP_RESOURCE

_OP = TARGETS_REGISTER_OP_ID
_PRODUCT = "cellbox"
_GROUPS = {
    "Admins": TenantRole.TENANT_ADMIN,
    "Operators": TenantRole.OPERATOR,
    "Readers": TenantRole.READ_ONLY,
}
_CALL_DOORS = ("rest_call", "mcp_call")
#: What the REST and MCP doors answer a login in the Readers group that asks for a change.
_READER_REFUSAL = f"{READER_CHANGE_CODE}: {READER_CHANGE_SENTENCE}"


class _Login(Doors):
    """The doors of one login: its role group, and for some the platform admin claim."""

    def __init__(self, column: str, group: str, *, platform_admin: bool = False) -> None:
        super().__init__(column, group)
        self.group = _GROUPS[group]
        self.platform_admin = platform_admin
        if column == "personal_agent":
            self.sub = f"person-{group.lower()}{'-platform-admin' if platform_admin else ''}"

    def _claims(self, *, mcp: bool) -> dict[str, Any]:
        claims: dict[str, Any] = {"tenant_role": self.group.value, "tenant_id": str(TENANT)}
        if self.platform_admin:
            claims["platform_admin"] = True
        if mcp:
            claims["audience"] = _MCP_RESOURCE
        if self.column == "agent_login":
            claims |= {"principal_kind": "agent", "extra_claims": {"client_id": self.sub}}
        if self.column == "service_login":
            claims |= {"principal_kind": "service", "extra_claims": {"client_id": "bot-client"}}
        return claims

    def token(self, *, mcp: bool = False) -> str:
        return mint_token(self.key, sub=self.sub, **self._claims(mcp=mcp))

    def approve_own(self, request_id: str) -> tuple[int, Any]:
        """The login approves its own stored request over REST, after a fresh sign-in."""
        token = mint_token(self.key, sub=self.sub, fresh_sign_in=True, **self._claims(mcp=False))
        with self.signed_in():
            response = self.client.post(
                f"/api/v1/approvals/{request_id}/approve",
                json={"params": _params()},
                headers={"Authorization": f"Bearer {token}"},
            )
        return int(response.status_code), response.json()


def _params() -> dict[str, Any]:
    return {"name": "new-system", "product": _PRODUCT, "host": "new-system.example"}


@pytest.fixture
def registry(monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    """Every built-in operation and a made-up product; gives the body of the call."""
    with doors_env(monkeypatch):
        seed_tenant()
        rows = asyncio.run(register_all_descriptors())
        (row,) = [row for row in rows if row.op_id == _OP and row.tenant_id is None]
        add_connector(row.product, row.version, row.impl_id)
        add_connector(_PRODUCT, "1.x", _PRODUCT)
        yield {"connector_id": connector_id_of(row), "op_id": _OP, "params": _params()}


def _stored(model: Any) -> list[Any]:
    async def _read() -> list[Any]:
        async with get_sessionmaker()() as session:
            return list((await session.scalars(select(model))).all())

    return asyncio.run(_read())


def _row_of(got: Answer) -> AuditLog:
    (row,) = [row for row in audit_rows(_OP) if str(row.id) == got.audit_id]
    return row


# -- the rule ----------------------------------------------------------------


def _person(group: TenantRole, **fields: Any) -> Operator:
    return Operator(
        sub="p-1",
        name=None,
        email=None,
        raw_jwt="made-up-token",
        tenant_id=TENANT,
        tenant_role=group,
        **fields,
    )


@pytest.mark.parametrize("group", [TenantRole.OPERATOR, TenantRole.READ_ONLY])
def test_the_floor_refuses_no_platform_admin_who_asks(group: TenantRole) -> None:
    assert role_floor_for(_OP) is TenantRole.TENANT_ADMIN

    assert asker_floor_denial(_OP, _person(group, platform_admin=True)) is None


@pytest.mark.parametrize(
    ("group", "name"), [(TenantRole.OPERATOR, "Operator"), (TenantRole.READ_ONLY, "Reader")]
)
def test_the_floor_refuses_a_person_below_the_role_who_is_no_platform_admin(
    group: TenantRole, name: str
) -> None:
    denial = asker_floor_denial(_OP, _person(group))

    assert denial == f"{_OP} needs the Admin role; your role is {name}"


@pytest.mark.parametrize(
    "fields",
    [
        pytest.param({"principal_kind": PrincipalKind.AGENT}, id="agent_login"),
        pytest.param({"principal_kind": PrincipalKind.SERVICE}, id="service_login"),
        pytest.param({"tenant_chosen": False}, id="no_tenant_chosen"),
    ],
)
def test_the_platform_admin_claim_counts_only_for_a_person_in_a_chosen_tenant(
    fields: dict[str, Any],
) -> None:
    login = _person(TenantRole.OPERATOR, platform_admin=True, **fields)

    assert asker_floor_denial(_OP, login) is not None


def test_an_operation_with_no_floor_refuses_nobody() -> None:
    assert asker_floor_denial("example.read", _person(TenantRole.READ_ONLY)) is None


# -- through the doors -------------------------------------------------------


@pytest.mark.parametrize(
    ("group", "door"),
    [
        ("Operators", "rest_call"),
        ("Operators", "mcp_call"),
        ("Readers", "rest_call"),
        ("Readers", "mcp_call"),
    ],
)
def test_a_platform_admin_below_the_admin_group_gets_the_answer_of_an_admin(
    registry: dict[str, Any], group: str, door: str
) -> None:
    admin = _Login("personal_agent", "Admins")
    platform_admin = _Login("personal_agent", group, platform_admin=True)

    admins = admin.ask(door, registry)
    got = platform_admin.ask(door, registry)

    assert (admins.answer, admins.reason) == ("wait", ""), admins
    assert (got.answer, got.reason, got.http_status) == ("wait", "", admins.http_status), got
    row, admins_row = _row_of(got), _row_of(admins)
    assert (row.operator_sub, row.caller_kind) == (platform_admin.sub, "personal_agent")
    assert (row.method, row.path, row.status_code) == ("APPROVAL", "approval.request", 202)
    assert row.policy_rule == admins_row.policy_rule
    requests = {request.principal_sub: request for request in _stored(ApprovalRequest)}
    assert set(requests) == {admin.sub, platform_admin.sub}
    assert str(requests[platform_admin.sub].id) == got.approval_request_id
    assert requests[platform_admin.sub].op_id == _OP
    assert _stored(Target) == []


def test_the_own_request_of_a_platform_admin_follows_the_rule_for_an_own_request(
    registry: dict[str, Any],
) -> None:
    """The person may ask; who may approve is decided by the approve rule, as before."""
    platform_admin = _Login("personal_agent", "Operators", platform_admin=True)
    got = platform_admin.ask("rest_call", registry)
    assert got.answer == "wait", got

    refused = _Login("personal_agent", "Operators").approve_own(got.approval_request_id)
    code, answer = platform_admin.approve_own(got.approval_request_id)

    assert refused[0] == 403, refused
    assert (code, answer["decision"]) == (200, "approved"), answer
    (request,) = _stored(ApprovalRequest)
    assert (request.principal_sub, request.reviewed_by) == (platform_admin.sub, platform_admin.sub)
    assert [target.name for target in _stored(Target)] == ["new-system"]


@pytest.mark.parametrize("door", _CALL_DOORS)
def test_an_operator_who_is_no_platform_admin_is_refused_and_nothing_is_stored(
    registry: dict[str, Any], door: str
) -> None:
    operator = _Login("personal_agent", "Operators")

    got = operator.ask(door, registry)

    assert (got.answer, got.reason) == ("refuse", "denied"), got
    assert "needs the Admin role; your role is Operator" in str(got.body)
    check_call_row(got, op_id=_OP, sub=operator.sub, kind="personal_agent", rule="model:role_floor")
    assert _stored(ApprovalRequest) == []
    assert _stored(Target) == []


def test_a_reader_who_is_no_platform_admin_is_refused_and_nothing_is_stored(
    registry: dict[str, Any],
) -> None:
    got = _Login("personal_agent", "Readers").ask("rest_call", registry)

    assert (got.answer, got.reason, got.http_status) == ("refuse", _READER_REFUSAL, 403), got
    assert _stored(ApprovalRequest) == []
    assert _stored(Target) == []


@pytest.mark.parametrize("platform_admin", [False, True], ids=["plain", "platform_admin_claim"])
@pytest.mark.parametrize("door", _CALL_DOORS)
@pytest.mark.parametrize("column", ["agent_login", "service_login"])
def test_a_machine_login_below_the_role_waits_for_a_person_as_before(
    registry: dict[str, Any], column: str, door: str, platform_admin: bool
) -> None:
    login = _Login(column, "Operators", platform_admin=platform_admin)

    got = login.ask(door, registry)

    assert (got.answer, got.reason) == ("wait", ""), got
    check_call_row(
        got, op_id=_OP, sub=login.sub, kind=CALLER_KIND[column], rule="model:waits_for_person"
    )
    assert _stored(Target) == []


@pytest.mark.parametrize(
    ("column", "platform_admin"),
    [
        pytest.param("personal_agent", False, id="person"),
        pytest.param("agent_login", False, id="agent_login"),
        pytest.param("agent_login", True, id="agent_login_platform_admin_claim"),
        pytest.param("service_login", False, id="service_login"),
        pytest.param("service_login", True, id="service_login_platform_admin_claim"),
    ],
)
def test_the_mcp_door_refuses_a_reader_who_is_no_platform_admin_and_nothing_is_stored(
    registry: dict[str, Any], column: str, platform_admin: bool
) -> None:
    """The platform admin claim counts only for a person; a machine login keeps its own role."""
    got = _Login(column, "Readers", platform_admin=platform_admin).ask("mcp_call", registry)

    assert (got.answer, got.reason) == ("refuse", _READER_REFUSAL), got
    assert audit_rows(_OP) == []
    assert _stored(ApprovalRequest) == []


def test_a_platform_admin_in_the_readers_group_previews_over_mcp_like_an_admin(
    registry: dict[str, Any],
) -> None:
    admins = _Login("personal_agent", "Admins").ask("mcp_preview", registry)
    got = _Login("personal_agent", "Readers", platform_admin=True).ask("mcp_preview", registry)
    reader = _Login("personal_agent", "Readers").ask("mcp_preview", registry)

    assert (admins.answer, admins.reason) == ("wait", ""), admins
    assert (got.answer, got.reason) == (admins.answer, admins.reason), got
    assert (reader.answer, reader.reason) == (
        "refuse",
        f"{READER_CHANGE_CODE}: {READER_CHANGE_SENTENCE}",
    ), reader
