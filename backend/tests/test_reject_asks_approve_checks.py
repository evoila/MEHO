# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A reject of a waiting request asks every check that an approve asks.

A person who may not approve a request may not reject it. Each case first
shows the refused approve, then the refused reject, through the web console
and over REST. The request stays pending and no decision row is written. A
person who may approve the request rejects it.

The cases are the checks next to the approve rule for the level: a change
of rights, a change of a login's rights in MEHO's own login realm, and the
minimum role of the operation. The web console window offers no Deny
button to a person whose reject the server refuses, and says who may
decide. The audit row of a refused attempt names the rule that refused,
for an approve and for a reject. The row of an attempt by a machine login
names the kind of caller too.

Every refusal comes from the stored request and the login of the person:
no test replaces the decision code.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from typing import Any, Final

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import ROLE_FLOOR_RULE, create_pending_request
from meho_backplane.operations.grant_approval import (
    RIGHTS_CHANGE_REJECT_CONSOLE_ONLY,
    RIGHTS_CHANGE_REJECT_REFUSAL,
    RIGHTS_CHANGE_RULE,
    RIGHTS_OF_A_LOGIN_RULE,
    grant_facts,
    is_rights_change,
)
from meho_backplane.operations.role_floors import role_floor_for
from tests._approve_rule_helpers import (
    APPROVER,
    PARAMS,
    TENANT,
    Approver,
    approve_env,
    attempt_row,
    decision_row,
    park,
    status_of,
)
from tests._oidc_jwt_helpers import mint_token

_DOORS: Final = ["console", "rest"]
_CALLER_KIND: Final[dict[str, str]] = {"console": "person", "rest": "personal_agent"}

#: The kind of caller MEHO records for the token of an agent login.
_MACHINE_CALLER_KIND: Final = "service_agent"

#: A Keycloak change that adds a login to a group.
_GROUP_ADD: Final = "keycloak.group.member.add"
_GROUP_ADD_PARAMS: Final[dict[str, Any]] = {"group_id": "group-0001", "user_id": "login-0001"}

#: An operation of MEHO that needs the Admin role from the person who runs it.
_ADMIN_ONLY_OP: Final = "targets.register"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with approve_env(monkeypatch):
        yield


def _store(
    op_id: str,
    params: dict[str, Any],
    effect: dict[str, Any],
    *,
    rights_change: bool = False,
) -> uuid.UUID:
    """Another person's waiting request, stored with the function a waiting call uses."""
    requester = Operator(
        sub="another-person",
        raw_jwt="<test-raw-jwt>",
        tenant_id=TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )

    async def _do() -> uuid.UUID:
        async with get_sessionmaker()() as session:
            request = await create_pending_request(
                session,
                operator=requester,
                connector_id="approvebox-1.x",
                op_id=op_id,
                target=None,
                params=params,
                params_hash=compute_params_hash(params),
                proposed_effect=effect,
                rights_change=rights_change,
            )
            await session.commit()
            return request.id

    return asyncio.run(_do())


def _row(request_id: uuid.UUID) -> ApprovalRequest:
    async def _do() -> ApprovalRequest:
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            return row

    return asyncio.run(_do())


def _approve(approver: Approver, door: str, request_id: uuid.UUID, params: dict[str, Any]) -> Any:
    if door == "rest":
        return approver.rest(f"/api/v1/approvals/{request_id}/approve", body={"params": params})
    return approver.approve(door, request_id)


def _assert_still_waits(request_id: uuid.UUID, door: str, decision: str, rule: str) -> None:
    """The request waits, no decision row exists, and the attempt's own audit row names *rule*."""
    assert status_of(request_id) == "pending"
    assert decision_row(request_id) is None
    attempt = attempt_row(request_id, door, decision)
    assert attempt is not None
    assert attempt.caller_kind == _CALLER_KIND[door]
    assert attempt.payload["approval_rule"] == rule


# -- a change of rights -----------------------------------------------------------


def _rights_change() -> uuid.UUID:
    """Another person's ``dangerous`` change that carries the rights-change mark."""
    level = {"op_id": "approvebox.change", "safety_level": "dangerous"}
    request_id = _store(
        "approvebox.change", PARAMS, {**level, "registered_level": "dangerous"}, rights_change=True
    )
    assert is_rights_change(_row(request_id))
    return request_id


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", _DOORS)
def test_an_operator_refused_the_approve_of_a_change_of_rights_is_refused_the_reject(
    door: str,
) -> None:
    """The approve rule lets an Operator decide ``dangerous``; the rights rule does not."""
    request_id = _rights_change()
    operator = Approver("Operator")

    approved = _approve(operator, door, request_id, PARAMS)
    assert "Only an admin may approve it" in approved.text
    _assert_still_waits(request_id, door, "approve", RIGHTS_CHANGE_RULE)

    rejected = operator.reject(door, request_id)

    _assert_still_waits(request_id, door, "reject", RIGHTS_CHANGE_RULE)
    assert RIGHTS_CHANGE_REJECT_REFUSAL in rejected.text
    if door == "rest":
        assert rejected.status_code == 403
        assert (
            rejected.json()["detail"] == f"rights_change_required: {RIGHTS_CHANGE_REJECT_REFUSAL}"
        )


@pytest.mark.usefixtures("env")
def test_an_admin_is_refused_the_reject_of_a_change_of_rights_over_rest() -> None:
    """An admin approves a change of rights only in the web console, so they reject it there."""
    request_id = _rights_change()
    admin = Approver("Admin")

    approved = _approve(admin, "rest", request_id, PARAMS)
    assert approved.status_code == 403
    _assert_still_waits(request_id, "rest", "approve", RIGHTS_CHANGE_RULE)

    rejected = admin.reject("rest", request_id)

    assert rejected.status_code == 403
    assert (
        rejected.json()["detail"] == f"rights_change_required: {RIGHTS_CHANGE_REJECT_CONSOLE_ONLY}"
    )
    _assert_still_waits(request_id, "rest", "reject", RIGHTS_CHANGE_RULE)


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_an_admin_decides_a_change_of_rights_in_the_web_console(decision: str) -> None:
    """A person who may approve a change of rights may reject it."""
    request_id = _rights_change()
    admin = Approver("Admin")

    if decision == "approve":
        admin.approve("console", request_id)
    else:
        admin.reject("console", request_id)

    assert status_of(request_id) == ("approved" if decision == "approve" else "rejected")
    row = decision_row(request_id)
    assert row is not None
    assert row.payload["decision"] == ("approved" if decision == "approve" else "rejected")


# -- a change of a login's rights in MEHO's own login realm -------------------------


def _grant_request() -> uuid.UUID:
    """Another person's request to add a login to a group in MEHO's own login realm."""
    effect = {
        "op_id": _GROUP_ADD,
        "op_class": "write",
        "safety_level": "dangerous",
        "registered_level": "dangerous",
        "preview": {
            "grant": {
                "user_id": _GROUP_ADD_PARAMS["user_id"],
                "group_id": _GROUP_ADD_PARAMS["group_id"],
                "login_realm": True,
                "platform_admin": False,
                "harmless_keys_only": False,
            }
        },
    }
    request_id = _store(_GROUP_ADD, _GROUP_ADD_PARAMS, effect)
    facts = grant_facts(_row(request_id))
    assert facts is not None
    assert facts.login_realm
    return request_id


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", _DOORS)
def test_an_admin_refused_the_approve_of_a_grant_request_is_refused_the_reject(door: str) -> None:
    """Only a platform admin decides a change of rights in MEHO's own login realm.

    Over REST the rule for a change of rights refuses first (an admin
    decides it in the web console). In the web console the rule for the
    rights of a login refuses.
    """
    request_id = _grant_request()
    admin = Approver("Admin")
    rule = RIGHTS_CHANGE_RULE if door == "rest" else RIGHTS_OF_A_LOGIN_RULE

    _approve(admin, door, request_id, _GROUP_ADD_PARAMS)
    _assert_still_waits(request_id, door, "approve", rule)

    rejected = admin.reject(door, request_id)

    _assert_still_waits(request_id, door, "reject", rule)
    if door == "rest":
        assert rejected.status_code == 403
        assert (
            rejected.json()["detail"]
            == f"rights_change_required: {RIGHTS_CHANGE_REJECT_CONSOLE_ONLY}"
        )
    else:
        assert "You cannot reject this change" in rejected.text
        assert "A second person who is a platform admin must approve it" in rejected.text


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_a_platform_admin_decides_a_grant_request_in_the_web_console(decision: str) -> None:
    """A person who may approve the grant request may reject it."""
    request_id = _grant_request()
    platform_admin = Approver("Platform Admin")

    if decision == "approve":
        platform_admin.approve("console", request_id)
    else:
        platform_admin.reject("console", request_id)

    assert status_of(request_id) == ("approved" if decision == "approve" else "rejected")


# -- the minimum role of the operation ----------------------------------------------


def _admin_only_request() -> uuid.UUID:
    """An agent's ``caution`` request for an operation that needs the Admin role.

    Another person is known behind the agent, so the approve rule lets an
    Operator decide it at this level.
    """
    assert role_floor_for(_ADMIN_ONLY_OP) is TenantRole.TENANT_ADMIN
    return park(
        "caution",
        principal_sub="agent:cell-agent",
        principal_kind="agent",
        people_behind=[{"sub": "another-person", "why": "registered"}],
        op_id=_ADMIN_ONLY_OP,
    )


@pytest.mark.usefixtures("env")
def test_the_rest_reject_names_the_role_the_operation_needs() -> None:
    """The approve rule lets an Operator decide ``caution``; the operation needs an Admin."""
    request_id = _admin_only_request()
    operator = Approver("Operator")

    approved = _approve(operator, "rest", request_id, PARAMS)
    assert approved.status_code == 403
    assert approved.json()["detail"].startswith("role_floor_required: ")
    _assert_still_waits(request_id, "rest", "approve", ROLE_FLOOR_RULE)

    rejected = operator.reject("rest", request_id)

    assert rejected.status_code == 403
    detail = rejected.json()["detail"]
    assert detail.startswith("role_floor_required: ")
    assert "may not reject" in detail
    assert "targets.register needs the tenant_admin role; your role is operator" in detail
    _assert_still_waits(request_id, "rest", "reject", ROLE_FLOOR_RULE)


@pytest.mark.usefixtures("env")
def test_the_decide_route_and_the_reject_route_give_the_same_reason() -> None:
    request_id = _admin_only_request()
    operator = Approver("Operator")

    rejected = operator.reject("rest", request_id)
    decided = operator.rest(
        f"/api/v1/approvals/{request_id}/decide", body={"decision": "rejected", "reason": "no"}
    )

    assert decided.status_code == 403
    assert decided.json()["detail"] == rejected.json()["detail"]
    assert status_of(request_id) == "pending"


@pytest.mark.usefixtures("env")
def test_the_console_reject_names_the_role_the_operation_needs() -> None:
    request_id = _admin_only_request()

    rejected = Approver("Operator").reject("console", request_id)

    assert (
        "You cannot reject this change: targets.register needs the tenant_admin role; "
        "your role is operator." in rejected.text
    )
    _assert_still_waits(request_id, "console", "reject", ROLE_FLOOR_RULE)


@pytest.mark.usefixtures("env")
def test_the_console_approve_names_the_role_the_operation_needs() -> None:
    request_id = _admin_only_request()

    approved = Approver("Operator").approve("console", request_id)

    assert (
        "You cannot approve this change: targets.register needs the tenant_admin role; "
        "your role is operator." in approved.text
    )
    _assert_still_waits(request_id, "console", "approve", ROLE_FLOOR_RULE)


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", _DOORS)
def test_an_admin_rejects_a_request_for_an_operation_that_needs_an_admin(door: str) -> None:
    request_id = _admin_only_request()
    Approver("Admin").reject(door, request_id)
    assert status_of(request_id) == "rejected"


# -- the request window of the web console -----------------------------------------


def _has_deny(page: str) -> bool:
    """True when the window offers the Deny button or the form that sends the reject."""
    return any(
        mark in page for mark in ('data-action="reject"', 'data-confirm="reject"', "/reject")
    )


@pytest.mark.usefixtures("env")
def test_an_operator_sees_no_deny_button_on_another_persons_destructive_request() -> None:
    """The page is read before any click: it offers no Deny and says who may decide."""
    request_id = park("destructive", principal_sub="another-person")

    page = Approver("Operator").open(request_id)

    assert page.status_code == 200, page.text
    assert not _has_deny(page.text)
    assert "You cannot approve or deny this request" in page.text
    assert "Only an Admin or a Platform Admin may approve it" in page.text
    assert 'data-deny-right="no"' in page.text
    assert "Deny follows the same checks as Approve" in page.text
    # Another person asked: the window does not tell this person to withdraw it.
    assert "data-withdraw-hint" not in page.text
    assert status_of(request_id) == "pending"


@pytest.mark.usefixtures("env")
def test_an_admin_sees_the_deny_button_on_the_same_request() -> None:
    request_id = park("destructive", principal_sub="another-person")

    page = Approver("Admin").open(request_id)

    assert page.status_code == 200, page.text
    assert 'data-action="reject"' in page.text
    assert 'data-confirm="reject"' in page.text
    assert f'hx-post="/ui/approvals/{request_id}/reject"' in page.text
    assert 'data-deny-right="no"' not in page.text


@pytest.mark.usefixtures("env")
def test_the_person_who_asked_reads_how_to_take_the_request_back() -> None:
    """An Operator's own ``destructive`` request: no Deny, and the withdraw command."""
    request_id = park("destructive", principal_sub=APPROVER)

    page = Approver("Operator").open(request_id)

    assert page.status_code == 200, page.text
    assert not _has_deny(page.text)
    assert "You requested this — you cannot approve or deny it" in page.text
    assert "data-withdraw-hint" in page.text
    assert f"meho approvals withdraw {request_id}" in page.text


@pytest.mark.usefixtures("env")
def test_an_operator_sees_no_deny_button_on_a_change_of_rights() -> None:
    request_id = _rights_change()

    page = Approver("Operator").open(request_id)

    assert page.status_code == 200, page.text
    assert not _has_deny(page.text)
    assert "Only an admin may approve it" in page.text
    assert 'data-deny-right="no"' in page.text


@pytest.mark.usefixtures("env")
def test_a_refused_reject_shows_the_window_again_without_a_deny_button() -> None:
    """A reject sent without the button gets the refusal, and the window still offers no Deny."""
    request_id = park("destructive", principal_sub=APPROVER)

    page = Approver("Operator").reject("console", request_id)

    assert "You cannot approve or deny your own request" in page.text
    assert "You cannot reject your own destructive change" in page.text
    assert f"meho approvals withdraw {request_id}" in page.text
    assert not _has_deny(page.text)
    assert status_of(request_id) == "pending"


# -- a machine login -----------------------------------------------------------------


@pytest.mark.usefixtures("env")
def test_the_audit_row_of_a_machine_logins_reject_names_the_rule_and_the_caller_kind() -> None:
    request_id = park("safe", principal_sub="another-person")
    approver = Approver("Admin")
    agent = mint_token(
        approver.key,
        sub="agent:approver",
        tenant_id=str(TENANT),
        tenant_role="tenant_admin",
        principal_kind="agent",
        fresh_sign_in=True,
    )

    with approver.signed_in():
        response = approver.client.post(
            f"/api/v1/approvals/{request_id}/reject",
            json={"reason": "no"},
            headers={"Authorization": f"Bearer {agent}"},
        )

    assert response.status_code == 403, response.text
    assert status_of(request_id) == "pending"
    assert decision_row(request_id) is None
    attempt = attempt_row(request_id, "rest", "reject")
    assert attempt is not None
    assert attempt.payload["approval_rule"] == "floor:agent_never_approves"
    assert attempt.caller_kind == _MACHINE_CALLER_KIND
