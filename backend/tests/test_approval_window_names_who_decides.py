# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The request window and a person's refusal name who may decide, as the approve decides.

The text comes from the list of who may decide
(:func:`~meho_backplane.operations.approval_deciders.who_may_decide`),
which is put together from the parts the approve asks, with the stored
policy files and the values the request really holds. It gives one of
three answers: the lowest role that may decide, the reason why no role may,
or (when MEHO cannot tell) the same as no role.

Each case reads the whole window before any click, as an Operator, an
Admin and a Platform Admin, with the card the connector stores. Then it
clicks, to show that the window said what the server does:

1. a group change in MEHO's own login realm: a Platform Admin;
2. a stored policy entry that asks for a Platform Admin at ``dangerous``;
3. a group MEHO could not find (the connector stores ``None`` for the
   group and for the platform admin fact): no role, and the instruction to
   send a new request;
4. a policy import whose stored plan has mistakes: no role, and the stored
   refusal.

The cases after these four read the window and the REST answer of
``meho policy explain`` for a request that nobody can approve for another
reason: MEHO cannot tell (the check of the stored plan fails, or the stored
card cannot be read), and the deadline of the request has passed. The
Approve button is off for everyone, and a person who may decide the
request can still deny it.

No test replaces the decision code. Fixture values are made up.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from html import unescape
from typing import Any, Final

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.keycloak.ops_write_grant import REASON_GROUP_OR_ROLE
from meho_backplane.connectors.keycloak.ops_write_platform_reach import (
    REASON_UNREAD,
    platform_fields,
)
from meho_backplane.connectors.policy.apply import (
    INSTALL_APPROVE_NEEDS_PLATFORM_ADMIN,
    PLAN_HAS_MISTAKES,
    POLICY_APPLY_OP_ID,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_deciders import CANNOT_TELL, deciders_of, who_may_decide
from meho_backplane.operations.approval_queue import (
    EXPIRED_REASON_MESSAGES,
    ApprovalExpiredReason,
    create_pending_request,
    load_approve_policy,
)
from meho_backplane.operations.grant_approval import (
    RIGHTS_CHANGE_PLATFORM_ADMIN_REFUSAL,
    RIGHTS_CHANGE_PLATFORM_ADMIN_REJECT_REFUSAL,
    RIGHTS_CHANGE_REFUSAL,
    RIGHTS_CHANGE_RULE,
    RIGHTS_OF_A_LOGIN_RULE,
    grant_facts,
    is_rights_change,
)
from meho_backplane.policy.explain import explain_request
from tests._approve_rule_helpers import (
    PARAMS,
    TENANT,
    Approver,
    approve_env,
    status_of,
    store_tenant_policy,
    window_row,
    window_sign,
)

_ROLES: Final = ("Operator", "Admin", "Platform Admin")

#: The marks of the rows of the window that can name an approver.
_RIGHTS_ROW: Final = "data-approval-rights-change"
_PLATFORM_ADMIN_ROW: Final = "data-approval-platform-admin"
_WHO_ROW: Final = "data-approval-who-can-approve"

#: A Keycloak change that adds a login to a group.
_GROUP_ADD: Final = "keycloak.group.member.add"

#: A stored tenant entry, stricter than the default: a Platform Admin approves ``dangerous``.
_DANGEROUS_NEEDS_PLATFORM_ADMIN: Final = (
    "policy: v1\napprovals:\n  levels:\n    dangerous: Platform Admin\n"
)

_UNKNOWN_GROUP: Final = (
    "MEHO could not establish which group this change is for when the request was made. "
    "It cannot be approved. Send a new request."
)


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with approve_env(monkeypatch):
        yield


def _store(
    op_id: str, params: dict[str, Any], effect: dict[str, Any], *, rights_change: bool = False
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


def _group_change(params: dict[str, Any], grant: dict[str, Any]) -> uuid.UUID:
    """Another person's request to add a login to a group; *grant* is the connector's block."""
    effect = {
        "op_id": _GROUP_ADD,
        "op_class": "write",
        "safety_level": "dangerous",
        "registered_level": "dangerous",
        "preview": {"grant": grant},
    }
    request_id = _store(_GROUP_ADD, params, effect)
    assert grant_facts(_row(request_id)) is not None
    return request_id


def _windows(request_id: uuid.UUID) -> dict[str, str]:
    """The request window of *request_id* as each role reads it, before any click."""
    pages = {}
    for role in _ROLES:
        response = Approver(role).open(request_id)
        assert response.status_code == 200, response.text
        pages[role] = response.text
    assert status_of(request_id) == "pending"
    return pages


def _explain(request_id: uuid.UUID) -> Any:
    answer = asyncio.run(explain_request(tenant_id=TENANT, request_id=request_id))
    assert answer.request is not None
    return answer.request.approvers


def _approve_works(role: str, request_id: uuid.UUID) -> bool:
    """Click Approve in the web console as *role*; True when the request is approved."""
    Approver(role).approve("console", request_id)
    return status_of(request_id) == "approved"


def _operator_is_refused_with(request_id: uuid.UUID, text: str) -> None:
    """An Operator clicks Approve and sends an approve over REST: both answer with *text*."""
    operator = Approver("Operator")
    clicked = operator.approve("console", request_id)
    assert text in unescape(clicked.text), clicked.text
    sent = operator.rest(f"/api/v1/approvals/{request_id}/approve", body={})
    assert sent.status_code == 403, sent.text
    assert text in sent.json()["detail"], sent.text
    assert status_of(request_id) == "pending"


def _assert_a_platform_admin_decides(pages: dict[str, str], *, rule: str) -> None:
    """Every reader sees that a Platform Admin approves; only that role gets the button."""
    for role, page in pages.items():
        assert window_row(page, _RIGHTS_ROW) == "A Platform Admin approves it in the web console"
        assert window_row(page, _WHO_ROW) == "A Platform Admin."
        assert "An Admin approves it" not in page
        assert ('data-approve-right="yes"' in page) is (role == "Platform Admin"), role
    assert RIGHTS_CHANGE_PLATFORM_ADMIN_REFUSAL in window_sign(pages["Operator"])
    assert RIGHTS_CHANGE_REFUSAL not in unescape(pages["Operator"])


# -- 1. a group change in MEHO's own login realm ----------------------------------


@pytest.mark.usefixtures("env")
def test_a_group_change_in_the_login_realm_names_a_platform_admin() -> None:
    params = {"group_id": "group-0001", "user_id": "login-0001"}
    grant = {
        "user_id": "login-0001",
        "group_id": "group-0001",
        "login_realm": True,
        **platform_fields(False, REASON_GROUP_OR_ROLE, REASON_UNREAD),
    }
    request_id = _group_change(params, grant)

    pages = _windows(request_id)

    _assert_a_platform_admin_decides(pages, rule=RIGHTS_OF_A_LOGIN_RULE)
    shown = _explain(request_id)
    assert (shown.roles, shown.rule, shown.reason) == (
        ["Platform Admin"],
        RIGHTS_OF_A_LOGIN_RULE,
        None,
    )
    _operator_is_refused_with(request_id, RIGHTS_CHANGE_PLATFORM_ADMIN_REFUSAL)
    assert not _approve_works("Admin", request_id)
    assert _approve_works("Platform Admin", request_id)


# -- 2. a stored entry that asks for a Platform Admin at ``dangerous`` ---------------


def _rights_change() -> uuid.UUID:
    """Another person's ``dangerous`` change that carries the rights-change mark."""
    effect = {
        "op_id": "approvebox.change",
        "safety_level": "dangerous",
        "registered_level": "dangerous",
    }
    request_id = _store("approvebox.change", PARAMS, effect, rights_change=True)
    assert is_rights_change(_row(request_id))
    return request_id


@pytest.mark.usefixtures("env")
def test_a_stricter_stored_entry_names_a_platform_admin() -> None:
    store_tenant_policy(_DANGEROUS_NEEDS_PLATFORM_ADMIN)
    request_id = _rights_change()

    pages = _windows(request_id)

    _assert_a_platform_admin_decides(pages, rule="approve:stricter_level")
    shown = _explain(request_id)
    assert (shown.roles, shown.rule, shown.reason) == (
        ["Platform Admin"],
        "approve:stricter_level",
        None,
    )
    _operator_is_refused_with(request_id, RIGHTS_CHANGE_PLATFORM_ADMIN_REFUSAL)
    rejected = Approver("Operator").reject("console", request_id)
    assert RIGHTS_CHANGE_PLATFORM_ADMIN_REJECT_REFUSAL in unescape(rejected.text)
    assert not _approve_works("Admin", request_id)
    assert _approve_works("Platform Admin", request_id)


@pytest.mark.usefixtures("env")
def test_with_the_default_policy_a_change_of_rights_names_an_admin() -> None:
    request_id = _rights_change()

    pages = _windows(request_id)

    for role, page in pages.items():
        assert window_row(page, _RIGHTS_ROW) == "An Admin approves it in the web console"
        assert window_row(page, _WHO_ROW) == "An Admin or a Platform Admin."
        assert ('data-approve-right="yes"' in page) is (role != "Operator"), role
    assert RIGHTS_CHANGE_REFUSAL in window_sign(pages["Operator"])
    shown = _explain(request_id)
    assert (shown.roles, shown.rule) == (["Admin", "Platform Admin"], RIGHTS_CHANGE_RULE)
    assert _approve_works("Admin", request_id)


# -- 3. a group MEHO could not find ------------------------------------------------


@pytest.mark.usefixtures("env")
def test_a_change_for_an_unknown_group_names_no_approver() -> None:
    """The connector stores ``None`` for the group and for the platform admin fact."""
    params = {"group_name": "role-x", "user_id": "login-0001"}
    grant = {
        "user_id": "login-0001",
        "group_id": None,
        "login_realm": True,
        **platform_fields(None, REASON_GROUP_OR_ROLE, REASON_UNREAD),
    }
    assert grant["platform_admin"] is None
    request_id = _group_change(params, grant)

    pages = _windows(request_id)

    for role, page in pages.items():
        text = unescape(page)
        assert window_row(page, _WHO_ROW) == f"Nobody. {_UNKNOWN_GROUP}", role
        assert window_row(page, _RIGHTS_ROW) is None, role
        assert window_row(page, _PLATFORM_ADMIN_ROW) is None, role
        for names_an_approver in (
            "approves it in the web console",
            "Platform admin must approve",
            "may approve it",
        ):
            assert names_an_approver not in text, (role, names_an_approver)
        assert 'data-approve-right="yes"' not in page, role
        assert "Send a new request" in window_sign(page), role
    assert f"This is a change of rights. {_UNKNOWN_GROUP}" in window_sign(pages["Operator"])
    shown = _explain(request_id)
    assert (shown.roles, shown.rule, shown.reason) == ([], RIGHTS_OF_A_LOGIN_RULE, _UNKNOWN_GROUP)
    _operator_is_refused_with(request_id, f"This is a change of rights. {_UNKNOWN_GROUP}")
    for role in ("Admin", "Platform Admin"):
        assert not _approve_works(role, request_id)


# -- 4. a policy import whose stored plan has mistakes ------------------------------


def _import_with_mistakes() -> tuple[uuid.UUID, str]:
    """Another person's install-wide import whose stored plan holds a mistake; and the refusal."""
    params = {"file": "policy: v1\n", "scope": "install"}
    card = {"scope": "install", "mistakes": ["`limits` holds a key MEHO does not know."]}
    effect = {
        "op_id": POLICY_APPLY_OP_ID,
        "safety_level": "dangerous",
        "registered_level": "dangerous",
        "preview": card,
    }
    request_id = _store(POLICY_APPLY_OP_ID, params, effect, rights_change=True)
    return request_id, f"{PLAN_HAS_MISTAKES} {card['mistakes'][0]}"


@pytest.mark.usefixtures("env")
def test_an_import_with_mistakes_shows_the_stored_refusal_and_names_no_approver() -> None:
    request_id, refusal = _import_with_mistakes()
    row = _row(request_id)
    # The role check alone would name a Platform Admin: the import is install-wide.
    policy = asyncio.run(load_approve_policy(TENANT))
    assert deciders_of(row, policy).roles == ("Platform Admin",)
    decided = asyncio.run(who_may_decide(row, policy))
    assert (decided.roles, decided.refusal) == ((), refusal)

    pages = _windows(request_id)

    for role, page in pages.items():
        text = unescape(page)
        assert window_row(page, _WHO_ROW) == f"Nobody. {refusal}", role
        assert window_row(page, _RIGHTS_ROW) is None, role
        assert 'data-approve-right="yes"' not in page, role
        assert refusal in window_sign(page), role
        for names_an_approver in (
            "approves it in the web console",
            "may approve it",
            INSTALL_APPROVE_NEEDS_PLATFORM_ADMIN,
        ):
            assert names_an_approver not in text, (role, names_an_approver)
    # The Operator and the Admin may not decide it at all: no Deny for them.
    for role in ("Operator", "Admin"):
        assert 'data-action="reject"' not in pages[role], role
    # The Platform Admin cannot approve it, and can still deny it.
    platform = pages["Platform Admin"]
    assert "data-approve-cannot-run" in platform
    assert 'data-action="reject"' in platform
    assert 'data-confirm="approve"' not in platform
    shown = _explain(request_id)
    assert (shown.roles, shown.rule, shown.reason) == ([], None, refusal)
    _operator_is_refused_with(request_id, refusal)
    clicked = Approver("Platform Admin").approve("console", request_id)
    assert refusal in unescape(clicked.text)
    assert status_of(request_id) == "pending"
    Approver("Platform Admin").reject("console", request_id)
    assert status_of(request_id) == "rejected"


# -- when MEHO cannot tell ----------------------------------------------------------


@pytest.mark.usefixtures("env")
def test_a_request_meho_cannot_work_out_names_no_approver() -> None:
    """A stored card MEHO cannot read: the answer names no role."""
    row = _row(_rights_change())
    row.proposed_effect = ["not", "a", "card"]

    decided = deciders_of(row, asyncio.run(load_approve_policy(TENANT)))

    assert (decided.roles, decided.rule, decided.refusal) == ((), None, CANNOT_TELL)
    assert "Send a new request" in CANNOT_TELL


def _change(request_id: uuid.UUID, **values: Any) -> None:
    """Set columns of the stored request *request_id*."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            for name, value in values.items():
                setattr(row, name, value)

    asyncio.run(_do())


def _approve_is_off(page: str) -> bool:
    """True when the Approve button of the window is off and no approve can be confirmed."""
    button = re.search(r'<button[^>]*data-action="approve"[^>]*>', page)
    assert button is not None, "the window has no Approve button"
    return (
        "disabled" in button.group(0)
        and 'data-confirm="approve"' not in page
        and 'data-action="sign-in-to-approve"' not in page
    )


def _explain_over_rest(request_id: uuid.UUID) -> dict[str, Any]:
    """Who may approve *request_id*, as ``POST /api/v1/policy/explain`` answers an Admin."""
    response = Approver("Admin").rest(
        "/api/v1/policy/explain", body={"request_id": str(request_id)}
    )
    assert response.status_code == 200, response.text
    approvers: dict[str, Any] = response.json()["request"]["approvers"]
    return approvers


def _assert_nobody_can_approve(pages: dict[str, str], reason: str, *, may_deny: set[str]) -> None:
    """Every reader sees *reason* and no approver; Approve is off; Deny stays for *may_deny*."""
    for role, page in pages.items():
        text = unescape(page)
        assert window_row(page, _WHO_ROW) == f"Nobody. {reason}", role
        assert window_row(page, _RIGHTS_ROW) is None, role
        assert reason in window_sign(page), role
        assert 'data-approve-right="yes"' not in page, role
        assert _approve_is_off(page), role
        for names_an_approver in ("approves it in the web console", "may approve it"):
            assert names_an_approver not in text, (role, names_an_approver)
        assert ('data-action="reject"' in page) is (role in may_deny), role
        assert ("data-approve-cannot-run" in page) is (role in may_deny), role


def _import_meho_cannot_check() -> uuid.UUID:
    """Another person's tenant import whose stored plan MEHO cannot check: a number for a list."""
    params = {"file": "policy: v1\n", "scope": "tenant"}
    effect = {
        "op_id": POLICY_APPLY_OP_ID,
        "safety_level": "dangerous",
        "registered_level": "dangerous",
        "preview": {"scope": "tenant", "mistakes": 5},
    }
    return _store(POLICY_APPLY_OP_ID, params, effect, rights_change=True)


@pytest.mark.usefixtures("env")
def test_when_the_check_of_the_plan_fails_approve_is_off_and_deny_stays() -> None:
    request_id = _import_meho_cannot_check()
    row = _row(request_id)
    # The role check alone names an Admin, and the approve check lets an Admin through.
    policy = asyncio.run(load_approve_policy(TENANT))
    assert deciders_of(row, policy).roles == ("Admin", "Platform Admin")
    decided = asyncio.run(who_may_decide(row, policy))
    assert (decided.roles, decided.rule, decided.refusal) == ((), None, CANNOT_TELL)

    pages = _windows(request_id)

    _assert_nobody_can_approve(pages, CANNOT_TELL, may_deny={"Admin", "Platform Admin"})
    assert _explain_over_rest(request_id) == {"roles": [], "rule": None, "reason": CANNOT_TELL}
    Approver("Admin").reject("console", request_id)
    assert status_of(request_id) == "rejected"


@pytest.mark.usefixtures("env")
def test_a_stored_card_that_cannot_be_read_names_no_approver_in_the_window_and_over_rest() -> None:
    request_id = _rights_change()
    _change(request_id, proposed_effect=["not", "a", "card"])

    pages = _windows(request_id)

    # The approve and the reject cannot read the card either: no Deny for anyone.
    _assert_nobody_can_approve(pages, CANNOT_TELL, may_deny=set())
    assert _explain_over_rest(request_id) == {"roles": [], "rule": None, "reason": CANNOT_TELL}
    assert status_of(request_id) == "pending"


@pytest.mark.usefixtures("env")
def test_a_decided_request_with_a_card_that_cannot_be_read_still_opens() -> None:
    request_id = _rights_change()
    _change(request_id, proposed_effect=["not", "a", "card"], status="rejected")

    for role in _ROLES:
        response = Approver(role).open(request_id)
        assert response.status_code == 200, (role, response.text)
        assert window_row(response.text, _WHO_ROW) is None, role
        assert "approves it in the web console" not in unescape(response.text), role
    assert _explain_over_rest(request_id) == {"roles": [], "rule": None, "reason": CANNOT_TELL}


# -- the deadline of the request has passed -----------------------------------------

_DEADLINE_PASSED: Final = EXPIRED_REASON_MESSAGES[ApprovalExpiredReason.DEADLINE_PASSED]


def _dangerous_change() -> uuid.UUID:
    """Another person's ``dangerous`` change: with the default policy every role may approve it."""
    effect = {
        "op_id": "approvebox.change",
        "safety_level": "dangerous",
        "registered_level": "dangerous",
    }
    return _store("approvebox.change", PARAMS, effect)


@pytest.mark.usefixtures("env")
def test_a_request_past_its_deadline_shows_the_expiry_reason_and_names_no_approver() -> None:
    request_id = _dangerous_change()
    before = _explain_over_rest(request_id)
    assert before["roles"] == ["Operator", "Admin", "Platform Admin"]
    # The deadline has passed and the background job has not marked the request yet.
    _change(request_id, expires_at=datetime.now(UTC) - timedelta(minutes=1))
    assert status_of(request_id) == "pending"

    pages = _windows(request_id)

    _assert_nobody_can_approve(pages, _DEADLINE_PASSED, may_deny=set(_ROLES))
    assert _explain_over_rest(request_id) == {"roles": [], "rule": None, "reason": _DEADLINE_PASSED}
    # The window said what the server does: the approve refuses every role.
    for role in _ROLES:
        assert not _approve_works(role, request_id), role
        sent = Approver(role).rest(f"/api/v1/approvals/{request_id}/approve", body={})
        assert (sent.status_code, sent.json()["detail"]) == (409, "approval_request_expired"), role
    Approver("Operator").reject("console", request_id)
    assert status_of(request_id) == "rejected"
