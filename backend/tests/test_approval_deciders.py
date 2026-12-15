# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The list of who may decide a request, case by case, next to the approve itself.

Each case builds a request in memory and checks two things: the roles and
the rule that :func:`~meho_backplane.operations.approval_deciders.deciders_of`
gives, and that these are exactly the roles the function behind the Approve
button allows (:func:`~meho_backplane.operations.approval_rights.approve_right`),
for a second person with a click in the web console.

The cases are the edges of a request: an operation that needs a role, a
card with no level or an old card, a level name MEHO does not know, an
agent with and without people behind it, a stricter entry for one
operation, a relation that does not change the list, and a request past
its deadline.

Fixture values are made up.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations.approval_deciders import deciders_of, who_may_decide
from meho_backplane.operations.approval_queue import (
    EXPIRED_REASON_MESSAGES,
    ROLE_FLOOR_RULE,
    ApprovalExpiredReason,
    ApprovePolicy,
    approval_relation,
    second_person_relation,
    tenant_role_of,
)
from meho_backplane.operations.approval_rights import approve_right
from meho_backplane.operations.role_floors import role_floor_for
from meho_backplane.policy.approvals_part import APPROVER_ROLES, ROLES, Role
from meho_backplane.policy.approve_rule import (
    RELATIONS,
    role_with_article,
    roles_in_words,
    roles_that_may_approve,
)
from meho_backplane.policy.document import document_of, parse_policy_file
from tests._approve_rule_helpers import approve_env

_TENANT: Final = uuid.UUID("00000000-0000-0000-0000-00000000a001")
_OP: Final = "deciderbox.change"

#: An operation of MEHO that needs the Admin role from the person who runs it.
_ADMIN_ONLY_OP: Final = "targets.register"

_ALL: Final = ["Operator", "Admin", "Platform Admin"]
_ADMINS: Final = ["Admin", "Platform Admin"]


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The settings the approve reads."""
    with approve_env(monkeypatch):
        yield


def _request(
    level: str | None = "dangerous",
    *,
    op_id: str = _OP,
    kind: str = "user",
    people_behind: list[dict[str, str]] | None = None,
    effect: dict[str, Any] | None = None,
) -> ApprovalRequest:
    """Another login's waiting request, as the park stores it."""
    if effect is None:
        effect = {"safety_level": level, "registered_level": level}
    return ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=_TENANT,
        principal_sub="another-login",
        principal_kind=kind,
        op_id=op_id,
        connector_id="deciderbox-1.x",
        params={},
        proposed_effect=effect,
        people_behind=people_behind,
        status="pending",
        rights_change=False,
    )


def _policy(text: str | None = None) -> ApprovePolicy:
    if text is None:
        return ApprovePolicy()
    parsed = parse_policy_file(text.encode())
    assert parsed.model is not None, parsed.mistakes
    return ApprovePolicy(None, document_of(parsed.model))


def _person(role: Role) -> Operator:
    """A second person with *role*, at a click in the web console."""
    return Operator(
        sub="second-person",
        raw_jwt="<jwt>",
        tenant_id=_TENANT,
        tenant_role=tenant_role_of(role),
        platform_admin=role == "Platform Admin",
        web_session=True,
    )


def _button_roles(request: ApprovalRequest, policy: ApprovePolicy) -> list[str]:
    """The roles for which the Approve button of *request* works for a second person."""
    rights = {role: approve_right(_person(role), request, policy=policy) for role in ROLES}
    return [role for role, right in rights.items() if right.may_approve]


def _assert_list(
    request: ApprovalRequest, policy: ApprovePolicy, roles: list[str], rule: str
) -> None:
    found = deciders_of(request, policy)
    assert (list(found.roles), found.rule, found.refusal) == (roles, rule, None)
    assert _button_roles(request, policy) == roles


def test_an_operation_that_needs_the_admin_role_names_no_operator() -> None:
    """The approve rule lets an Operator approve ``caution``; the operation's role does not."""
    assert role_floor_for(_ADMIN_ONLY_OP) == TenantRole.TENANT_ADMIN

    _assert_list(_request("caution", op_id=_ADMIN_ONLY_OP), _policy(), _ADMINS, ROLE_FLOOR_RULE)


@pytest.mark.parametrize(
    "effect",
    [
        pytest.param({}, id="no-card"),
        pytest.param({"safety_level": "caution"}, id="card-from-before-release-0.50"),
        pytest.param({"safety_level": "extreme", "registered_level": "caution"}, id="unknown"),
        pytest.param({"safety_level": None, "registered_level": "caution"}, id="null-level"),
        pytest.param({"safety_level": 3, "registered_level": "caution"}, id="wrong-type"),
        pytest.param({"safety_level": "Caution", "registered_level": "caution"}, id="upper-case"),
    ],
)
def test_a_card_without_a_known_level_counts_as_destructive(effect: dict[str, Any]) -> None:
    _assert_list(_request(effect=effect), _policy(), _ADMINS, "approve:admin_all")


@pytest.mark.parametrize(
    ("people_behind", "roles", "rule"),
    [
        pytest.param(
            [{"sub": "ann", "why": "registered"}],
            _ALL,
            "approve:operator_up_to_dangerous",
            id="a-person-behind-it",
        ),
        pytest.param(None, _ADMINS, "approve:admin_all", id="nobody-known"),
        pytest.param([], _ADMINS, "approve:admin_all", id="an-empty-list"),
    ],
)
@pytest.mark.parametrize("kind", ["agent", "service", "runner"])
def test_a_machine_login_with_nobody_known_behind_it_needs_an_admin(
    kind: str, people_behind: list[dict[str, str]] | None, roles: list[str], rule: str
) -> None:
    request = _request("caution", kind=kind, people_behind=people_behind)

    _assert_list(request, _policy(), roles, rule)


def test_a_stricter_entry_for_one_operation_counts_only_for_that_operation() -> None:
    policy = _policy(
        f"policy: v1\napprovals:\n  operations:\n    - {{op_id: {_OP}, approver: Platform Admin}}\n"
    )

    _assert_list(_request("caution"), policy, ["Platform Admin"], "approve:stricter_operation")
    _assert_list(
        _request("caution", op_id="deciderbox.other"),
        policy,
        _ALL,
        "approve:operator_up_to_dangerous",
    )


def test_a_stricter_level_entry_counts_only_at_its_level() -> None:
    policy = _policy("policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n")

    _assert_list(_request("dangerous"), policy, _ADMINS, "approve:stricter_level")
    _assert_list(_request("caution"), policy, _ALL, "approve:operator_up_to_dangerous")
    _assert_list(_request("destructive"), policy, _ADMINS, "approve:admin_all")


@pytest.mark.parametrize("level", ["safe", "caution", "dangerous", "destructive"])
def test_a_platform_admin_is_in_every_list_and_a_reader_in_none(level: str) -> None:
    for relation in RELATIONS:
        roles = roles_that_may_approve(level, relation=relation)
        assert roles[-1] == "Platform Admin", (level, relation)
        assert "Reader" not in roles
        assert set(roles) <= set(APPROVER_ROLES)


def test_the_relation_of_a_second_person_reads_only_the_request() -> None:
    assert second_person_relation(_request()) == "other_person"
    assert second_person_relation(_request(kind="agent")) == "unknown_requester"
    behind = [{"sub": "ann", "why": "registered"}]
    assert second_person_relation(_request(kind="agent", people_behind=behind)) == "any_agent"


@pytest.mark.parametrize("kind", ["user", "agent", "service", "runner"])
@pytest.mark.parametrize("behind", [None, [], [{"sub": "ann", "why": "registered"}]])
def test_the_relation_of_a_second_person_is_the_one_the_approve_works_out(
    kind: str, behind: list[dict[str, str]] | None
) -> None:
    """A login that did not ask and is not behind the request gets the same relation."""
    request = _request(kind=kind, people_behind=behind)
    assert second_person_relation(request) == approval_relation("a-second-person", request)


@pytest.mark.parametrize(
    ("minutes_left", "roles"),
    [(5, _ALL), (0, []), (-5, [])],
    ids=["before the deadline", "at the deadline", "after the deadline"],
)
def test_a_request_past_its_deadline_names_no_role(minutes_left: int, roles: list[str]) -> None:
    """The deadline check of the approve: at the deadline and after it, no role."""
    request = _request()
    request.expires_at = datetime.now(UTC) + timedelta(minutes=minutes_left)

    found = asyncio.run(who_may_decide(request, _policy()))

    expired = EXPIRED_REASON_MESSAGES[ApprovalExpiredReason.DEADLINE_PASSED]
    assert list(found.roles) == roles
    assert found.refusal == (None if roles else expired)
    # The roles alone, without the deadline, are the same in each case.
    assert list(deciders_of(request, _policy()).roles) == _ALL


def test_a_request_from_before_deadlines_counts_from_when_it_was_made() -> None:
    """No stored deadline: the request is past it when it is older than the default time."""
    request = _request()
    request.expires_at = None
    request.created_at = datetime.now(UTC) - timedelta(days=3650)

    found = asyncio.run(who_may_decide(request, _policy()))

    assert found.roles == ()
    assert found.refusal == EXPIRED_REASON_MESSAGES[ApprovalExpiredReason.DEADLINE_PASSED]


def test_the_roles_in_words() -> None:
    assert roles_in_words(_ALL) == "an Operator, an Admin or a Platform Admin"
    assert roles_in_words(_ADMINS) == "an Admin or a Platform Admin"
    assert roles_in_words(["Platform Admin"]) == "a Platform Admin"
    assert roles_in_words([]) == "nobody"
    assert role_with_article("Reader") == "a Reader"
