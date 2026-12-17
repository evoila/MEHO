# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""One approve rule decides who may approve a waiting request, through every door.

The expected answer of each cell comes from the approve table of the policy
plan (``tests/policy_plan/plan_tables.yaml``): every role, every level and
every relation of the person who approves to the request (their own, their
own agent's, any agent's, another person's, nobody known behind it). Each
cell is approved in the web console and over REST, as the command line
does, and the ``may_approve`` field of the approvals list gives the same
answer. The decision audit row of an approve names the rule, the approver's
role and relation, and the kind of caller. A refused attempt leaves the
request pending and writes no decision row; the audit row of the attempt
names the rule that refused and the kind of caller.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from typing import Any, Final
from unittest.mock import AsyncMock, patch

import pytest
from scripts.write_policy_plan_tables import load_plan

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations.approval_queue import (
    ApprovalGroupForbiddenError,
    approve_request,
)
from meho_backplane.operations.approval_rate_limit import TOO_MANY_APPROVAL_STEPS
from meho_backplane.ui.routes.approvals import step_limit
from meho_backplane.ui.routes.approvals.step_limit import StepRefusal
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
    store_tenant_policy,
)
from tests._oidc_jwt_helpers import mint_token

#: The rule of the approve rule that lets each role approve.
_RULE: Final[dict[str, str]] = {
    "Operator": "approve:operator_up_to_dangerous",
    "Admin": "approve:admin_all",
    "Platform Admin": "approve:admin_all",
}

#: The rule of the approve rule that refuses each role in the default table.
_REFUSED_RULE: Final[dict[str, str]] = {
    "Reader": "approve:reader_never",
    "Operator": "approve:operator_up_to_dangerous",
}

#: The kind of caller the decision row names for each door.
_CALLER_KIND: Final[dict[str, str]] = {"console": "person", "rest": "personal_agent"}


def _assert_refused_attempt(request_id: uuid.UUID, door: str, rule: str) -> None:
    """The request waits, no decision row exists, and the attempt's row names *rule*."""
    assert status_of(request_id) == "pending"
    assert decision_row(request_id) is None
    attempt = attempt_row(request_id, door)
    assert attempt is not None
    assert attempt.caller_kind == _CALLER_KIND[door]
    assert attempt.payload["approval_rule"] == rule


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with approve_env(monkeypatch):
        yield


def _request(level: str, relation: str, **extra: Any) -> uuid.UUID:
    """A waiting request at *level* whose relation to :data:`APPROVER` is *relation*."""
    if relation == "own":
        return park(level, principal_sub=APPROVER, **extra)
    if relation == "other_person":
        return park(level, principal_sub="another-person", **extra)
    behind = {
        "own_agent": [{"sub": APPROVER, "why": "registered"}],
        "any_agent": [{"sub": "another-person", "why": "registered"}],
        "unknown_requester": None,
    }[relation]
    return park(
        level, principal_sub="agent:cell-agent", principal_kind="agent", people_behind=behind
    )


def _table() -> list[Any]:
    plan = load_plan()
    relations = [relation["id"] for relation in plan["relations"]]
    cells = []
    for row in plan["approve"]:
        for relation in relations:
            yes = row[relation] == "yes"
            cells.append(
                pytest.param(
                    row["role"],
                    row["level"],
                    relation,
                    yes,
                    id=f"{row['role']}-{row['level']}-{relation}-{'yes' if yes else 'no'}".replace(
                        " ", "_"
                    ),
                )
            )
    return cells


_TABLE = _table()


def test_the_table_has_every_role_level_and_relation() -> None:
    assert len(_TABLE) == 4 * 4 * 5


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", ["console", "rest"])
@pytest.mark.parametrize(("role", "level", "relation", "yes"), _TABLE)
def test_each_cell_of_the_approve_table_through_each_door(
    door: str, role: str, level: str, relation: str, yes: bool
) -> None:
    request_id = _request(level, relation)
    approver = Approver(role)
    assert approver.listed_may_approve(request_id) is (yes if role != "Reader" else None)
    response = approver.approve(door, request_id)
    assert response.status_code in (200, 403), response.text
    assert status_of(request_id) == ("approved" if yes else "pending"), response.text
    row = decision_row(request_id)
    if not yes:
        _assert_refused_attempt(request_id, door, _REFUSED_RULE[role])
        return
    assert row is not None
    assert row.caller_kind == _CALLER_KIND[door]
    assert row.payload["approval_rule"] == _RULE[role]
    assert row.payload["approver_role"] == role
    assert row.payload["approver_relation"] == relation


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_a_reader_over_the_click_limit_gets_403_and_the_row_names_the_rule(
    decision: str,
) -> None:
    """The count refuses every click; the Reader still gets 403 and the attempt names the rule.

    The role check runs before the count, so the answer shows no part of
    the request. The audit row of the attempt names ``approve:reader_never``.
    """
    request_id = _request("safe", "own")
    over = StepRefusal(status_code=429, text=TOO_MANY_APPROVAL_STEPS, retry_after_seconds=30)
    counted = AsyncMock(return_value=over)
    with patch(f"{step_limit.__name__}.refuse_decision", counted):
        response = getattr(Approver("Reader"), decision)("console", request_id)

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "insufficient_role"}
    assert counted.await_count == 0
    for shown in (str(request_id), "<dialog", TOO_MANY_APPROVAL_STEPS):
        assert shown not in response.text
    assert status_of(request_id) == "pending"
    assert decision_row(request_id) is None
    attempt = attempt_row(request_id, "console", decision)
    assert attempt is not None
    assert attempt.caller_kind == "person"
    assert attempt.payload["approval_rule"] == "approve:reader_never"


# -- the stricter entries of the stored policy files ---------------------------


_STRICTER_LEVEL = "policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n"
_STRICTER_OPERATION = (
    "policy: v1\napprovals:\n  operations:\n"
    "    - {op_id: approvebox.change, approver: Platform Admin}\n"
)


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", ["console", "rest"])
@pytest.mark.parametrize(
    ("role", "yes"), [("Operator", False), ("Admin", True), ("Platform Admin", True)]
)
def test_a_stricter_level_entry_asks_for_an_admin_at_dangerous(
    door: str, role: str, yes: bool
) -> None:
    store_tenant_policy(_STRICTER_LEVEL)
    request_id = _request("dangerous", "other_person")
    approver = Approver(role)
    assert approver.listed_may_approve(request_id) is yes
    approver.approve(door, request_id)
    if not yes:
        _assert_refused_attempt(request_id, door, "approve:stricter_level")
        return
    assert status_of(request_id) == "approved"
    row = decision_row(request_id)
    assert row is not None
    assert row.caller_kind == _CALLER_KIND[door]
    assert row.payload["approval_rule"] == "approve:stricter_level"


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", ["console", "rest"])
@pytest.mark.parametrize(
    ("role", "yes"), [("Operator", False), ("Admin", False), ("Platform Admin", True)]
)
def test_an_operation_entry_asks_for_its_role(door: str, role: str, yes: bool) -> None:
    store_tenant_policy(_STRICTER_OPERATION)
    request_id = _request("caution", "other_person")
    approver = Approver(role)
    assert approver.listed_may_approve(request_id) is yes
    approver.approve(door, request_id)
    if not yes:
        _assert_refused_attempt(request_id, door, "approve:stricter_operation")
        return
    assert status_of(request_id) == "approved"
    row = decision_row(request_id)
    assert row is not None
    assert row.caller_kind == _CALLER_KIND[door]
    assert row.payload["approval_rule"] == "approve:stricter_operation"


# -- named cases -----------------------------------------------------------------


@pytest.mark.usefixtures("env")
def test_a_machine_login_never_approves() -> None:
    request_id = _request("safe", "other_person")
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
            f"/api/v1/approvals/{request_id}/approve",
            json={"params": PARAMS},
            headers={"Authorization": f"Bearer {agent}"},
        )
    assert response.status_code == 403, response.text
    assert status_of(request_id) == "pending"
    assert decision_row(request_id) is None
    attempt = attempt_row(request_id, "rest")
    assert attempt is not None
    assert attempt.payload["approval_rule"] == "floor:agent_never_approves"
    # The same row says that a machine login tried, next to the rule.
    assert attempt.caller_kind == "service_agent"


@pytest.mark.usefixtures("env")
def test_an_operator_refused_for_an_agents_destructive_request_is_told_to_ask_an_admin() -> None:
    request_id = _request("destructive", "any_agent")
    response = Approver("Operator").approve("rest", request_id)
    assert response.status_code == 403
    detail = response.json()["detail"]
    assert "approve:operator_up_to_dangerous" in detail
    assert "Only an Admin or a Platform Admin may approve it" in detail
    assert status_of(request_id) == "pending"


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize(("role", "yes"), [("Operator", False), ("Admin", True)])
def test_a_service_logins_caution_request_with_nobody_known_behind_it_needs_an_admin(
    role: str, yes: bool
) -> None:
    request_id = park(
        "caution", principal_sub="svc:cell-bot", principal_kind="service", people_behind=None
    )
    Approver(role).approve("rest", request_id)
    assert status_of(request_id) == ("approved" if yes else "pending")


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", ["console", "rest"])
def test_an_operator_approves_their_own_dangerous_request(door: str) -> None:
    request_id = _request("dangerous", "own")
    Approver("Operator").approve(door, request_id)
    assert status_of(request_id) == "approved"


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("level", ["caution", "dangerous"])
def test_an_operator_approves_their_own_agents_request_in_the_console(level: str) -> None:
    request_id = _request(level, "own_agent")
    Approver("Operator").approve("console", request_id)
    assert status_of(request_id) == "approved"


@pytest.mark.usefixtures("env")
def test_a_request_with_no_level_is_not_approved_by_an_operator() -> None:
    request_id = park("not-a-level", principal_sub="another-person", registered="caution")
    Approver("Operator").approve("rest", request_id)
    assert status_of(request_id) == "pending"


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize(("role", "yes"), [("Operator", False), ("Admin", True)])
def test_a_card_made_before_0_50_counts_as_destructive(role: str, yes: bool) -> None:
    request_id = park("caution", principal_sub="another-person", no_registered_level=True)
    Approver(role).approve("rest", request_id)
    assert status_of(request_id) == ("approved" if yes else "pending")


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize(
    ("role", "high_risk"), [("Operator", False), ("Admin", True), ("Platform Admin", True)]
)
def test_the_decision_row_records_the_role_and_the_relation_and_keeps_the_high_risk_key(
    role: str, high_risk: bool
) -> None:
    """``approver_may_approve_high_risk`` keeps its meaning: the approver is an admin."""
    request_id = _request("caution", "own_agent")
    Approver(role).approve("console", request_id)
    row = decision_row(request_id)
    assert row is not None
    assert row.payload["approver_role"] == role
    assert row.payload["approver_relation"] == "own_agent"
    assert row.payload["approver_may_approve_high_risk"] is high_risk


@pytest.mark.usefixtures("env")
def test_a_reader_with_the_approver_flag_approves_nothing() -> None:
    request_id = _request("safe", "other_person")
    reader = Operator(
        sub=APPROVER,
        raw_jwt="<test-raw-jwt>",
        tenant_id=TENANT,
        tenant_role=TenantRole.READ_ONLY,
        principal_kind=PrincipalKind.USER,
        approver=True,
    )

    async def _do() -> None:
        async with get_sessionmaker()() as session:
            await approve_request(session, request_id, operator=reader, params=PARAMS)

    with pytest.raises(ApprovalGroupForbiddenError, match="approve:reader_never"):
        asyncio.run(_do())
    assert status_of(request_id) == "pending"
