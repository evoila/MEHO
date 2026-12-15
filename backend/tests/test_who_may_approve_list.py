# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The list of who may approve is the answer of the one approve rule, on every surface.

For each risk level and each relation of the person who approves to the
request (their own, their own agent's, any agent's, another person's,
nobody known behind it), with the default policy and with one stricter
entry (``approvals.levels.dangerous: Admin``):

* the roles ``meho policy explain`` lists for the request,
* the roles for which the Approve button works (the answer of the function
  the button asks, for a person of each role), and
* the roles the request window of the web console names

are the same set, and it is the set the approve table of the policy plan
gives (``tests/policy_plan/plan_tables.yaml``).

One more case: a ``caution`` operation whose call counts as ``dangerous``
(it carries the approval mark and leaves out a fact), with a stored entry
that asks for an Admin at ``dangerous``. The list follows the level in
force of the call, the level its approval card shows, not the operation's
own level.

Fixture values are made up.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from typing import Any, Final
from unittest.mock import AsyncMock

import pytest
from scripts.write_policy_plan_tables import load_plan

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations.approval_queue import load_approve_policy
from meho_backplane.operations.approval_rights import approve_right
from meho_backplane.policy.approve_rule import roles_in_words
from meho_backplane.policy.explain import CallQuestion, explain_call, explain_request
from tests._approve_rule_helpers import (
    APPROVER,
    ROLE_CLAIMS,
    TENANT,
    Approver,
    approve_env,
    park,
    store_tenant_policy,
    window_row,
)
from tests._own_approval_cases import (
    CONNECTOR,
    OPERATOR_TOKEN,
    embedding_service,
    op,
    register,
)

_PLAN: Final = load_plan()
_ROLES: Final[list[str]] = list(_PLAN["roles"])
_LEVELS: Final = ("safe", "caution", "dangerous", "destructive")
_RELATIONS: Final[list[str]] = [relation["id"] for relation in _PLAN["relations"]]

#: The one stricter entry of these tests, and the level and role it names.
_STRICTER: Final = "policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n"
_STRICTER_LEVEL: Final = "dangerous"
_STRICTER_ROLE: Final = "Admin"

#: The roles that open the request window, one per cell in turn.
_VIEWERS: Final = ("Operator", "Admin", "Platform Admin")


def _plan_roles(level: str, relation: str, *, stricter: bool) -> list[str]:
    """The roles the plan lets approve, the lowest first; *stricter* adds the one entry."""
    roles = [
        row["role"] for row in _PLAN["approve"] if row["level"] == level and row[relation] == "yes"
    ]
    if stricter and level == _STRICTER_LEVEL:
        roles = [r for r in roles if _ROLES.index(r) >= _ROLES.index(_STRICTER_ROLE)]
    return roles


def _cells() -> list[Any]:
    cells = []
    for stricter in (False, True):
        for level in _LEVELS:
            for relation in _RELATIONS:
                viewer = _VIEWERS[len(cells) % len(_VIEWERS)]
                policy = "stricter" if stricter else "default"
                cells.append(
                    pytest.param(
                        level,
                        relation,
                        stricter,
                        viewer,
                        id=f"{policy}-{level}-{relation}-seen_by_{viewer}".replace(" ", "_"),
                    )
                )
    return cells


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with approve_env(monkeypatch):
        yield


def _request(level: str, relation: str) -> uuid.UUID:
    """A waiting request at *level* whose relation to :data:`APPROVER` is *relation*."""
    if relation == "own":
        return park(level, principal_sub=APPROVER)
    if relation == "other_person":
        return park(level, principal_sub="another-person")
    behind = {
        "own_agent": [{"sub": APPROVER, "why": "registered"}],
        "any_agent": [{"sub": "another-person", "why": "registered"}],
        "unknown_requester": None,
    }[relation]
    return park(
        level, principal_sub="agent:cell-agent", principal_kind="agent", people_behind=behind
    )


def _person(role: str) -> Operator:
    """:data:`APPROVER` with *role*, at a click in the web console."""
    tenant_role, platform_admin = ROLE_CLAIMS[role]
    return Operator(
        sub=APPROVER,
        raw_jwt="<jwt>",
        tenant_id=TENANT,
        tenant_role=TenantRole(tenant_role),
        platform_admin=platform_admin,
        web_session=True,
    )


def _button_roles(request_id: uuid.UUID) -> list[str]:
    """The roles for which the Approve button of *request_id* works for :data:`APPROVER`."""

    async def _do() -> list[str]:
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            policy = await load_approve_policy(TENANT, session)
            return [
                role
                for role in _ROLES
                if approve_right(_person(role), row, policy=policy).may_approve
            ]

    return asyncio.run(_do())


def _explain_roles(request_id: uuid.UUID) -> list[str]:
    answer = asyncio.run(explain_request(tenant_id=TENANT, request_id=request_id))
    assert answer.request is not None
    return answer.request.approvers.roles


def test_the_cells_cover_every_level_and_relation_with_both_policies() -> None:
    assert len(_cells()) == 2 * len(_LEVELS) * len(_RELATIONS)
    assert _RELATIONS == ["own", "own_agent", "any_agent", "other_person", "unknown_requester"]


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize(("level", "relation", "stricter", "viewer"), _cells())
def test_explain_the_button_and_the_window_give_the_list_of_the_plan(
    level: str, relation: str, stricter: bool, viewer: str
) -> None:
    if stricter:
        store_tenant_policy(_STRICTER)
    request_id = _request(level, relation)
    plan = _plan_roles(level, relation, stricter=stricter)
    assert "Platform Admin" in plan and "Reader" not in plan

    assert _explain_roles(request_id) == plan
    assert _button_roles(request_id) == plan

    response = Approver(viewer).open(request_id)
    assert response.status_code == 200, response.text
    words = roles_in_words(plan)
    assert window_row(response.text, "data-approval-who-can-approve") == (
        f"{words[0].upper()}{words[1:]}."
    )
    button_works = 'data-approve-right="yes"' in response.text
    assert button_works is (viewer in plan)


# --- The level in force of a call, in the answer of explain for the call --------------------

_RAISED_OP: Final = op("raised")


@pytest.fixture
def embedding() -> AsyncMock:
    return embedding_service()


async def _explain_the_raised_call() -> Any:
    return await explain_call(
        CallQuestion(
            asker=OPERATOR_TOKEN.operator(), me=True, connector_id=CONNECTOR, op_id=_RAISED_OP
        )
    )


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize(
    ("policy", "roles", "rule"),
    [
        pytest.param(
            None,
            ["Operator", "Admin", "Platform Admin"],
            "approve:operator_up_to_dangerous",
            id="default-policy",
        ),
        pytest.param(
            _STRICTER, ["Admin", "Platform Admin"], "approve:stricter_level", id="stricter-entry"
        ),
    ],
)
def test_the_list_of_a_raised_call_follows_the_level_in_force(
    embedding: AsyncMock, policy: str | None, roles: list[str], rule: str
) -> None:
    # The approval mark on an operation that leaves out a fact: the call counts as dangerous.
    asyncio.run(register(embedding, _RAISED_OP, "caution", requires_approval=True))
    if policy is not None:
        store_tenant_policy(policy)

    answer = asyncio.run(_explain_the_raised_call())

    assert answer.answer == "wait", answer
    # The operation's own level stays ``caution``; the call counts as ``dangerous``.
    assert answer.classification is not None
    assert answer.classification.risk_level == "caution"
    assert answer.approvers is not None
    assert answer.approvers.roles == roles
    assert answer.approvers.rule == rule
    assert answer.approvers.reason is None
    # The entry is for ``dangerous`` only: a call that stays ``caution`` keeps the default.
    assert _plan_roles("caution", "other_person", stricter=policy is not None) == [
        "Operator",
        "Admin",
        "Platform Admin",
    ]
