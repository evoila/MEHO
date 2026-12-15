# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The one approve rule also decides who may reject a waiting request.

A person whom the rule refuses for an approve is refused for a reject too,
through the web console and over REST. The request stays pending, no
decision row is written, and the audit row of the attempt names the rule
that refused and the kind of caller. A person the rule allows rejects the
request. The person who asked takes their own request back with withdraw.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Final

import pytest

from tests._approve_rule_helpers import (
    APPROVER,
    Approver,
    approve_env,
    attempt_row,
    decision_row,
    park,
    status_of,
    store_tenant_policy,
)

_CALLER_KIND: Final[dict[str, str]] = {"console": "person", "rest": "personal_agent"}
_STRICTER_LEVEL: Final = "policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with approve_env(monkeypatch):
        yield


def _assert_refused(request_id: uuid.UUID, door: str, rule: str) -> None:
    assert status_of(request_id) == "pending"
    assert decision_row(request_id) is None
    attempt = attempt_row(request_id, door, "reject")
    assert attempt is not None
    assert attempt.caller_kind == _CALLER_KIND[door]
    assert attempt.payload["approval_rule"] == rule


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", ["console", "rest"])
def test_an_operator_may_not_reject_another_persons_destructive_request(door: str) -> None:
    request_id = park("destructive", principal_sub="another-person")

    response = Approver("Operator").reject(door, request_id)

    _assert_refused(request_id, door, "approve:operator_up_to_dangerous")
    assert "You cannot reject this destructive change" in response.text
    assert "Only an Admin or a Platform Admin may approve or reject it" in response.text
    if door == "rest":
        assert response.status_code == 403
        assert response.json()["detail"].startswith("approval_group_required: ")


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", ["console", "rest"])
@pytest.mark.parametrize("role", ["Admin", "Platform Admin"])
def test_an_admin_rejects_another_persons_destructive_request(door: str, role: str) -> None:
    request_id = park("destructive", principal_sub="another-person")

    Approver(role).reject(door, request_id)

    assert status_of(request_id) == "rejected"
    row = decision_row(request_id)
    assert row is not None
    assert row.payload["decision"] == "rejected"
    assert row.caller_kind == _CALLER_KIND[door]


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", ["console", "rest"])
def test_an_operator_rejects_another_persons_dangerous_request(door: str) -> None:
    request_id = park("dangerous", principal_sub="another-person")
    Approver("Operator").reject(door, request_id)
    assert status_of(request_id) == "rejected"


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", ["console", "rest"])
@pytest.mark.parametrize(("role", "yes"), [("Operator", False), ("Admin", True)])
def test_a_stricter_level_entry_also_decides_who_may_reject(
    door: str, role: str, yes: bool
) -> None:
    store_tenant_policy(_STRICTER_LEVEL)
    request_id = park("dangerous", principal_sub="another-person")

    Approver(role).reject(door, request_id)

    if yes:
        assert status_of(request_id) == "rejected"
    else:
        _assert_refused(request_id, door, "approve:stricter_level")


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", ["console", "rest"])
def test_a_reader_rejects_nothing(door: str) -> None:
    request_id = park("safe", principal_sub="another-person")
    Approver("Reader").reject(door, request_id)
    _assert_refused(request_id, door, "approve:reader_never")


@pytest.mark.usefixtures("env")
def test_an_operator_refused_for_their_own_destructive_request_withdraws_it() -> None:
    request_id = park("destructive", principal_sub=APPROVER)
    operator = Approver("Operator")

    refused = operator.reject("rest", request_id)

    assert refused.status_code == 403
    assert refused.json()["detail"].startswith("self_approval_forbidden: ")
    assert "You cannot reject your own destructive change" in refused.json()["detail"]
    _assert_refused(request_id, "rest", "approve:operator_up_to_dangerous")

    withdrawn = operator.rest(f"/api/v1/approvals/{request_id}/withdraw", body={"reason": "mine"})
    assert withdrawn.status_code == 200, withdrawn.text
    assert status_of(request_id) == "withdrawn"
