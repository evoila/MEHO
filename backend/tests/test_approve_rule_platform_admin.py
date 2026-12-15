# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A platform admin approves as the highest role in every tenant, whatever their group there.

A platform admin whose role group in the tenant is Operator or Reader
approves every level and every relation, their own request too, through
the web console and over REST. The decision row names the role
``Platform Admin`` and the rule ``approve:admin_all``. The approvals list
says ``may_approve`` for them, and the approvals route check lets them in.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import HTTPException

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.rbac import require_approvals_access
from tests._approve_rule_helpers import (
    APPROVER,
    TENANT,
    Approver,
    approve_env,
    decision_row,
    park,
    status_of,
)

_GROUPS = {"Operator group": "operator", "Reader group": "read_only"}
_LEVELS = ["safe", "caution", "dangerous", "destructive"]
_RELATIONS = ["own", "own_agent", "any_agent", "other_person", "unknown_requester"]


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with approve_env(monkeypatch):
        yield


class _PlatformAdmin(Approver):
    """A platform admin whose role group in the tenant is *tenant_role*."""

    def __init__(self, tenant_role: str) -> None:
        super().__init__("Platform Admin")
        self.tenant_role = tenant_role

    def _claims(self) -> dict[str, Any]:
        return {
            "sub": self.sub,
            "tenant_id": str(TENANT),
            "tenant_role": self.tenant_role,
            "platform_admin": True,
        }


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


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize("door", ["console", "rest"])
@pytest.mark.parametrize("relation", _RELATIONS)
@pytest.mark.parametrize("level", _LEVELS)
@pytest.mark.parametrize("group", list(_GROUPS))
def test_a_platform_admin_with_a_lower_group_approves_every_cell(
    group: str, level: str, relation: str, door: str
) -> None:
    request_id = _request(level, relation)
    approver = _PlatformAdmin(_GROUPS[group])

    assert approver.listed_may_approve(request_id) is True
    response = approver.approve(door, request_id)

    assert response.status_code == 200, response.text
    assert status_of(request_id) == "approved", response.text
    row = decision_row(request_id)
    assert row is not None
    assert row.payload["approver_role"] == "Platform Admin"
    assert row.payload["approval_rule"] == "approve:admin_all"
    assert row.payload["approver_relation"] == relation
    assert row.payload["approver_may_approve_high_risk"] is True


@pytest.mark.usefixtures("env")
@pytest.mark.parametrize(
    ("approver", "high_risk"),
    [
        pytest.param(_PlatformAdmin("operator"), True, id="platform-admin-in-the-operator-group"),
        pytest.param(Approver("Operator"), False, id="operator"),
    ],
)
def test_the_high_risk_key_is_true_for_a_platform_admin_and_keeps_its_value_for_an_operator(
    approver: Approver, high_risk: bool
) -> None:
    """Both approve another person's ``dangerous`` request; only the key differs.

    The run after an approval reads ``approver_may_approve_high_risk`` when
    the level of the call rose. A platform admin counts as the highest role
    in every tenant, so the key is true. For an Operator it stays false.
    """
    request_id = _request("dangerous", "other_person")

    response = approver.approve("console", request_id)

    assert response.status_code == 200, response.text
    assert status_of(request_id) == "approved"
    row = decision_row(request_id)
    assert row is not None
    assert row.payload["approver_may_approve_high_risk"] is high_risk


def _person(tenant_role: TenantRole, *, platform_admin: bool) -> Operator:
    return Operator(
        sub="route-check-person",
        name="Route check",
        email=None,
        raw_jwt="-".join(("route", "check", "token")),
        tenant_id=TENANT,
        tenant_role=tenant_role,
        platform_admin=platform_admin,
        principal_kind=PrincipalKind.USER,
    )


def test_the_approvals_route_check_lets_a_platform_admin_with_the_reader_group_in() -> None:
    """The same check guards the approvals pages, sensor acknowledgements and policy explain."""
    admin = _person(TenantRole.READ_ONLY, platform_admin=True)
    assert admin.effective_tenant_role is TenantRole.TENANT_ADMIN
    assert require_approvals_access(admin) is admin

    reader = _person(TenantRole.READ_ONLY, platform_admin=False)
    assert reader.effective_tenant_role is TenantRole.READ_ONLY
    with pytest.raises(HTTPException) as refused:
        require_approvals_access(reader)
    assert refused.value.status_code == 403
