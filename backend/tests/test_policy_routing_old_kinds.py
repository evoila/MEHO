# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The old group kinds ``SA-Operators`` and ``Approvers`` at login and at the click.

* The old login group is read only from the group itself, never from a
  sub-group, and never for a machine login.
* Old kinds stored on a waiting request change nothing: the one approve
  rule decides.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest

from meho_backplane.auth.jwt import _operator_from_claims
from meho_backplane.auth.operator import Operator
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations.approval_queue import ApprovePolicy
from meho_backplane.operations.approval_rights import approve_right
from meho_backplane.settings import get_settings
from tests.test_approval_group_rules import _OTHER
from tests.test_approval_rights import _row

_TENANT = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    for name in ("JWT_SELF_APPROVER_GROUP", "JWT_TENANTS_CLAIM_NAME", "JWT_ROLE_GROUPS"):
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _login(claims: dict[str, Any]) -> Operator:
    return _operator_from_claims({"sub": _OTHER, **claims}, "raw.jwt.token", get_settings())


def _flat(role: str, group: str) -> Operator:
    return _login({"tenant_id": str(_TENANT), "tenant_role": role, "groups": [group]})


def _listed(group: str) -> Operator:
    return _login({"meho_tenants": [f"{_TENANT}:lab-a:{group}"]})


#: People by how they sign in.
_PEOPLE: dict[str, Any] = {
    "operator, tenant list": lambda: _listed("Operators"),
    "operator, groups claim": lambda: _flat("operator", "MEHO-Operators"),
    "sa member, tenant list": lambda: _listed("SA-Operators"),
    "sa member, groups claim": lambda: _flat("operator", "MEHO-SA-Operators"),
    "sa member, groups claim with a slash": lambda: _flat("operator", "/meho-sa-operators"),
    "approvers member, tenant list": lambda: _listed("Approvers"),
    "approvers member, groups claim": lambda: _flat("read_only", "MEHO-Approvers"),
    "admin, tenant list": lambda: _listed("Admins"),
    "reader, tenant list": lambda: _listed("Readers"),
}


def _waiting(level: str, kinds: list[str], rule: str = "tenant:routing[0]") -> ApprovalRequest:
    row = _row(level)
    row.approver_roles = kinds
    row.approver_rule = rule
    return row


def _may(person: str, level: str, kinds: list[str]) -> bool:
    return approve_right(
        _PEOPLE[person](), _waiting(level, kinds), policy=ApprovePolicy()
    ).may_approve


@pytest.mark.parametrize(
    "person",
    [
        "sa member, tenant list",
        "sa member, groups claim",
        "sa member, groups claim with a slash",
    ],
)
def test_a_member_of_the_old_group_approves_with_old_kinds_stored(person: str) -> None:
    assert _may(person, "caution", ["SA-Operators", "Admins"]) is True


def test_a_sub_group_of_the_old_group_does_not_match() -> None:
    operator = _flat("operator", "/MEHO-SA-Operators/team-a")

    assert operator.old_group is None


def test_a_machine_login_has_no_old_group() -> None:
    agent = _login(
        {
            "tenant_id": str(_TENANT),
            "tenant_role": "operator",
            "principal_kind": "agent",
            "groups": ["MEHO-SA-Operators"],
        }
    )

    assert agent.old_group is None
