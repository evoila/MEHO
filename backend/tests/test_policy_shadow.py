# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The old policy evaluator does not run on an approval.

* The approve path does not ask the old evaluator and writes no
  ``policy_shadow_mismatch`` line.
* A stricter approve entry decides who may approve.
* A rule that decided has no shadow mark.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from structlog.testing import capture_logs

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations.approval_queue import ApprovePolicy
from meho_backplane.operations.approval_rights import approve_right
from meho_backplane.policy import shadow
from meho_backplane.policy.stamp import RuleStamp
from meho_backplane.settings import get_settings

_TENANT = uuid.UUID("00000000-0000-0000-0000-000000006042")
_OP_IDS = {
    "none": "POST:/vcenter/vm/{vm}/plain",
    "verb": "DELETE:/vcenter/vm/{vm}",
    "tag": "vmware.vm.wipe",
    "name": "vmware.vm.delete",
}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _principal_kind(kind: str) -> PrincipalKind:
    if kind.startswith("agent"):
        return PrincipalKind.AGENT
    return {
        "service": PrincipalKind.SERVICE,
        "runner": PrincipalKind.RUNNER,
    }.get(kind, PrincipalKind.USER)


def _operator(
    kind: str, grant: str = "none", *, role: TenantRole = TenantRole.OPERATOR
) -> Operator:
    return Operator(
        sub=f"{kind}:{grant}",
        raw_jwt="<jwt>",
        tenant_id=_TENANT,
        tenant_role=role,
        principal_kind=_principal_kind(kind),
        web_session=kind == "person_web",
    )


def _mismatches(logs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [e for e in logs if e.get("event") == "policy_shadow_mismatch"]


# ---------------------------------------------------------------------------
# The kept rule
# ---------------------------------------------------------------------------


def test_a_rule_that_decided_has_no_shadow_mark() -> None:
    stamp = RuleStamp(source="tenant_rule", rule_id="r1", text="t", policy_version=4, decided=True)
    assert stamp.label() == "tenant_rule:r1"
    assert stamp.as_json()["decided"] is True


# ---------------------------------------------------------------------------
# The approval side
# ---------------------------------------------------------------------------


def _request(*, requester: str, level: str) -> ApprovalRequest:
    return ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=_TENANT,
        principal_sub=requester,
        op_id=_OP_IDS["none"],
        status="pending",
        proposed_effect={"safety_level": level, "registered_level": level},
    )


@pytest.mark.parametrize("role", [TenantRole.OPERATOR, TenantRole.TENANT_ADMIN])
def test_a_stricter_entry_decides_who_approves(role: TenantRole) -> None:
    """The stored policy asks for an Admin at ``dangerous``.

    The approve rule refuses an Operator and allows an Admin, and no
    difference line is written.
    """
    document = {"policy": "v1", "approvals": {"levels": {"dangerous": "Admin"}}}
    policy = ApprovePolicy(tenant=document)
    with capture_logs() as logs:
        right = approve_right(
            _operator("person", "approver", role=role),
            _request(requester="someone-else", level="dangerous"),
            policy=policy,
        )
    assert right.may_approve is (role is TenantRole.TENANT_ADMIN)
    assert _mismatches(logs) == []


def test_the_approve_path_does_not_ask_the_old_evaluator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("the old evaluator ran")

    monkeypatch.setattr(shadow, "may_approve", boom)
    with capture_logs() as logs:
        right = approve_right(
            _operator("person"),
            _request(requester="other", level="caution"),
            policy=ApprovePolicy(),
        )
    assert right.may_approve is True
    assert _mismatches(logs) == []
