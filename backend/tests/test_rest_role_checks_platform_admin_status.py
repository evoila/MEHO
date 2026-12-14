# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The status answer gives a Platform Admin the answer of an Admin of the tenant.

``GET /api/v1/health`` and the MCP tool ``meho_status`` read the role every
role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`) in
two places:

* The credential check (a login to the credential backend as the caller,
  and one secret read) runs for a caller with the Operator role or higher.
  A Platform Admin holds that role in every tenant.
* The field ``operator.tenant_role`` shows the role MEHO decides with:
  ``tenant_admin`` for a Platform Admin. The ``tenants`` list keeps the
  role group of the person in each tenant.

Each request goes through the real REST route or ``tools/call`` on
``POST /mcp``, with a signed token. The two steps that talk to the
credential backend are replaced by a recorder, so a test shows that the
check runs or does not run, not what the backend answers.

Controls: a Reader who is no Platform Admin, and an agent login and a
service login with the platform admin claim, keep the answer of their
group. An agent run that a Platform Admin starts shows the role of the run.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

import meho_backplane.api.v1.health as health_module
from meho_backplane.auth.delegation import actor_delegation, delegated_operator
from meho_backplane.auth.operator import Operator, RoleGroup, TenantMembership, TenantRole
from tests._hard_to_undo_helpers import TENANT
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests._shared_role_check_logins import MACHINE_LOGINS, Login, rest
from tests.test_mcp_tool_meho_status_vault_role import _patch_vault_steps
from tests.test_rest_role_checks_platform_admin import AS_AN_ADMIN

_HEALTH = "/api/v1/health"
_LIVE = "/api/v1/health/live"
_CHECKED = {"reachable": True, "read_ok": True, "checked": True, "detail": "version=3"}
_NOT_CHECKED = {
    "reachable": False,
    "read_ok": False,
    "checked": False,
    "detail": "not checked: needs the operator role",
}


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with doors_env(monkeypatch):
        seed_tenant()
        yield


def _status_tool(login: Login) -> dict[str, Any]:
    """The answer of ``meho_status`` for *login*."""
    answer = login.call("meho_status", {})
    assert answer["result"]["isError"] is False, answer
    status: dict[str, Any] = json.loads(answer["result"]["content"][0]["text"])
    return status


# -- the credential check ---------------------------------------------------------


def _backend_answers(monkeypatch: pytest.MonkeyPatch) -> list[tuple[Any, ...]]:
    """The credential backend answers; gives the calls of the check, one for each run."""
    answer = health_module.VaultStatus(reachable=True, read_ok=True, detail="version=3")
    return _patch_vault_steps(monkeypatch, answer)["_probe_vault_federation"].calls


def _backend_must_not_be_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    """A login to the credential backend, or a secret read, fails the test."""
    _patch_vault_steps(monkeypatch)


@pytest.mark.parametrize(("group", "platform_admin"), AS_AN_ADMIN)
def test_the_credential_check_runs_for_a_platform_admin_as_for_an_admin(
    group: str, platform_admin: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _backend_answers(monkeypatch)
    login = Login(group, platform_admin=platform_admin)

    over_rest = rest(login, "GET", _HEALTH)
    over_mcp = _status_tool(login)

    assert over_rest.status_code == 200, over_rest.text
    assert over_rest.json()["vault"] == _CHECKED
    assert over_mcp["vault"] == _CHECKED
    assert [call[0].sub for call in calls] == [login.sub, login.sub]


def test_the_credential_check_does_not_run_for_a_reader_who_is_no_platform_admin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _backend_must_not_be_asked(monkeypatch)
    login = Login("Readers")

    over_rest = rest(login, "GET", _HEALTH)
    over_mcp = _status_tool(login)

    assert (over_rest.status_code, over_rest.json()) == (403, {"detail": "insufficient_role"})
    assert over_mcp["vault"] == _NOT_CHECKED


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_the_credential_check_does_not_run_for_a_machine_login_in_the_readers_group(
    column: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _backend_must_not_be_asked(monkeypatch)
    login = Login("Readers", column=column, platform_admin=True)

    over_rest = rest(login, "GET", _HEALTH)
    over_mcp = _status_tool(login)

    assert (over_rest.status_code, over_rest.json()) == (403, {"detail": "insufficient_role"})
    assert over_mcp["vault"] == _NOT_CHECKED


# -- the role that the status answer shows ----------------------------------------


class _Member(Login):
    """A login whose token lists its tenants, with its role group in each."""

    def _claims(self, *, mcp: bool) -> dict[str, Any]:
        claims = super()._claims(mcp=mcp)
        listed = {"meho_tenants": [f"{TENANT}:cells:{self.role}"]}
        claims["extra_claims"] = {**claims.get("extra_claims", {}), **listed}
        return claims


def _entry(role: str) -> dict[str, Any]:
    """The entry of the tenant in the ``tenants`` list of the status answer."""
    return {"tenant_id": str(TENANT), "name": "cells", "tenant_role": role, "current": True}


def _shown(identity: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    return identity["tenant_role"], identity["tenants"]


@pytest.mark.parametrize(
    ("group", "role_of_the_group"), [("Readers", "read_only"), ("Operators", "operator")]
)
def test_the_status_answer_shows_a_platform_admin_the_role_meho_decides_with(
    group: str, role_of_the_group: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _backend_answers(monkeypatch)
    login = _Member(group, platform_admin=True)
    expected = ("tenant_admin", [_entry(role_of_the_group)])

    health = rest(login, "GET", _HEALTH)
    live = rest(login, "GET", _LIVE)
    tenant_info = login.read(f"meho://tenant/{TENANT}/info")

    assert (health.status_code, live.status_code) == (200, 200), health.text
    assert _shown(health.json()["operator"]) == expected
    assert _shown(live.json()["operator"]) == expected
    assert _shown(_status_tool(login)["operator"]) == expected
    info = json.loads(tenant_info["result"]["contents"][0]["text"])
    assert info["operator_role"] == "tenant_admin"


def test_the_status_answer_shows_an_admin_and_a_reader_their_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _backend_answers(monkeypatch)
    admin, reader = _Member("Admins"), _Member("Readers")

    of_the_admin = rest(admin, "GET", _HEALTH)
    of_the_reader = rest(reader, "GET", _LIVE)

    assert _shown(of_the_admin.json()["operator"]) == ("tenant_admin", [_entry("tenant_admin")])
    assert _shown(of_the_reader.json()["operator"]) == ("read_only", [_entry("read_only")])
    assert _shown(_status_tool(reader)["operator"]) == ("read_only", [_entry("read_only")])


@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_the_status_answer_shows_a_machine_login_with_the_claim_its_own_role(
    column: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _backend_must_not_be_asked(monkeypatch)
    login = Login("Readers", column=column, platform_admin=True)

    live = rest(login, "GET", _LIVE)

    assert live.status_code == 200, live.text
    assert live.json()["operator"]["tenant_role"] == "read_only"
    assert _status_tool(login)["operator"]["tenant_role"] == "read_only"


def test_an_agent_run_of_a_platform_admin_shows_the_role_of_the_run() -> None:
    """No door starts an agent run without a model, so the status block itself is built."""
    other_tenant = uuid.uuid4()
    person = Operator(
        sub="person-readers-platform-admin",
        name=None,
        email=None,
        raw_jwt="made-up-token",
        tenant_id=TENANT,
        tenant_role=TenantRole.READ_ONLY,
        platform_admin=True,
        tenants=(
            TenantMembership(tenant_id=TENANT, name="cells", group=RoleGroup.READERS),
            TenantMembership(tenant_id=other_tenant, name="other", group=RoleGroup.ADMINS),
        ),
    )

    own = health_module._operator_identity(person)
    with actor_delegation("agent:cell-helper"):
        in_the_run = health_module._operator_identity(delegated_operator(person))

    assert own.tenant_role is TenantRole.TENANT_ADMIN
    assert [entry.tenant_role for entry in own.tenants] == [
        TenantRole.READ_ONLY,
        TenantRole.TENANT_ADMIN,
    ]
    assert in_the_run.tenant_role is TenantRole.READ_ONLY
    assert [entry.tenant_role for entry in in_the_run.tenants] == [
        TenantRole.READ_ONLY,
        TenantRole.READ_ONLY,
    ]
