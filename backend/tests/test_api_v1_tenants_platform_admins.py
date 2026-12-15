# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``GET /api/v1/tenants/platform-admins`` gives the number of platform admins.

``meho doctor`` reads it for its line "second admin". Only an Admin of the
tenant or a platform admin may call the route. The health answer and
``meho_status`` keep their fields: the number is not in them. The note on a
waiting change that can change the approval sign-in counts the people behind
an agent like the person who asked, and the count skips a member whose id is
only spaces.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from meho_backplane.api.v1.health import VaultStatus, build_health_response
from meho_backplane.api.v1.tenants import router
from meho_backplane.auth.approval_sign_in_flow import ApprovalSignInStatus
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.tenant_admins import only_admin_note, platform_admin_count
from meho_backplane.middleware import verify_jwt_and_bind
from meho_backplane.operations import approval_sign_in_writes
from meho_backplane.operations.approval_queue import rights_change_note
from tests.test_api_v1_approvals_fresh_sign_in import _settings_env  # noqa: F401 -- autouse
from tests.test_auth_tenant_admins import (  # noqa: F401 -- _admin_client_env is autouse
    _ADMIN_A,
    _ADMIN_B,
    _RIGHTS_OP,
    _TENANT,
    _admin_client_env,
    _admins_group,
    _grant_op,
    _mount,
    _platform_group,
    _request,
    _user,
)

_ROUTE = "/api/v1/tenants/platform-admins"
_PLATFORM_P = "user-platform-p"
_PLATFORM_Q = "user-platform-q"
_AGENT = "service-account-agent"

#: The fields of the health answer and of its ``approvals`` part, as on ``main``.
_HEALTH_FIELDS = {
    "agent_model_spend",
    "approvals",
    "connector_packages",
    "db",
    "features",
    "granted_scopes",
    "mcp_protocol_version",
    "mcp_session_id_capture",
    "operation_catalog",
    "operator",
    "pairings",
    "readiness",
    "sensor_runner",
    "server_time",
    "surface_summary",
    "vault",
    "yolo_mode",
}
_APPROVALS_FIELDS = {
    "custody",
    "delegated_decision_posture",
    "rights_change_admins",
    "sign_in",
    "web_sign_in",
}


def _operator(
    role: TenantRole = TenantRole.TENANT_ADMIN, *, platform_admin: bool = False
) -> Operator:
    return Operator(
        sub="caller",
        raw_jwt="<jwt>",
        tenant_id=_TENANT,
        tenant_role=role,
        principal_kind=PrincipalKind.USER,
        platform_admin=platform_admin,
    )


@pytest.fixture
def client() -> Iterator[Any]:
    def make(operator: Operator) -> TestClient:
        app = FastAPI()
        app.include_router(router)
        app.dependency_overrides[verify_jwt_and_bind] = lambda: operator
        return TestClient(app)

    yield make


def _mount_realm(mock: respx.MockRouter, admins: list[str], platform: list[str]) -> None:
    mock.route(host="testserver").pass_through()
    _mount(
        mock,
        [_admins_group(), _platform_group()],
        {"g-admins": [_user(u) for u in admins], "g-platform": [_user(u) for u in platform]},
    )


def _get(client: Any, operator: Operator, admins: list[str], platform: list[str]) -> Any:
    with respx.mock(assert_all_called=False) as mock:
        _mount_realm(mock, admins, platform)
        return client(operator).get(_ROUTE)


# --- the route ------------------------------------------------------------------------------


def test_one_tenant_admin_and_one_platform_admin_give_one(client: Any) -> None:
    response = _get(client, _operator(), [_ADMIN_A], [_PLATFORM_P])
    assert response.status_code == 200
    assert response.json() == {"platform_admins": 1}


def test_two_platform_admins_give_two(client: Any) -> None:
    response = _get(client, _operator(), [_ADMIN_A], [_PLATFORM_P, _PLATFORM_Q])
    assert response.json() == {"platform_admins": 2}


def test_a_count_that_is_not_known_gives_null(client: Any) -> None:
    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        _mount(mock, [_admins_group()], {"g-admins": []})
        response = client(_operator()).get(_ROUTE)
    assert response.status_code == 200
    assert response.json() == {"platform_admins": None}


@pytest.mark.parametrize("role", [TenantRole.OPERATOR, TenantRole.READ_ONLY])
def test_a_caller_who_is_no_admin_is_refused(client: Any, role: TenantRole) -> None:
    response = _get(client, _operator(role), [_ADMIN_A], [_PLATFORM_P])
    assert response.status_code == 403
    assert response.json() == {"detail": "insufficient_role"}


def test_a_platform_admin_with_a_lower_role_in_the_tenant_may_read_it(client: Any) -> None:
    operator = _operator(TenantRole.OPERATOR, platform_admin=True)
    response = _get(client, operator, [_ADMIN_A], [_PLATFORM_P])
    assert response.status_code == 200
    assert response.json() == {"platform_admins": 1}


# --- the health answer keeps its fields -------------------------------------------------------


async def test_the_health_answer_has_no_platform_admin_number(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def vault(*_args: object, **_kwargs: object) -> VaultStatus:
        return VaultStatus(reachable=True, read_ok=True, detail=None)

    async def sign_in() -> ApprovalSignInStatus:
        return ApprovalSignInStatus(state="ok", client="meho-cli-approve")

    monkeypatch.setattr("meho_backplane.api.v1.health._probe_federation", vault)
    monkeypatch.setattr("meho_backplane.api.v1.health.read_approval_sign_in", sign_in)
    with respx.mock(assert_all_called=False) as mock:
        _mount_realm(mock, [_ADMIN_A], [_PLATFORM_P])
        response = await build_health_response(_operator(TenantRole.OPERATOR))
    answer = json.loads(response.model_dump_json())
    assert set(answer) == _HEALTH_FIELDS
    assert set(answer["approvals"]) == _APPROVALS_FIELDS
    assert answer["approvals"]["rights_change_admins"] == 2
    assert "platform_admins" not in response.model_dump_json()


# --- the note and the count -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("behind", "sign_in_write", "shows"),
    [
        ([_PLATFORM_P], True, True),
        ([_PLATFORM_P.upper()], True, True),
        ([_PLATFORM_P], False, False),
        ([_ADMIN_B], True, False),
    ],
    ids=[
        "the only platform admin is the person behind the agent",
        "the person behind in upper case",
        "a change that cannot change the sign-in",
        "another platform admin",
    ],
)
async def test_the_person_behind_an_agent_counts_like_the_asker(
    monkeypatch: pytest.MonkeyPatch, behind: list[str], sign_in_write: bool, shows: bool
) -> None:
    _grant_op(monkeypatch)
    monkeypatch.setitem(approval_sign_in_writes._CHECKS, _RIGHTS_OP, lambda _r: sign_in_write)
    request = _request(_RIGHTS_OP, {"login_realm": True})
    request.principal_sub = _AGENT
    request.people_behind = [{"sub": sub, "why": "grant"} for sub in behind]
    platform = [_PLATFORM_P, _ADMIN_B] if _ADMIN_B in behind else [_PLATFORM_P]
    with respx.mock(assert_all_called=False) as mock:
        _mount_realm(mock, [_ADMIN_A], platform)
        note = await rights_change_note(request)
    if shows:
        assert note is not None
        assert "MEHO found no other platform admin in this tenant." in note
        assert "approve it yourself" not in note
    else:
        assert note is None


async def test_only_admin_note_skips_the_people_also_refused() -> None:
    with respx.mock(assert_all_called=False) as mock:
        _mount_realm(mock, [_ADMIN_A], [_PLATFORM_P])
        assert await only_admin_note(_TENANT, _AGENT) is None
        assert await only_admin_note(_TENANT, _AGENT, also_refused=[_PLATFORM_P]) is not None


@pytest.mark.parametrize("blank", [" ", "\t "])
async def test_a_member_whose_id_is_only_spaces_is_skipped(blank: str) -> None:
    with respx.mock(assert_all_called=False) as mock:
        _mount(
            mock,
            [_admins_group(), _platform_group()],
            {
                "g-admins": [_user(_ADMIN_A)],
                "g-platform": [_user(_PLATFORM_P), {"id": blank, "username": "blank"}],
            },
        )
        assert await platform_admin_count(_TENANT) is None
        assert await only_admin_note(_TENANT, _ADMIN_A) is None


# --- a person's own value wins over the group value --------------------------------------------


async def test_a_member_whose_own_value_is_false_is_no_platform_admin(
    client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    refused = {**_user(_PLATFORM_Q), "attributes": {"platform_admin": ["false"]}}
    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="testserver").pass_through()
        _mount(
            mock,
            [_admins_group(), _platform_group()],
            {"g-admins": [_user(_ADMIN_A)], "g-platform": [_user(_PLATFORM_P), refused]},
        )
        response = client(_operator()).get(_ROUTE)
        assert response.json() == {"platform_admins": 1}
        assert await platform_admin_count(_TENANT) == 1

        async def vault(*_args: object, **_kwargs: object) -> VaultStatus:
            return VaultStatus(reachable=True, read_ok=True, detail=None)

        async def sign_in() -> ApprovalSignInStatus:
            return ApprovalSignInStatus(state="ok", client="meho-cli-approve")

        monkeypatch.setattr("meho_backplane.api.v1.health._probe_federation", vault)
        monkeypatch.setattr("meho_backplane.api.v1.health.read_approval_sign_in", sign_in)
        health = await build_health_response(_operator(TenantRole.OPERATOR))
    assert health.approvals.rights_change_admins == 3


@pytest.mark.parametrize("own", [["true"], ["TRUE"]])
async def test_a_member_whose_own_value_is_true_stays_a_platform_admin(own: list[str]) -> None:
    member = {**_user(_PLATFORM_Q), "attributes": {"platform_admin": own}}
    with respx.mock(assert_all_called=False) as mock:
        _mount(
            mock,
            [_admins_group(), _platform_group()],
            {"g-admins": [_user(_ADMIN_A)], "g-platform": [_user(_PLATFORM_P), member]},
        )
        assert await platform_admin_count(_TENANT) == 2
