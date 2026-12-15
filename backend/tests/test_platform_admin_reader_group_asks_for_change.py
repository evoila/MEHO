# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A Platform Admin whose group in the tenant is Readers can ask for a change.

A Platform Admin counts as the highest role in every tenant
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`). The
check that refuses a Reader who asks for a change reads that role.

Each test goes through the whole path, with the real ``dispatch``: the REST
call route, the REST approve route and the REST re-run route. The operation
is a stand-in that counts its runs.

* A new call gets the answer that an Admin of the tenant gets.
* The person's own approved request, whose first run failed, runs again.
* Control: a Reader who is not a Platform Admin is refused as before.
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.operations import dispatch
from meho_backplane.operations.approval_queue import ApprovalResultState, approval_result_state
from meho_backplane.operations.role_floors import READER_CHANGE_SENTENCE
from tests._oidc_jwt_helpers import mint_token
from tests.test_agent_grant_required import (
    _TENANT,
    _reset_state,
    _seed_vault_target,
    stub_embedding_service,
)
from tests.test_approved_run_rights import (
    _ADMIN_SUB,
    _CONNECTOR,
    _FAIL_FIRST,
    _OP,
    _PARAMS,
    _RUNS,
    _approve_on_route,
    _request,
    _required_settings_env,
    _rerun,
    client,
    op,
)

__all__ = ["_required_settings_env", "_reset_state", "client", "op", "stub_embedding_service"]

_PLATFORM_ADMIN_SUB = "platform-admin-in-readers"
_READER_SUB = "reader-1"
_TENANT_ADMIN_SUB = "tenant-admin-2"
_TARGET_NAME = "vault-grant-test"


def _headers(
    key: Any, sub: str, role: TenantRole, *, platform_admin: bool = False
) -> dict[str, str]:
    token = mint_token(
        key,
        sub=sub,
        tenant_role=role.value,
        tenant_id=str(_TENANT),
        platform_admin=platform_admin or None,
    )
    return {"Authorization": f"Bearer {token}"}


def _platform_admin_headers(key: Any) -> dict[str, str]:
    """A Platform Admin whose group in the tenant is Readers."""
    return _headers(key, _PLATFORM_ADMIN_SUB, TenantRole.READ_ONLY, platform_admin=True)


def _person(sub: str, role: TenantRole, *, platform_admin: bool = False) -> Operator:
    return Operator(
        sub=sub,
        name=sub,
        email=None,
        raw_jwt="<test-jwt>",
        tenant_id=_TENANT,
        tenant_role=role,
        principal_kind=PrincipalKind.USER,
        platform_admin=platform_admin,
    )


async def _call(client: tuple[httpx.AsyncClient, Any], headers: dict[str, str]) -> httpx.Response:
    """A new call of the stand-in operation on the REST call route."""
    return await client[0].post(
        "/api/v1/operations/call",
        json={
            "connector_id": _CONNECTOR,
            "op_id": _OP,
            "target": _TARGET_NAME,
            "params": _PARAMS,
        },
        headers=headers,
    )


@pytest.mark.usefixtures("op")
async def test_a_platform_admin_with_the_reader_group_gets_the_answer_of_a_tenant_admin(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    await _seed_vault_target()
    key = client[1]

    admin = await _call(client, _headers(key, _TENANT_ADMIN_SUB, TenantRole.TENANT_ADMIN))
    platform_admin = await _call(client, _platform_admin_headers(key))

    assert admin.status_code == 200, admin.text
    assert admin.json()["status"] == "awaiting_approval", admin.text
    assert platform_admin.status_code == admin.status_code, platform_admin.text
    assert platform_admin.json()["status"] == "awaiting_approval", platform_admin.text
    stored = await _request(uuid.UUID(platform_admin.json()["extras"]["approval_request_id"]))
    assert stored.principal_sub == _PLATFORM_ADMIN_SUB
    assert _RUNS == []


@pytest.mark.usefixtures("op")
async def test_dispatch_gives_a_platform_admin_in_readers_the_answer_of_a_tenant_admin() -> None:
    """The same through ``dispatch`` itself, as the web console and MCP call it."""
    target = await _seed_vault_target()

    answers = [
        await dispatch(
            operator=person, connector_id=_CONNECTOR, op_id=_OP, target=target, params=_PARAMS
        )
        for person in (
            _person(_TENANT_ADMIN_SUB, TenantRole.TENANT_ADMIN),
            _person(_PLATFORM_ADMIN_SUB, TenantRole.READ_ONLY, platform_admin=True),
        )
    ]

    assert [answer.status for answer in answers] == ["awaiting_approval", "awaiting_approval"]
    assert answers[1].error == answers[0].error


@pytest.mark.usefixtures("op")
async def test_a_platform_admin_with_the_reader_group_runs_their_failed_request_again(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    """The person asks, an Admin approves, the first run fails, and the person runs it again."""
    await _seed_vault_target()
    headers = _platform_admin_headers(client[1])
    _FAIL_FIRST.append(True)
    parked = await _call(client, headers)
    assert parked.json()["status"] == "awaiting_approval", parked.text
    request_id = uuid.UUID(parked.json()["extras"]["approval_request_id"])
    approved = await _approve_on_route(client, request_id, _ADMIN_SUB)
    assert approved.status_code == 200, approved.text
    assert len(_RUNS) == 1
    assert approval_result_state(await _request(request_id)) is ApprovalResultState.FAILED

    response = await _rerun(client, request_id, headers)

    assert response.status_code == 200, response.text
    assert response.json()["dispatch_status"] == "ok"
    assert len(_RUNS) == 2
    request = await _request(request_id)
    assert request.rerun_count == 1
    assert approval_result_state(request) is ApprovalResultState.EXECUTED


@pytest.mark.usefixtures("op")
async def test_a_reader_who_is_no_platform_admin_is_refused_as_before(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    """Control: the same group without the Platform Admin right, on a new call and a re-run."""
    target = await _seed_vault_target()
    key = client[1]
    reader_headers = _headers(key, _READER_SUB, TenantRole.READ_ONLY)

    call = await _call(client, reader_headers)
    direct = await dispatch(
        operator=_person(_READER_SUB, TenantRole.READ_ONLY),
        connector_id=_CONNECTOR,
        op_id=_OP,
        target=target,
        params=_PARAMS,
    )

    assert call.status_code == 403, call.text
    assert call.json() == {"detail": "insufficient_role", "message": READER_CHANGE_SENTENCE}
    assert direct.status == "denied", direct
    assert direct.error is not None
    assert READER_CHANGE_SENTENCE in direct.error

    # The person had the Operator role when they asked; their group is Readers at the re-run.
    _FAIL_FIRST.append(True)
    parked = await _call(client, _headers(key, _READER_SUB, TenantRole.OPERATOR))
    request_id = uuid.UUID(parked.json()["extras"]["approval_request_id"])
    approved = await _approve_on_route(client, request_id, _ADMIN_SUB)
    assert approved.status_code == 200, approved.text
    assert len(_RUNS) == 1

    rerun = await _rerun(client, request_id, reader_headers)

    assert rerun.status_code == 403, rerun.text
    assert rerun.json() == {"detail": "insufficient_role", "message": READER_CHANGE_SENTENCE}
    assert len(_RUNS) == 1
    assert (await _request(request_id)).rerun_count == 0
