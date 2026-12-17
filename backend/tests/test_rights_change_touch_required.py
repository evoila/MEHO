# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""With the touch required, a change of rights at any risk level needs a passkey touch (#6220).

The service check (:func:`~meho_backplane.operations.approval_queue.touch_missing`)
asks for a touch that names the request also for a ``safe`` or
``caution`` request with the rights-change mark. REST keeps its answer for
a change of rights: 403, only the web console approves it (#6036). With
``off`` and ``observe`` a low-level change of rights needs no touch.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

import httpx
import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations.approval_queue import (
    ApprovalNotFoundError,
    ApprovalTouchRequiredError,
    touch_needed,
)
from tests.test_api_v1_approvals_fresh_sign_in import _approve, _token
from tests.test_api_v1_approvals_touch_required import (
    _APPROVED,
    _PENDING,
    _TENANT_A,
    _TENANT_B,
    _approve_with,
    _approver,
    _client,
    _decision_rows,
    _fake_resume,
    _park,
    _settings_env,
    _status,
    _switch,
    _touch_auth,
)

__all__ = ["_client", "_fake_resume", "_settings_env"]


@pytest.fixture(autouse=True)
def _required(monkeypatch: pytest.MonkeyPatch) -> None:
    _switch(monkeypatch, "required")


async def _park_rights_change(level: str, *, tenant_id: uuid.UUID = _TENANT_A) -> uuid.UUID:
    request_id = await _park(level, tenant_id=tenant_id)
    async with get_sessionmaker()() as session, session.begin():
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        row.rights_change = True
    return request_id


def _request(level: str, *, rights_change: bool) -> ApprovalRequest:
    return ApprovalRequest(
        op_id="vm.create",
        proposed_effect={"safety_level": level, "registered_level": level},
        rights_change=rights_change,
    )


@pytest.mark.parametrize(
    ("level", "rights_change", "needed"),
    [
        ("safe", False, False),
        ("caution", False, False),
        ("safe", True, True),
        ("caution", True, True),
        ("dangerous", False, True),
        ("destructive", True, True),
    ],
)
def test_which_approves_need_the_touch(level: str, rights_change: bool, needed: bool) -> None:
    assert touch_needed(_request(level, rights_change=rights_change)) is needed


@pytest.mark.asyncio
@pytest.mark.parametrize("level", ["safe", "caution"])
async def test_a_low_level_change_of_rights_needs_the_touch(level: str) -> None:
    request_id = await _park_rights_change(level)

    with pytest.raises(ApprovalTouchRequiredError) as raised:
        await _approve_with(request_id, None)

    assert raised.value.touch_url == f"/ui/approvals/{request_id}/touch"
    assert "change of rights" in str(raised.value)
    assert await _status(request_id) == _PENDING
    assert await _decision_rows() == 0


@pytest.mark.asyncio
async def test_a_touch_that_names_the_change_of_rights_approves_it() -> None:
    request_id = await _park_rights_change("caution")

    await _approve_with(request_id, _touch_auth(request_id))

    assert await _status(request_id) == _APPROVED


@pytest.mark.asyncio
async def test_a_touch_for_another_request_does_not_approve_a_change_of_rights() -> None:
    request_id = await _park_rights_change("caution")

    with pytest.raises(ApprovalTouchRequiredError):
        await _approve_with(request_id, _touch_auth(uuid.uuid4()))

    assert await _status(request_id) == _PENDING


@pytest.mark.asyncio
async def test_a_change_of_rights_of_another_tenant_is_not_found() -> None:
    request_b = await _park_rights_change("caution", tenant_id=_TENANT_B)

    with pytest.raises(ApprovalNotFoundError):
        await _approve_with(request_b, _touch_auth(request_b), operator=_approver(_TENANT_A))

    assert await _status(request_b) == _PENDING


@pytest.mark.asyncio
async def test_an_operator_with_a_touch_still_may_not_approve_a_change_of_rights() -> None:
    """The admin rule of #6036 stays: a touch is proof of a person, not a role."""
    request_id = await _park_rights_change("caution")
    operator = Operator(
        sub="op-approver",
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
        web_session=True,
    )

    with pytest.raises(Exception, match="admin|Admin") as raised:
        await _approve_with(request_id, _touch_auth(request_id), operator=operator)

    assert not isinstance(raised.value, ApprovalTouchRequiredError)
    assert await _status(request_id) == _PENDING


@pytest.mark.asyncio
@pytest.mark.parametrize("switch", ["off", "observe"])
async def test_off_and_observe_approve_a_low_level_change_of_rights_as_today(
    monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    _switch(monkeypatch, switch)
    request_id = await _park_rights_change("caution")

    await _approve_with(request_id, None)

    assert await _status(request_id) == _APPROVED


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["approve", "decide"])
async def test_rest_still_sends_a_change_of_rights_to_the_console(
    route: str,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    ac, key = _client
    request_id = await _park_rights_change("caution")

    response = await _approve(ac, route, request_id, _token(key, auth_time=int(time.time())))

    assert response.status_code == 403, response.text
    assert await _status(request_id) == _PENDING
    assert _fake_resume == []
