# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""With the touch required, REST never approves a dangerous or destructive request (#6216).

``POST /api/v1/approvals/{id}/approve`` and ``/decide`` with
``decision=approved`` answer 401 ``touch_required`` for such a request,
also with a good approval sign-in. The RFC 9470 challenge names the passkey
touch level with ``max_age=0``, and the body carries the console link of
the touch. The request stays pending and nothing runs. ``caution``
requests and every reject work as before. With ``off`` and ``observe``
nothing changes.

The service check (:func:`~meho_backplane.operations.approval_queue.touch_missing`)
is tested here too: only a passkey touch whose binding names the request
approves it.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select

from meho_backplane.auth.approval_sign_in import ApprovalAuth, TouchBinding, TouchPresence
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequestStatus, AuditLog
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    ApprovalNotFoundError,
    ApprovalTouchRequiredError,
    approve_request,
    create_pending_request,
)
from meho_backplane.settings import get_settings
from tests.test_api_v1_approvals_fresh_sign_in import (
    _PARAMS,
    _TENANT_A,
    _approval_auth,
    _approve,
    _client,
    _fake_resume,
    _settings_env,
    _status,
    _token,
)

__all__ = ["_client", "_fake_resume", "_settings_env"]

_PENDING = ApprovalRequestStatus.PENDING.value
_APPROVED = ApprovalRequestStatus.APPROVED.value
_REJECTED = ApprovalRequestStatus.REJECTED.value
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")


def _switch(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", value)
    get_settings.cache_clear()


@pytest.fixture
def _required(monkeypatch: pytest.MonkeyPatch) -> None:
    _switch(monkeypatch, "required")


async def _park(level: str | None, *, tenant_id: uuid.UUID = _TENANT_A) -> uuid.UUID:
    """Park one request by another person at *level* (``None``: no stored level)."""
    requester = Operator(
        sub="op-requester",
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=requester,
            connector_id="vmware-rest-9.0",
            op_id="vm.create",
            target=None,
            params=_PARAMS,
            params_hash=compute_params_hash(_PARAMS),
            proposed_effect=(
                None
                if level is None
                else {"op_id": "vm.create", "safety_level": level, "registered_level": level}
            ),
            preview_hash="preview-hash" if level in {"destructive", None} else None,
        )
        await session.commit()
        return request.id


async def _decision_rows() -> int:
    async with get_sessionmaker()() as session:
        return int(
            (
                await session.execute(
                    select(func.count(AuditLog.id)).where(AuditLog.path == "approval.decision")
                )
            ).scalar_one()
        )


def _assert_touch_required(response: httpx.Response, request_id: uuid.UUID) -> None:
    assert response.status_code == 401, response.text
    assert response.headers["www-authenticate"] == (
        'Bearer error="insufficient_user_authentication", acr_values="meho-touch", max_age=0'
    )
    detail = response.json()["detail"]
    assert detail["detail"] == "touch_required"
    assert detail["touch_url"] == f"/ui/approvals/{request_id}/touch"
    assert "passkey" in detail["message"]
    assert detail["touch_url"] in detail["message"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
@pytest.mark.parametrize("route", ["approve", "decide"])
@pytest.mark.parametrize("level", ["dangerous", "destructive", None], ids=str)
async def test_rest_answers_401_with_the_touch_link_and_approves_nothing(
    route: str,
    level: str | None,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    """A good approval sign-in is not enough. No stored level counts as destructive."""
    ac, key = _client
    request_id = await _park(level)

    token = _token(key, auth_time=int(time.time()), sid="s-touch")
    response = await _approve(ac, route, request_id, token)

    _assert_touch_required(response, request_id)
    assert await _status(request_id) == _PENDING
    assert _fake_resume == []
    assert await _decision_rows() == 0


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
@pytest.mark.parametrize("route", ["approve", "decide"])
@pytest.mark.parametrize("level", ["safe", "caution"])
async def test_rest_approves_a_lower_level_as_today(
    route: str,
    level: str,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    ac, key = _client
    request_id = await _park(level)

    response = await _approve(ac, route, request_id, _token(key, sid="s-touch"))

    assert response.status_code == 200, response.text
    assert await _status(request_id) == _APPROVED
    assert (await _approval_auth(request_id))["method"] == "approval_sign_in"


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_rest_rejects_a_destructive_request_without_a_touch(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = _client
    request_id = await _park("destructive")

    response = await ac.post(
        f"/api/v1/approvals/{request_id}/decide",
        json={"decision": "rejected", "reason": "not now"},
        headers={"Authorization": f"Bearer {_token(key, sid='s-touch')}"},
    )

    assert response.status_code == 200, response.text
    assert await _status(request_id) == _REJECTED


@pytest.mark.asyncio
@pytest.mark.parametrize("switch", ["off", "observe"])
@pytest.mark.parametrize("route", ["approve", "decide"])
async def test_off_and_observe_approve_over_rest_as_today(
    monkeypatch: pytest.MonkeyPatch,
    switch: str,
    route: str,
    _client: tuple[httpx.AsyncClient, Any],
    _fake_resume: list[uuid.UUID],
) -> None:
    _switch(monkeypatch, switch)
    ac, key = _client
    request_id = await _park("destructive")

    response = await _approve(ac, route, request_id, _token(key, sid="s-touch"))

    assert response.status_code == 200, response.text
    assert _fake_resume == [request_id]


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_the_approval_sign_in_is_still_asked_first(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    """A token that is not of the approval client gets the sign-in 401, not the touch link."""
    ac, key = _client
    request_id = await _park("destructive")

    response = await _approve(ac, "approve", request_id, _token(key, azp="meho-cli", sid="s-touch"))

    assert response.status_code == 401
    assert response.json()["detail"].startswith("approval_sign_in_required: ")
    assert await _status(request_id) == _PENDING


# ---------------------------------------------------------------------------
# The service check: only a touch that names the request approves it
# ---------------------------------------------------------------------------


def _approver(tenant_id: uuid.UUID = _TENANT_A) -> Operator:
    return Operator(
        sub="op-approver",
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        web_session=True,
    )


def _touch_auth(*request_ids: uuid.UUID, **changes: Any) -> ApprovalAuth:
    """The proof the console builds after a good touch for *request_ids*."""
    values: dict[str, Any] = {
        "channel": "web",
        "method": "passkey_touch",
        "auth_time": int(time.time()),
        "presence": TouchPresence(acr="meho-touch", amr=("hwk",), auth_time=int(time.time())),
        "binding": TouchBinding(
            algorithm="sha256/meho-touch-binding-v1",
            hash="b" * 64,
            request_ids=tuple(str(rid) for rid in request_ids),
            card_hash="c" * 64,
            challenge_id=str(uuid.uuid4()),
        ),
    }
    values.update(changes)
    return ApprovalAuth(**values)


async def _approve_with(request_id: uuid.UUID, auth: ApprovalAuth | None, **kw: Any) -> Any:
    async with get_sessionmaker()() as session:
        approved = await approve_request(
            session, request_id, operator=kw.get("operator", _approver()), approval_auth=auth
        )
        await session.commit()
        return approved


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_a_touch_that_names_the_request_approves_it_and_is_recorded() -> None:
    request_id = await _park("dangerous")

    await _approve_with(request_id, _touch_auth(request_id))

    assert await _status(request_id) == _APPROVED
    recorded = await _approval_auth(request_id)
    assert recorded["method"] == "passkey_touch"
    assert recorded["presence"]["acr"] == "meho-touch"
    assert recorded["binding"]["request_ids"] == [str(request_id)]


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_a_touch_for_request_a_does_not_approve_request_b() -> None:
    request_a, request_b = await _park("dangerous"), await _park("destructive")

    with pytest.raises(ApprovalTouchRequiredError) as raised:
        await _approve_with(request_b, _touch_auth(request_a))

    assert raised.value.touch_url == f"/ui/approvals/{request_b}/touch"
    assert await _status(request_b) == _PENDING


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
@pytest.mark.parametrize(
    "auth",
    [
        None,
        "no_presence",
        "no_binding",
        "session_method",
        "empty_request_ids",
    ],
)
async def test_a_proof_without_a_whole_touch_is_refused(auth: str | None) -> None:
    request_id = await _park("destructive")
    proofs: dict[str | None, ApprovalAuth | None] = {
        None: None,
        "no_presence": _touch_auth(request_id, presence=None),
        "no_binding": _touch_auth(request_id, binding=None),
        "session_method": _touch_auth(request_id, method="session"),
        "empty_request_ids": _touch_auth(),
    }

    with pytest.raises(ApprovalTouchRequiredError):
        await _approve_with(request_id, proofs[auth])

    assert await _status(request_id) == _PENDING
    assert await _decision_rows() == 0


@pytest.mark.asyncio
@pytest.mark.usefixtures("_required")
async def test_a_touch_in_another_tenant_finds_no_request() -> None:
    """A request of tenant B is not found for an approver of tenant A, touch or not."""
    request_b = await _park("dangerous", tenant_id=_TENANT_B)

    with pytest.raises(ApprovalNotFoundError):
        await _approve_with(request_b, _touch_auth(request_b), operator=_approver(_TENANT_A))

    assert await _status(request_b) == _PENDING
