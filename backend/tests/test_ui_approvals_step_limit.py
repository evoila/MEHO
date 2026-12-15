# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The per-person limit on approval steps in the web console (#6218).

With ``APPROVAL_PRESENCE_TOUCH=observe``:

* A click on Approve or Deny over the decision limit decides nothing. The
  approval window comes back with one sentence.
* A start of "Approve group in order" over the limit approves nothing.
* A touch start over the touch limit starts no touch.
* When Valkey is down, a touch does not start, and an approve still works.
* An htmx request gets the sentence with HTTP 200 (htmx does not put a 4xx
  answer into the page); any other request gets 429 and ``Retry-After``.
"""

from __future__ import annotations

import asyncio
import copy
import uuid
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
import respx
from sqlalchemy import select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequestStatus, AuditLog
from meho_backplane.operations.approval_rate_limit import (
    RATE_LIMITED_PATH,
    TOO_MANY_APPROVAL_STEPS,
    TOUCH_LIMIT_UNAVAILABLE,
)
from meho_backplane.settings import get_settings
from meho_backplane.ui.csrf import CSRF_HEADER_NAME
from tests._console_app import console_app_guard
from tests._runner_enroll_fakes import BrokenValkey
from tests.conftest import public_jwks
from tests.test_ui_approvals import (
    _HX_HEADERS,
    _RESUME_DISPATCH,
    _REVIEWER_SUB,
    _TENANT_A,
    _bff_env,
    _csrf_token,
    _dispatch_result,
    _operator,
    _request_status,
    _seed_session_sync,
)
from tests.test_ui_approvals_in_order import _fake_resume, _seed, _session
from tests.test_ui_approvals_in_order import _post as _post_in_order
from tests.test_ui_approvals_touch import (
    _challenges,
    _client,
    _observe,
    _seed_touch_request,
    _Touch,
)
from tests.test_ui_auth_flow import _mock_oidc_metadata

__all__ = ["_bff_env", "_observe", "console_app_guard"]

_PENDING = ApprovalRequestStatus.PENDING.value
_APPROVED = ApprovalRequestStatus.APPROVED.value
_REJECTED = ApprovalRequestStatus.REJECTED.value
_GET_CLIENT = "meho_backplane.operations.approval_rate_limit.get_broadcast_client"
_UNKNOWN = uuid.UUID("99999999-9999-9999-9999-999999999999")
_SECOND_SUB = "reviewer-2"


def _set(monkeypatch: pytest.MonkeyPatch, **env: str) -> None:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()


def _click(
    touch: _Touch,
    verb: str,
    request_id: uuid.UUID | None = None,
    *,
    htmx: bool = True,
) -> Any:
    """Click Approve (``approve``) or Deny (``reject``) in the approval window."""
    headers = {CSRF_HEADER_NAME: touch.csrf}
    if htmx:
        headers.update(_HX_HEADERS)
    with (
        respx.mock(assert_all_called=False),
        touch.signed_in(),
        patch(_RESUME_DISPATCH, touch.resume),
    ):
        return touch.client.post(
            f"/ui/approvals/{request_id or touch.rid}/{verb}",
            data={"reason": "checked"},
            headers=headers,
        )


def _start(touch: _Touch, *, htmx: bool = True) -> Any:
    """Open the touch card and click "Touch to approve"."""
    assert touch.card().status_code == 200
    challenge = _challenges()[-1]
    if htmx:
        return touch.start(challenge.id)
    with (
        respx.mock(assert_all_called=False) as router,
        touch.signed_in(),
    ):
        _mock_oidc_metadata(router, jwks=public_jwks(touch.key))
        return touch.client.post(
            f"/ui/approvals/{touch.rid}/touch/start",
            data={
                "challenge_id": str(challenge.id),
                "csrf_token": touch.csrf,
                "meho_tenant": str(_TENANT_A),
            },
        )


def _limit_rows() -> list[AuditLog]:
    async def _do() -> list[AuditLog]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(select(AuditLog).where(AuditLog.path == RATE_LIMITED_PATH))
            return list(rows.scalars().all())

    return asyncio.run(_do())


# ---------------------------------------------------------------------------
# Approve and Deny
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_a_click_over_the_limit_decides_nothing_and_shows_the_sentence(
    monkeypatch: pytest.MonkeyPatch, verb: str
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    assert _click(touch, verb, _UNKNOWN).status_code == 404  # at the limit: answers as before

    response = _click(touch, verb)

    # htmx puts only a 2xx answer into the page, so the window comes with 200.
    assert response.status_code == 200, response.text
    assert "Retry-After" not in response.headers
    assert TOO_MANY_APPROVAL_STEPS in response.text
    assert "Could not complete (429)" in response.text
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    (row,) = _limit_rows()
    assert (row.operator_sub, row.tenant_id, row.status_code) == (_REVIEWER_SUB, _TENANT_A, 429)
    assert row.payload["kind"] == "decision"


@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_a_click_over_the_limit_without_htmx_answers_429_with_retry_after(
    monkeypatch: pytest.MonkeyPatch, verb: str
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    assert _click(touch, verb, _UNKNOWN, htmx=False).status_code == 404

    response = _click(touch, verb, htmx=False)

    assert response.status_code == 429, response.text
    assert 1 <= int(response.headers["Retry-After"]) <= 60
    assert TOO_MANY_APPROVAL_STEPS in response.text
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()


@pytest.mark.parametrize(("verb", "decided"), [("approve", _APPROVED), ("reject", _REJECTED)])
def test_a_click_at_the_limit_decides_as_before(
    monkeypatch: pytest.MonkeyPatch, verb: str, decided: str
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="2")
    touch = _Touch(level="caution")
    assert _click(touch, verb, _UNKNOWN).status_code == 404

    response = _click(touch, verb)

    assert response.status_code == 200, response.text
    assert TOO_MANY_APPROVAL_STEPS not in response.text
    assert _request_status(touch.rid) == decided
    assert _limit_rows() == []


def _second_person(first: _Touch) -> _Touch:
    """Another admin of the same tenant, with a session and a request of their own."""
    second = copy.copy(first)
    second.rid = _seed_touch_request("caution")
    second.session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_SECOND_SUB)
    second.csrf = _csrf_token(second.session_id)
    second.operator = _operator(tenant_id=_TENANT_A, sub=_SECOND_SUB, role=TenantRole.TENANT_ADMIN)
    second.client = _client(second.session_id)
    second.resume = AsyncMock(return_value=_dispatch_result())
    return second


def test_two_people_do_not_share_a_counter_in_the_console(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    first = _Touch(level="caution")
    second = _second_person(first)
    assert _click(first, "approve", _UNKNOWN).status_code == 404

    refused = _click(first, "approve")
    other = _click(second, "approve")

    assert TOO_MANY_APPROVAL_STEPS in refused.text
    assert _request_status(first.rid) == _PENDING
    assert TOO_MANY_APPROVAL_STEPS not in other.text
    assert _request_status(second.rid) == _APPROVED


def test_with_the_touch_switch_off_clicks_have_no_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(monkeypatch, APPROVAL_PRESENCE_TOUCH="off", APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    assert _click(touch, "approve", _UNKNOWN).status_code == 404

    response = _click(touch, "approve")

    assert TOO_MANY_APPROVAL_STEPS not in response.text
    assert _request_status(touch.rid) == _APPROVED


def test_with_valkey_down_an_approve_click_still_approves(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    with patch(_GET_CLIENT, lambda: BrokenValkey()):
        assert _click(touch, "approve", _UNKNOWN).status_code == 404
        response = _click(touch, "approve")
    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _APPROVED


# ---------------------------------------------------------------------------
# Approve group in order
# ---------------------------------------------------------------------------


def test_an_in_order_run_over_the_limit_approves_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    session_id = _session()
    first = _seed(1, "caution")
    resume = _fake_resume(failing_ops=set())
    at_the_limit = _post_in_order(session_id, resume)
    assert at_the_limit.status_code == 200, at_the_limit.text
    assert _request_status(first) == _APPROVED
    second = _seed(2, "caution")

    response = _post_in_order(session_id, resume)

    assert response.status_code == 429, response.text
    assert 1 <= int(response.headers["Retry-After"]) <= 60
    assert TOO_MANY_APPROVAL_STEPS in response.text
    assert "Approved 1 step in order" not in response.text
    assert _request_status(second) == _PENDING
    assert resume.await_count == 1


# ---------------------------------------------------------------------------
# The touch start
# ---------------------------------------------------------------------------


def test_a_touch_start_over_the_limit_starts_no_touch(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="2")
    touch = _Touch()
    for _ in range(2):  # under and at the limit: the browser goes to Keycloak
        started = _start(touch)
        assert started.status_code == 204, started.text
        assert "HX-Redirect" in started.headers

    response = _start(touch)

    assert response.status_code == 200, response.text
    assert "HX-Redirect" not in response.headers
    assert TOO_MANY_APPROVAL_STEPS in response.text
    assert _request_status(touch.rid) == _PENDING
    (row,) = _limit_rows()
    assert (row.operator_sub, row.tenant_id) == (_REVIEWER_SUB, _TENANT_A)
    assert (row.payload["kind"], row.payload["limit"]) == ("touch_start", 2)


def test_a_touch_start_over_the_limit_without_htmx_answers_429(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1")
    touch = _Touch()
    assert _start(touch, htmx=False).status_code == 303

    response = _start(touch, htmx=False)

    assert response.status_code == 429, response.text
    assert "location" not in response.headers
    assert 1 <= int(response.headers["Retry-After"]) <= 60
    assert TOO_MANY_APPROVAL_STEPS in response.text


def test_a_touch_start_does_not_use_up_the_decision_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1", APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch()
    assert _start(touch).status_code == 204
    assert TOO_MANY_APPROVAL_STEPS in _start(touch).text

    response = _click(touch, "approve")

    assert TOO_MANY_APPROVAL_STEPS not in response.text
    assert _request_status(touch.rid) == _APPROVED


@pytest.mark.parametrize(("htmx", "status_code"), [(True, 200), (False, 503)])
def test_with_valkey_down_a_touch_does_not_start_and_the_person_can_still_approve(
    htmx: bool, status_code: int
) -> None:
    touch = _Touch()
    with patch(_GET_CLIENT, lambda: BrokenValkey()):
        response = _start(touch, htmx=htmx)

        assert response.status_code == status_code, response.text
        assert "HX-Redirect" not in response.headers
        assert "location" not in response.headers
        assert "Retry-After" not in response.headers
        assert TOUCH_LIMIT_UNAVAILABLE in response.text
        assert _request_status(touch.rid) == _PENDING
        assert _limit_rows() == []

        # The sign-in check still decides: the normal approve works.
        _click(touch, "approve")
    assert _request_status(touch.rid) == _APPROVED


def test_with_the_touch_limit_off_every_start_goes_to_keycloak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="0")
    touch = _Touch()
    with patch(_GET_CLIENT, lambda: BrokenValkey()):
        for _ in range(3):
            assert _start(touch).status_code == 204
