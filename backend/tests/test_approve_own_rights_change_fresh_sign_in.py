# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Approving your own change of rights needs a fresh sign-in.

An approve needs only a normal session. One approve asks more: a person
who approves their own change of rights needs a sign-in at most
``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old (300 seconds by default), the
limit of the dangerous settings.

* An Admin whose sign-in is older is refused. The approval window shows
  "Sign in to approve" in place of the Approve button, and a forged click
  gets the "Sign in again to approve" banner. The request stays pending.
* With a newer sign-in the Admin approves.
* Another Admin approves the same request on a normal session.
* The person's own request that is no change of rights needs no fresh
  sign-in.
* The limit follows the setting, and the removed approval variable
  changes nothing.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import update

from meho_backplane.auth.approval_sign_in import ApprovalAuth, session_auth
from meho_backplane.auth.approval_sign_in import test_mode_robot_auth as robot_auth
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.operations.approval_queue import (
    ApprovalSignInTooOldError,
    approve_request,
    fresh_sign_in_missing,
)
from meho_backplane.settings import get_settings
from tests.test_ui_approvals import (
    _REQUESTER_SUB,
    _REVIEWER_SUB,
    _TENANT_A,
    _assert_no_sign_in_asked,
    _assert_sign_in_asked,
    _bff_env,
    _decision_approval_auth,
    _dispatch_result,
    _get_modal,
    _operator,
    _post_decision,
    _request_status,
    _seed_request,
    _seed_tenant,
)

__all__ = ["_bff_env"]

_ADMIN_SUB = "admin-who-asked"
_OTHER_ADMIN_SUB = _REVIEWER_SUB
#: Two hours: far older than every sign-in limit MEHO has.
_TWO_HOURS = 2 * 3600


def _admin(sub: str, sign_in_age: int | None) -> Operator:
    """An Admin in a console session whose sign-in is *sign_in_age* seconds old."""
    admin = _operator(tenant_id=_TENANT_A, sub=sub, sign_in_age=sign_in_age)
    return admin.model_copy(update={"tenant_role": TenantRole.TENANT_ADMIN, "web_session": True})


def _seed(principal_sub: str, *, rights_change: bool) -> uuid.UUID:
    """A waiting request asked by *principal_sub*, with or without the rights-change mark."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        principal_sub=principal_sub,
        op_id="demo.change",
        proposed_effect={"op_id": "demo.change", "safety_level": "caution"},
    )

    async def _mark() -> None:
        async with get_sessionmaker()() as session:
            await session.execute(
                update(ApprovalRequest)
                .where(ApprovalRequest.id == rid)
                .values(rights_change=rights_change)
            )
            await session.commit()

    asyncio.run(_mark())
    return rid


def _own_rights_change() -> uuid.UUID:
    return _seed(_ADMIN_SUB, rights_change=True)


# ---------------------------------------------------------------------------
# The click
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sign_in_age", [361, _TWO_HOURS, None], ids=["361s", "2h", "no-time"])
def test_an_old_sign_in_does_not_approve_your_own_change_of_rights(
    sign_in_age: int | None,
) -> None:
    rid = _own_rights_change()
    resume_mock = AsyncMock(return_value=_dispatch_result())

    response = _post_decision(_admin(_ADMIN_SUB, sign_in_age), rid, resume_mock=resume_mock)

    _assert_sign_in_asked(response, rid, resume_mock)
    text = response.text
    assert "Approving your own change of rights needs a fresh sign-in." in text
    assert "destructive" not in text.split('data-testid="approval-fresh-sign-in"')[1][:600]


def test_a_newer_sign_in_approves_your_own_change_of_rights() -> None:
    rid = _own_rights_change()
    admin = _admin(_ADMIN_SUB, 200)
    resume_mock = AsyncMock(return_value=_dispatch_result())

    response = _post_decision(admin, rid, resume_mock=resume_mock)

    assert response.status_code == 200, response.text
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    resume_mock.assert_awaited_once()
    recorded = _decision_approval_auth(rid)
    assert isinstance(recorded, dict)
    assert (recorded["channel"], recorded["method"]) == ("web", "session")
    assert recorded["auth_time"] == admin.auth_time


def test_another_admin_approves_the_same_request_on_a_normal_session() -> None:
    rid = _own_rights_change()
    resume_mock = AsyncMock(return_value=_dispatch_result())
    refused = _post_decision(_admin(_ADMIN_SUB, _TWO_HOURS), rid, resume_mock=resume_mock)
    _assert_sign_in_asked(refused, rid, resume_mock)

    response = _post_decision(_admin(_OTHER_ADMIN_SUB, _TWO_HOURS), rid, resume_mock=resume_mock)

    assert response.status_code == 200, response.text
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    resume_mock.assert_awaited_once()


def test_your_own_request_that_is_no_change_of_rights_needs_no_fresh_sign_in() -> None:
    rid = _seed(_ADMIN_SUB, rights_change=False)

    response = _post_decision(_admin(_ADMIN_SUB, _TWO_HOURS), rid)

    assert response.status_code == 200, response.text
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value


def test_another_persons_change_of_rights_needs_no_fresh_sign_in() -> None:
    rid = _seed(_REQUESTER_SUB, rights_change=True)

    response = _post_decision(_admin(_ADMIN_SUB, _TWO_HOURS), rid)

    assert response.status_code == 200, response.text
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value


@pytest.mark.parametrize(
    ("variable", "value"),
    [("FRESH_SIGN_IN_MAX_AGE_SECONDS", "3600"), ("APPROVAL_SIGN_IN_LEVEL", "off")],
)
def test_a_removed_sign_in_variable_does_not_lift_the_fresh_sign_in(
    variable: str, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(variable, value)
    get_settings.cache_clear()
    rid = _own_rights_change()
    resume_mock = AsyncMock(return_value=_dispatch_result())

    response = _post_decision(_admin(_ADMIN_SUB, 400), rid, resume_mock=resume_mock)

    _assert_sign_in_asked(response, rid, resume_mock)


def test_the_limit_follows_the_per_action_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PER_ACTION_SIGN_IN_MAX_AGE_SECONDS", "60")
    get_settings.cache_clear()
    rid = _own_rights_change()
    resume_mock = AsyncMock(return_value=_dispatch_result())

    refused = _post_decision(_admin(_ADMIN_SUB, 120), rid, resume_mock=resume_mock)
    _assert_sign_in_asked(refused, rid, resume_mock)

    assert _post_decision(_admin(_ADMIN_SUB, 30), rid).status_code == 200
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value


# ---------------------------------------------------------------------------
# The approval window before any click
# ---------------------------------------------------------------------------


def test_the_window_offers_a_sign_in_for_your_own_change_of_rights_with_an_old_sign_in() -> None:
    rid = _own_rights_change()

    response = _get_modal(_admin(_ADMIN_SUB, _TWO_HOURS), rid)

    text = response.text
    assert response.status_code == 200, text
    assert 'data-action="sign-in-to-approve"' in text
    assert 'href="/ui/auth/login?return_to=%2Fui%2Fapprovals&amp;fresh_sign_in=1"' in text
    assert 'data-testid="approval-sign-in-note"' in text
    assert "Approving your own change of rights needs a fresh sign-in" in text
    assert 'data-action="approve"' not in text
    assert 'data-confirm="approve"' not in text
    # Deny needs no new sign-in.
    assert 'data-action="reject"' in text


@pytest.mark.parametrize(
    ("sub", "sign_in_age"),
    [(_ADMIN_SUB, 200), (_OTHER_ADMIN_SUB, _TWO_HOURS)],
    ids=["the-asker-with-a-fresh-sign-in", "another-admin-on-a-normal-session"],
)
def test_the_window_shows_approve_when_no_fresh_sign_in_is_missing(
    sub: str, sign_in_age: int
) -> None:
    rid = _own_rights_change()

    response = _get_modal(_admin(sub, sign_in_age), rid)

    text = response.text
    assert response.status_code == 200, text
    assert 'data-action="approve"' in text
    _assert_no_sign_in_asked(text)


# ---------------------------------------------------------------------------
# The rule itself
# ---------------------------------------------------------------------------


def _request(principal_sub: str, *, rights_change: bool) -> ApprovalRequest:
    return ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=_TENANT_A,
        principal_sub=principal_sub,
        op_id="demo.change",
        connector_id="demo-1.x",
        params={},
        proposed_effect={"op_id": "demo.change", "safety_level": "caution"},
        rights_change=rights_change,
    )


def _proof(age: int) -> ApprovalAuth:
    return ApprovalAuth(channel="web", method="session", auth_time=int(time.time()) - age)


@pytest.mark.parametrize(
    ("age", "missing"),
    [(0, False), (295, False), (305, True), (-30, False), (-120, True)],
    ids=["now", "inside-the-limit", "just-over", "small-clock-drift", "from-the-future"],
)
def test_the_age_of_the_sign_in_decides_for_your_own_change_of_rights(
    age: int, missing: bool
) -> None:
    admin = _admin(_ADMIN_SUB, 0)
    request = _request(_ADMIN_SUB, rights_change=True)

    assert fresh_sign_in_missing(admin, request, _proof(age)) is missing


def test_no_proof_counts_as_too_old_for_your_own_change_of_rights() -> None:
    admin = _admin(_ADMIN_SUB, 0)

    assert fresh_sign_in_missing(admin, _request(_ADMIN_SUB, rights_change=True), None)
    assert not fresh_sign_in_missing(admin, _request(_ADMIN_SUB, rights_change=False), None)
    assert not fresh_sign_in_missing(admin, _request(_REQUESTER_SUB, rights_change=True), None)


def test_a_robot_proof_without_test_mode_is_asked_like_every_other() -> None:
    """A proof that is marked as the robot's counts only while test mode is on."""
    admin = _admin(_ADMIN_SUB, _TWO_HOURS)
    request = _request(_ADMIN_SUB, rights_change=True)

    assert fresh_sign_in_missing(admin, request, robot_auth(admin))


def test_the_service_refuses_and_names_the_limit() -> None:
    """``approve_request`` raises with the limit that applied, and the request stays pending."""
    rid = _own_rights_change()
    admin = _admin(_ADMIN_SUB, _TWO_HOURS)

    async def _try() -> ApprovalSignInTooOldError:
        async with get_sessionmaker()() as session:
            with pytest.raises(ApprovalSignInTooOldError) as refused:
                await approve_request(
                    session, rid, operator=admin, params=None, approval_auth=session_auth(admin)
                )
        return refused.value

    assert asyncio.run(_try()).max_age_seconds == 300
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value
