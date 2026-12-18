# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Test mode (``YOLO_MODE``) in the web console.

* With test mode off, the robot login approves on its normal session, as
  every other login does, and the row carries no robot mark.
* With test mode on, the robot login approves with its session. The
  decision audit row carries ``test_mode_robot: true`` in
  ``approval_auth`` and the rule ``test_mode:robot_approval``. Every other
  login approves on its normal session, with no robot mark.
* With test mode on, a robot login with the Reader role is refused, as a
  Reader is.
* The robot login approves every waiting change of rights or of the
  policy with no fresh sign-in, also its own, and its Approve button asks
  for none.
* A robot reject carries the same mark and rule. Another person's reject
  carries neither. The step events of robot decisions carry the mark.
* The red banner is on the console pages, also the standalone ones, only
  while test mode is on. Drawing a page reads no settings.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
import respx
from sqlalchemy import select, update

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, AuditLog
from meho_backplane.settings import get_settings
from meho_backplane.ui.paths import templates_dir
from meho_backplane.ui.routes.approvals.sign_in import console_run_auth
from meho_backplane.ui.routes.broadcast.feed import _feed_context
from meho_backplane.ui.templating import get_jinja_env
from meho_backplane.yolo_mode import (
    TEST_MODE_BANNER,
    TEST_MODE_ROBOT_RULE,
    set_yolo_banner_on,
)
from tests import _install_limits_helpers as h
from tests.test_ui_approvals import (
    _REQUESTER_SUB,
    _RESOLVE_OPERATOR,
    _REVIEWER_SUB,
    _TENANT_A,
    _authenticated_client,
    _bff_env,
    _checked_operator,
    _dispatch_result,
    _operator,
    _post_decision,
    _request_status,
    _seed_destructive_request,
    _seed_request,
    _seed_session_sync,
    _seed_tenant,
)

__all__ = ["_bff_env", "_checked_operator"]

_ROBOT_SUB = "robot-approver"
#: Ten days: far older than any approval sign-in limit.
_OLD_SIGN_IN = 10 * 24 * 3600


def _turn_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test mode on, as the boot step leaves it: the settings and the banner flag."""
    monkeypatch.setenv("YOLO_MODE", "true")
    monkeypatch.setenv("YOLO_MODE_ROBOT_SUB", _ROBOT_SUB)
    get_settings.cache_clear()
    set_yolo_banner_on(True)


_STEP_EVENT = (
    "meho_backplane.operations.addon_step_events.AddonStepEventService.record_if_owned_committed"
)


@contextmanager
def _step_events() -> Iterator[list[dict[str, Any]]]:
    """Catch the payloads of the approval step events recorded meanwhile."""
    payloads: list[dict[str, Any]] = []

    async def _record(_self: object, **kwargs: Any) -> None:
        payloads.append(dict(kwargs["payload"]))

    with patch(_STEP_EVENT, _record):
        yield payloads


def _robot_admin(sign_in_age: int = _OLD_SIGN_IN) -> Operator:
    """The robot login with the admin role, in a console session."""
    robot = _operator(tenant_id=_TENANT_A, sub=_ROBOT_SUB, sign_in_age=sign_in_age)
    return robot.model_copy(update={"tenant_role": TenantRole.TENANT_ADMIN, "web_session": True})


def _rights_change(principal_sub: str, op_id: str = "demo.change") -> uuid.UUID:
    """A waiting change of rights (*op_id*) asked by *principal_sub*; a true import for a policy."""
    _seed_tenant(_TENANT_A, "tenant-a")
    params, card = ({}, {})
    if op_id == "policy.apply":
        params, card = asyncio.run(h.tenant_import(_TENANT_A))
    rid = _seed_request(
        tenant_id=_TENANT_A,
        principal_sub=principal_sub,
        op_id=op_id,
        proposed_effect={"op_id": op_id, "safety_level": "caution", "preview": card},
    )
    marks: dict[str, Any] = {"rights_change": True, **({"params": params} if params else {})}

    async def _mark() -> None:
        async with get_sessionmaker()() as session:
            await session.execute(
                update(ApprovalRequest).where(ApprovalRequest.id == rid).values(**marks)
            )
            await session.commit()

    asyncio.run(_mark())
    return rid


def _decision_payload(request_id: uuid.UUID) -> dict[str, Any]:
    """The payload of the request's ``approval.decision`` audit row."""

    async def _do() -> dict[str, Any]:
        async with get_sessionmaker()() as session:
            rows = (
                await session.execute(
                    select(AuditLog.payload).where(AuditLog.path == "approval.decision")
                )
            ).scalars()
            for payload in rows:
                if payload.get("approval_request_id") == str(request_id):
                    return dict(payload)
        raise AssertionError("no approval.decision audit row")

    return asyncio.run(_do())


def _pending() -> uuid.UUID:
    _seed_tenant(_TENANT_A, "tenant-a")
    return _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)


def _assert_approved_on_a_normal_session(response: Any, rid: uuid.UUID, person: Operator) -> None:
    """The approve passed on the session's own sign-in, and the row has no robot mark."""
    assert response.status_code == 200, response.text
    assert "Request approved" in response.text
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    payload = _decision_payload(rid)
    assert payload["approval_auth"]["channel"] == "web"
    assert payload["approval_auth"]["method"] == "session"
    assert payload["approval_auth"]["auth_time"] == person.auth_time
    assert "test_mode_robot" not in payload["approval_auth"]
    assert "rule" not in payload


def test_test_mode_off_robot_approves_on_its_normal_session() -> None:
    rid = _pending()
    robot = _operator(tenant_id=_TENANT_A, sub=_ROBOT_SUB, sign_in_age=_OLD_SIGN_IN)
    resume_mock = AsyncMock(return_value=_dispatch_result())

    response = _post_decision(robot, rid, resume_mock=resume_mock)

    _assert_approved_on_a_normal_session(response, rid, robot)
    resume_mock.assert_awaited_once()


def test_test_mode_on_robot_approves_with_its_session_and_the_row_marks_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _turn_on(monkeypatch)
    rid = _pending()
    robot = _operator(tenant_id=_TENANT_A, sub=_ROBOT_SUB, sign_in_age=_OLD_SIGN_IN)
    resume_mock = AsyncMock(return_value=_dispatch_result())

    response = _post_decision(robot, rid, resume_mock=resume_mock)

    assert response.status_code == 200, response.text  # type: ignore[attr-defined]
    assert "Request approved" in response.text  # type: ignore[attr-defined]
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    resume_mock.assert_awaited_once()
    payload = _decision_payload(rid)
    assert payload["approval_auth"]["test_mode_robot"] is True
    assert payload["approval_auth"]["method"] == "test_mode_robot_session"
    assert payload["approval_auth"]["channel"] == "web"
    assert payload["approval_auth"]["auth_time"] == robot.auth_time
    assert payload["rule"] == TEST_MODE_ROBOT_RULE


def test_test_mode_on_robot_approves_destructive_requests_one_after_another(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two ``destructive`` requests, one session: both are approved."""
    _turn_on(monkeypatch)
    _seed_tenant(_TENANT_A, "tenant-a")
    robot = _operator(tenant_id=_TENANT_A, sub=_ROBOT_SUB, sign_in_age=_OLD_SIGN_IN)
    robot = robot.model_copy(update={"tenant_role": TenantRole.TENANT_ADMIN})
    for _ in range(2):
        rid = _seed_destructive_request()
        response = _post_decision(robot, rid)
        assert response.status_code == 200, response.text  # type: ignore[attr-defined]
        assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value


def test_test_mode_on_another_person_approves_on_their_normal_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _turn_on(monkeypatch)
    rid = _pending()
    person = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, sign_in_age=_OLD_SIGN_IN)
    resume_mock = AsyncMock(return_value=_dispatch_result())

    response = _post_decision(person, rid, resume_mock=resume_mock)

    _assert_approved_on_a_normal_session(response, rid, person)
    resume_mock.assert_awaited_once()


def test_test_mode_on_another_person_records_no_robot_mark(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _turn_on(monkeypatch)
    rid = _pending()
    person = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, sign_in_age=30)

    response = _post_decision(person, rid)

    assert response.status_code == 200, response.text  # type: ignore[attr-defined]
    payload = _decision_payload(rid)
    assert "test_mode_robot" not in payload["approval_auth"]
    assert "rule" not in payload


def test_test_mode_on_reader_robot_is_refused_as_a_reader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _turn_on(monkeypatch)
    rid = _pending()
    robot = _operator(
        tenant_id=_TENANT_A, sub=_ROBOT_SUB, role=TenantRole.READ_ONLY, approver=False
    )
    resume_mock = AsyncMock(return_value=_dispatch_result())

    response = _post_decision(robot, rid, resume_mock=resume_mock)

    assert response.status_code == 403, response.text  # type: ignore[attr-defined]
    assert response.json() == {"detail": "insufficient_role"}  # type: ignore[attr-defined]
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value
    resume_mock.assert_not_awaited()


@pytest.mark.parametrize("on", [False, True])
def test_banner_only_while_test_mode_is_on(monkeypatch: pytest.MonkeyPatch, on: bool) -> None:
    if on:
        _turn_on(monkeypatch)
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        response = _authenticated_client(session_id).get("/ui/approvals")

    assert response.status_code == 200, response.text
    assert ("data-yolo-banner" in response.text) is on
    assert (TEST_MODE_BANNER in response.text) is on
    if on:
        assert 'class="alert alert-error rounded-none" role="alert" data-yolo-banner' in (
            response.text
        )


def test_step_event_of_a_robot_approve_carries_the_mark(monkeypatch: pytest.MonkeyPatch) -> None:
    _turn_on(monkeypatch)
    robot_rid = _pending()
    person_rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    robot = _operator(tenant_id=_TENANT_A, sub=_ROBOT_SUB, sign_in_age=_OLD_SIGN_IN)
    person = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, sign_in_age=30)

    with _step_events() as events:
        assert _post_decision(robot, robot_rid).status_code == 200  # type: ignore[attr-defined]
        assert _post_decision(person, person_rid).status_code == 200  # type: ignore[attr-defined]

    by_request = {event["approval_request_id"]: event for event in events}
    assert by_request[str(robot_rid)]["decision"] == "approved"
    assert by_request[str(robot_rid)]["test_mode_robot"] is True
    assert by_request[str(person_rid)]["decision"] == "approved"
    assert "test_mode_robot" not in by_request[str(person_rid)]


def test_robot_reject_records_the_mark_and_the_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    _turn_on(monkeypatch)
    rid = _pending()
    robot = _operator(tenant_id=_TENANT_A, sub=_ROBOT_SUB, sign_in_age=_OLD_SIGN_IN)

    with _step_events() as events:
        response = _post_decision(robot, rid, action="reject")

    assert response.status_code == 200, response.text  # type: ignore[attr-defined]
    assert _request_status(rid) == ApprovalRequestStatus.REJECTED.value
    payload = _decision_payload(rid)
    assert payload["decision"] == "rejected"
    assert payload["approval_auth"]["test_mode_robot"] is True
    assert payload["approval_auth"]["method"] == "test_mode_robot_session"
    assert payload["rule"] == TEST_MODE_ROBOT_RULE
    assert [event["test_mode_robot"] for event in events] == [True]


@pytest.mark.parametrize("on", [False, True])
def test_another_persons_reject_has_no_mark(monkeypatch: pytest.MonkeyPatch, on: bool) -> None:
    if on:
        _turn_on(monkeypatch)
    rid = _pending()
    person = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, sign_in_age=_OLD_SIGN_IN)

    with _step_events() as events:
        response = _post_decision(person, rid, action="reject")

    assert response.status_code == 200, response.text  # type: ignore[attr-defined]
    assert _request_status(rid) == ApprovalRequestStatus.REJECTED.value
    payload = _decision_payload(rid)
    assert "approval_auth" not in payload
    assert "rule" not in payload
    assert all("test_mode_robot" not in event for event in events)


@pytest.mark.parametrize("op_id", ["demo.change", "policy.apply"])
def test_robot_approves_its_own_change_of_rights_with_no_sign_in(
    monkeypatch: pytest.MonkeyPatch, op_id: str
) -> None:
    """Its own change of rights or of the policy: no sign-in, the robot mark."""
    _turn_on(monkeypatch)
    rid = _rights_change(_ROBOT_SUB, op_id)

    response = _post_decision(_robot_admin(), rid)

    assert response.status_code == 200, response.text  # type: ignore[attr-defined]
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    payload = _decision_payload(rid)
    assert payload["approval_auth"]["test_mode_robot"] is True
    assert payload["approval_auth"]["method"] == "test_mode_robot_session"
    assert payload["rule"] == TEST_MODE_ROBOT_RULE


def test_robot_approve_button_on_its_own_change_of_rights_asks_for_no_sign_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _turn_on(monkeypatch)
    rid = _rights_change(_ROBOT_SUB)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_ROBOT_SUB)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=_robot_admin()):
            response = client.get(f"/ui/approvals/{rid}")

    assert response.status_code == 200, response.text
    assert 'data-action="approve"' in response.text
    assert 'data-action="sign-in-to-approve"' not in response.text


def test_robot_approves_another_persons_change_of_rights(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _turn_on(monkeypatch)
    rid = _rights_change(_REQUESTER_SUB)

    response = _post_decision(_robot_admin(), rid)

    assert response.status_code == 200, response.text  # type: ignore[attr-defined]
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value
    payload = _decision_payload(rid)
    assert payload["approval_auth"]["test_mode_robot"] is True
    assert payload["rule"] == TEST_MODE_ROBOT_RULE


@pytest.mark.asyncio
async def test_direct_console_run_asks_the_robot_for_a_fresh_sign_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _turn_on(monkeypatch)

    assert await console_run_auth(_robot_admin()) is None
    fresh = await console_run_auth(_robot_admin(sign_in_age=30))
    assert fresh is not None
    assert fresh.method == "fresh_sign_in"
    assert fresh.test_mode_robot is False


_BANNER_INCLUDE = '{% include "_yolo_banner.html" %}'
_OWN_HTML_ELEMENT = re.compile(r"<html[\s>]", re.IGNORECASE)


def _whole_pages() -> list[str]:
    """Every template with its own ``<html>`` element, by path inside the templates folder.

    ``ui/static/src/pwa/offline.html`` is not under the templates folder, so the scan
    does not see it: it is a static file of the installed web app with no data from
    the server, not a console page.
    """
    root = templates_dir()
    return sorted(
        path.relative_to(root).as_posix()
        for path in root.rglob("*.html")
        if _OWN_HTML_ELEMENT.search(path.read_text(encoding="utf-8"))
    )


#: Render values for each whole page except ``base.html``. Not a list of which pages
#: are checked: ``_whole_pages`` finds them, and a page with no entry here fails.
_RENDER_VALUES: dict[str, dict[str, Any]] = {
    "approvals/touch_return.html": {
        "finish_url": f"/ui/approvals/{uuid.uuid4()}/touch/finish?state=flow-state",
    },
    "auth/callback_failed.html": {
        "heading": "Link expired",
        "message": "This sign-in or touch link expired. Nothing was approved.",
        "detail": "authorization_state_expired",
    },
    "auth/session_ended.html": {"sign_in_url": "/ui/auth/login"},
    "auth/sign_out.html": {"csrf_token": "csrf", "sign_out_url": "/ui/auth/logout"},
    "errors/web_error.html": {
        "status": 404,
        "heading": "Page not found",
        "message": "There is no page at this address.",
        "reason": None,
    },
    "tenant/choose.html": {
        "choices": [],
        "current_id": None,
        "csrf_token": "csrf",
        "dashboard_path": "/ui/",
        "notice_text": None,
        "switch_path": "/ui/tenant",
    },
    "tenant/refused.html": {"message": "refused", "picker_path": "/ui/tenant"},
    "broadcast/wall.html": {
        "page_title": "Broadcast",
        "active_surface": "broadcast",
        "operator_sub": _REVIEWER_SUB,
        "tenant_id": str(_TENANT_A),
        "csrf_token": "csrf",
        "session_tenant": None,
        **_feed_context(target_names=[], principal="", target="", page_tenant=str(_TENANT_A)),
    },
}


def test_the_scan_finds_pages_besides_base() -> None:
    """A broken scan that finds nothing, or only ``base.html``, cannot pass the tests below."""
    assert [page for page in _whole_pages() if page != "base.html"]


@pytest.mark.parametrize("template", _whole_pages())
def test_every_whole_page_includes_the_banner(template: str) -> None:
    """Every template with its own ``<html>`` element, ``base.html`` too, includes the banner."""
    assert _BANNER_INCLUDE in (templates_dir() / template).read_text(encoding="utf-8")


@pytest.mark.parametrize("on", [False, True])
@pytest.mark.parametrize("template", [page for page in _whole_pages() if page != "base.html"])
def test_banner_on_the_standalone_pages(on: bool, template: str) -> None:
    """The pages that do not use ``base.html`` show the banner too, from the boot flag only."""
    set_yolo_banner_on(on)

    html = get_jinja_env().get_template(template).render(**_RENDER_VALUES[template])

    assert ("data-yolo-banner" in html) is on
    assert (TEST_MODE_BANNER in html) is on
