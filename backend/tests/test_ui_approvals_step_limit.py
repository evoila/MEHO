# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The per-person limit on approval steps in the web console (#6218).

* A click on Approve or Deny over the decision limit decides nothing. The
  approval window comes back with one sentence, status 429 and
  ``Retry-After``, also for an id that names no request.
* A start of "Approve group in order" over the limit approves nothing.
* The decision limit counts whatever ``APPROVAL_PRESENCE_TOUCH`` says.
* Every decision click of a signed-in person counts, also one with a
  reason that is too long or a ticket id that MEHO refuses.
* A touch start over the touch limit starts no touch. A start that sends
  no prompt uses up no touch. A refused start stores no pending sign-in.
* When Valkey is down, a touch does not start, and an approve still works.
  The audit row of that approve says that a touch was tried, and that the
  counter was the cause. An approve after a start over the limit says that
  the limit was the cause.
* A refused "Approve group in order" click marks a step that joined the
  change ticket as new and keeps no yes, so a second try approves no step
  the person did not see.
* A refused step shows again what the person typed. A plain form post
  gets a page with the sentence.
* A refusal whose audit row cannot be written answers 500
  ``audit_write_failed``, and the step stays refused.
* The console script ``approval-step-refused.js`` puts the refused answer
  into the page.
"""

from __future__ import annotations

import asyncio
import copy
import html
import json
import os
import re
import shutil
import subprocess
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequestStatus, AuditLog
from meho_backplane.operations import approval_rate_limit as limits
from meho_backplane.operations.approval_queue import MAX_REASON_LENGTH
from meho_backplane.operations.approval_rate_limit import (
    RATE_LIMITED_PATH,
    TOO_MANY_APPROVAL_STEPS,
    TOUCH_LIMIT_UNAVAILABLE,
)
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth import verifier_store
from meho_backplane.ui.auth.pending_flow_models import UIPendingFlow
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from meho_backplane.ui.paths import static_src_dir, templates_dir
from meho_backplane.ui.routes.approvals.step_limit import STEP_REFUSED_HEADER
from tests._console_app import console_app_guard
from tests._runner_enroll_fakes import BrokenValkey
from tests.conftest import public_jwks
from tests.test_ui_approvals import (
    _HX_HEADERS,
    _RESOLVE_OPERATOR,
    _RESUME_DISPATCH,
    _REVIEWER_SUB,
    _TENANT_A,
    _authenticated_client,
    _bff_env,
    _csrf_token,
    _dispatch_result,
    _operator,
    _request_status,
    _seed_session_sync,
)
from tests.test_ui_approvals_in_order import (
    _REF,
    _RESUME,
    _fake_resume,
    _seed,
    _session,
    _ticket_ids,
)
from tests.test_ui_approvals_in_order import _post as _post_in_order
from tests.test_ui_approvals_touch import (
    _challenges,
    _client,
    _match_code,
    _observe,
    _page,
    _result_section,
    _seed_touch_request,
    _set_challenge,
    _Touch,
)
from tests.test_ui_approvals_touch_failed_start import _rows as _kept_starts
from tests.test_ui_auth_flow import _mock_oidc_metadata

__all__ = ["_bff_env", "_observe", "console_app_guard"]

_PENDING = ApprovalRequestStatus.PENDING.value
_APPROVED = ApprovalRequestStatus.APPROVED.value
_REJECTED = ApprovalRequestStatus.REJECTED.value
_GET_CLIENT = "meho_backplane.operations.approval_rate_limit.get_broadcast_client"
_UNKNOWN = uuid.UUID("99999999-9999-9999-9999-999999999999")
_SECOND_SUB = "reviewer-2"
_NOW = 1_800_000_030  # 30 seconds into a 60 second window
_TYPED = 'the change window of <team A> & "team B"'
_APPROVAL_WINDOW = '<dialog id="meho-approvals-modal"'


@pytest.fixture(autouse=True)
def _one_window(monkeypatch: pytest.MonkeyPatch) -> None:
    """The clock of the counter stands still: every test counts in one window."""
    monkeypatch.setattr(limits, "_now", lambda: _NOW)


def _set(monkeypatch: pytest.MonkeyPatch, **env: str) -> None:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()


def _click(
    touch: _Touch,
    verb: str,
    request_id: object = None,
    *,
    htmx: bool = True,
    reason: str = "checked",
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
            data={"reason": reason},
            headers=headers,
        )


def _start(touch: _Touch, *, htmx: bool = True, reason: str = "checked") -> Any:
    """Open the touch card and click "Touch to approve"."""
    assert touch.card().status_code == 200
    challenge = _challenges()[-1]
    if htmx:
        return touch.start(challenge.id, reason)
    with (
        respx.mock(assert_all_called=False) as router,
        touch.signed_in(),
    ):
        _mock_oidc_metadata(router, jwks=public_jwks(touch.key))
        return touch.client.post(
            f"/ui/approvals/{touch.rid}/touch/start",
            data={
                "challenge_id": str(challenge.id),
                "reason": reason,
                "csrf_token": touch.csrf,
                "meho_tenant": str(_TENANT_A),
            },
        )


def _in_order(session_id: uuid.UUID, resume: AsyncMock, **form: Any) -> Any:
    """Click "Start: approve in order" in the window of the change ticket, with htmx.

    The form lists every request of the ticket now, as if the window had
    just been shown. ``step_id=[...]`` sends the list of an older window.
    """
    csrf = _csrf_token(session_id)
    reviewer = _operator(
        tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.TENANT_ADMIN, sign_in_age=0
    )
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=reviewer),
            patch(_RESUME, resume),
        ):
            return client.post(
                "/ui/approvals/in-order",
                data={
                    "work_ref": _REF,
                    "reason": "change window",
                    "step_id": _ticket_ids(),
                    **form,
                },
                headers={**_HX_HEADERS, CSRF_HEADER_NAME: csrf},
            )


def _limit_rows() -> list[AuditLog]:
    async def _do() -> list[AuditLog]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(select(AuditLog).where(AuditLog.path == RATE_LIMITED_PATH))
            return list(rows.scalars().all())

    return asyncio.run(_do())


def _no_database() -> Any:
    raise OperationalError("INSERT", {}, Exception("the database is away"))


def _reason_field(text: str) -> str:
    """The text in the reason field of the window."""
    found = re.search(r'<textarea[^>]*name="reason"[^>]*>(.*?)</textarea>', text, re.DOTALL)
    assert found is not None, text
    return html.unescape(found.group(1))


def _hidden(text: str, name: str) -> list[str]:
    """The values of the hidden form fields *name* of the window."""
    values = re.findall(rf'<input type="hidden" name="{name}" value="([^"]*)"', text)
    return [html.unescape(value) for value in values]


def _refused_page(response: Any) -> str:
    """The part of a full page that shows a refused step. It is in no window."""
    assert _APPROVAL_WINDOW not in response.text
    assert "<!doctype html>" in response.text.lower()
    found = re.search(
        r"<section[^>]*data-approval-step-refused-page[^>]*>(.*?)</section>",
        response.text,
        re.DOTALL,
    )
    assert found is not None, response.text
    assert "<dialog" not in found.group(1)
    return html.unescape(found.group(1))


# ---------------------------------------------------------------------------
# Approve and Deny
# ---------------------------------------------------------------------------


def _assert_refused(response: Any, status_code: int = 429) -> None:
    """The answer of a refused step: its status, and the header the console script reads."""
    assert response.status_code == status_code, response.text
    assert response.headers[STEP_REFUSED_HEADER] == "1"
    assert response.headers["content-type"].startswith("text/html")
    if status_code == 429:
        assert 1 <= int(response.headers["Retry-After"]) <= 60
        assert TOO_MANY_APPROVAL_STEPS in response.text
    else:
        assert "Retry-After" not in response.headers


@pytest.mark.parametrize("htmx", [True, False], ids=["htmx", "plain"])
@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_a_click_over_the_limit_decides_nothing_and_answers_429_with_the_sentence(
    monkeypatch: pytest.MonkeyPatch, verb: str, htmx: bool
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    # At the limit the click answers as it does without a limit.
    assert _click(touch, verb, _UNKNOWN, htmx=htmx).status_code == 404

    response = _click(touch, verb, htmx=htmx)

    _assert_refused(response)
    assert "Could not complete (429)" in response.text
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    (row,) = _limit_rows()
    assert (row.operator_sub, row.tenant_id, row.status_code) == (_REVIEWER_SUB, _TENANT_A, 429)
    assert row.payload["kind"] == "decision"


@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_a_click_is_counted_with_the_passkey_touch_off(
    monkeypatch: pytest.MonkeyPatch, verb: str
) -> None:
    """The default install: ``APPROVAL_PRESENCE_TOUCH`` is ``off``."""
    _set(monkeypatch, APPROVAL_PRESENCE_TOUCH="off", APPROVAL_DECIDE_LIMIT="1")
    assert get_settings().approval_presence_touch == "off"
    touch = _Touch(level="caution")
    assert _click(touch, verb, _UNKNOWN).status_code == 404

    response = _click(touch, verb)

    _assert_refused(response)
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()


@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_a_click_over_the_limit_for_an_unknown_request_answers_429_not_404(
    monkeypatch: pytest.MonkeyPatch, verb: str
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    assert _click(touch, verb, _UNKNOWN).status_code == 404

    response = _click(touch, verb, _UNKNOWN)

    _assert_refused(response)
    assert "data-approval-step-refused" in response.text
    assert "Could not complete (429)" in response.text
    assert len(_limit_rows()) == 1


def test_every_refused_click_writes_one_audit_row(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    assert _click(touch, "approve", _UNKNOWN).status_code == 404

    for _ in range(3):
        _assert_refused(_click(touch, "approve"))

    rows = _limit_rows()
    assert len(rows) == 3
    assert {row.operator_sub for row in rows} == {_REVIEWER_SUB}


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


@pytest.mark.parametrize("touch_setting", ["off", "observe"])
def test_with_valkey_down_an_approve_click_still_approves(
    monkeypatch: pytest.MonkeyPatch, touch_setting: str
) -> None:
    """An approval must stay possible while the counter store is away."""
    _set(monkeypatch, APPROVAL_PRESENCE_TOUCH=touch_setting, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    with patch(_GET_CLIENT, BrokenValkey):
        assert _click(touch, "approve", _UNKNOWN).status_code == 404
        response = _click(touch, "approve")
    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _APPROVED


@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_a_click_with_a_reason_that_is_too_long_is_counted(
    monkeypatch: pytest.MonkeyPatch, verb: str
) -> None:
    """The click is counted before the fields of the decision are checked."""
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    too_long = "x" * (MAX_REASON_LENGTH + 1)
    # At the limit the click answers as it does without a limit.
    assert _click(touch, verb, reason=too_long).status_code == 422

    over = _click(touch, verb)
    over_and_too_long = _click(touch, verb, reason=too_long)

    _assert_refused(over)
    _assert_refused(over_and_too_long)
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    assert len(_limit_rows()) == 2


@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_a_click_for_an_id_that_is_no_id_is_counted(
    monkeypatch: pytest.MonkeyPatch, verb: str
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    assert _click(touch, verb, "no-id").status_code == 422

    over = _click(touch, verb)
    over_and_no_id = _click(touch, verb, "no-id", reason=_TYPED)

    _assert_refused(over)
    _assert_refused(over_and_no_id)
    assert "data-approval-step-refused" in over_and_no_id.text
    assert _request_status(touch.rid) == _PENDING


@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_a_refused_click_shows_the_typed_reason_again(
    monkeypatch: pytest.MonkeyPatch, verb: str
) -> None:
    """A second try sends the same reason: the reason field is not empty."""
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    assert _click(touch, verb, _UNKNOWN).status_code == 404

    response = _click(touch, verb, reason=_TYPED)

    _assert_refused(response)
    assert _APPROVAL_WINDOW in response.text
    assert _reason_field(response.text) == _TYPED
    assert f'hx-post="/ui/approvals/{touch.rid}/{verb}"' in response.text
    assert _request_status(touch.rid) == _PENDING


def test_a_refused_click_for_an_unknown_request_shows_the_typed_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The small window has no form. It still shows the text, so it is not lost."""
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    assert _click(touch, "approve", _UNKNOWN).status_code == 404

    response = _click(touch, "approve", _UNKNOWN, reason=_TYPED)

    _assert_refused(response)
    assert '<form method="post"' not in response.text
    found = re.search(r"data-approval-step-refused-reason>(.*?)</p>", response.text, re.DOTALL)
    assert found is not None, response.text
    assert html.unescape(found.group(1)) == _TYPED


@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_a_refused_plain_form_post_shows_the_sentence_in_the_page(
    monkeypatch: pytest.MonkeyPatch, verb: str
) -> None:
    """Without htmx no script opens a window, so the answer is a page, not a closed window."""
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    assert _click(touch, verb, _UNKNOWN, htmx=False).status_code == 404

    plain = _click(touch, verb, htmx=False, reason=_TYPED)
    with_htmx = _click(touch, verb, reason=_TYPED)

    _assert_refused(plain)
    shown = _refused_page(plain)
    assert "Could not complete (429)" in shown
    assert TOO_MANY_APPROVAL_STEPS in shown
    assert _TYPED in shown
    # htmx keeps the window: the console script opens it after the swap.
    _assert_refused(with_htmx)
    assert _APPROVAL_WINDOW in with_htmx.text
    assert _request_status(touch.rid) == _PENDING


@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_a_refused_click_whose_audit_row_cannot_be_written_answers_the_audit_failure(
    monkeypatch: pytest.MonkeyPatch, verb: str
) -> None:
    """Never 429 for a refusal that has no audit row. The request stays pending."""
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch(level="caution")
    assert _click(touch, verb, _UNKNOWN).status_code == 404

    with patch.object(limits, "get_sessionmaker", _no_database):
        response = _click(touch, verb)

    assert response.status_code == 500, response.text
    assert "audit_write_failed" in response.text
    assert TOO_MANY_APPROVAL_STEPS not in response.text
    assert STEP_REFUSED_HEADER not in response.headers
    assert "Retry-After" not in response.headers
    assert _request_status(touch.rid) == _PENDING
    touch.resume.assert_not_awaited()
    assert _limit_rows() == []


# ---------------------------------------------------------------------------
# Approve group in order
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("touch_setting", ["off", "observe"])
def test_an_in_order_run_over_the_limit_approves_nothing(
    monkeypatch: pytest.MonkeyPatch, touch_setting: str
) -> None:
    _set(monkeypatch, APPROVAL_PRESENCE_TOUCH=touch_setting, APPROVAL_DECIDE_LIMIT="1")
    assert get_settings().approval_presence_touch == touch_setting
    session_id = _session()
    first = _seed(1, "caution")
    resume = _fake_resume(failing_ops=set())
    at_the_limit = _post_in_order(session_id, resume)
    assert at_the_limit.status_code == 200, at_the_limit.text
    assert _request_status(first) == _APPROVED
    second = _seed(2, "caution")

    response = _post_in_order(session_id, resume)

    _assert_refused(response)
    assert "Approved 1 step in order" not in response.text
    assert _request_status(second) == _PENDING
    assert resume.await_count == 1


def test_an_in_order_run_with_a_ticket_that_meho_refuses_is_counted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The click is counted before the ticket id of the form is checked."""
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    session_id = _session()
    step = _seed(1, "caution")
    resume = _fake_resume(failing_ops=set())
    # At the limit the click answers as it does without a limit.
    assert _in_order(session_id, resume, work_ref="").status_code == 422

    over = _in_order(session_id, resume)
    over_and_refused_ticket = _in_order(session_id, resume, work_ref="")

    _assert_refused(over)
    _assert_refused(over_and_refused_ticket)
    assert "data-approval-step-refused" in over_and_refused_ticket.text
    assert _request_status(step) == _PENDING
    resume.assert_not_awaited()
    assert len(_limit_rows()) == 2


def test_an_in_order_run_with_a_reason_that_is_too_long_is_counted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    session_id = _session()
    step = _seed(1, "caution")
    resume = _fake_resume(failing_ops=set())
    too_long = "x" * (MAX_REASON_LENGTH + 1)
    assert _in_order(session_id, resume, reason=too_long).status_code == 422

    over = _in_order(session_id, resume)

    _assert_refused(over)
    assert _request_status(step) == _PENDING
    resume.assert_not_awaited()


def test_a_refused_in_order_start_shows_the_typed_reason_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    session_id = _session()
    resume = _fake_resume(failing_ops=set())
    assert _in_order(session_id, resume, work_ref="").status_code == 422
    step = _seed(1, "caution")

    response = _in_order(session_id, resume, reason=_TYPED)

    _assert_refused(response)
    assert _reason_field(response.text) == _TYPED
    assert _hidden(response.text, "work_ref") == [_REF]
    assert _hidden(response.text, "step_id") == [str(step)]
    assert _hidden(response.text, "confirm_id") == []
    assert _request_status(step) == _PENDING


def test_a_refused_yes_to_a_dangerous_step_asks_about_that_step_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The form holds the same yes and the same reason, so a second try decides the same."""
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    session_id = _session()
    step = _seed(1, "dangerous")
    resume = _fake_resume(failing_ops=set())
    # At the limit: the run stops at the dangerous step and asks.
    asked = _in_order(session_id, resume, reason=_TYPED)
    assert asked.status_code == 200, asked.text
    assert _hidden(asked.text, "confirm_id") == [str(step)]

    response = _in_order(session_id, resume, reason=_TYPED, confirm_id=str(step))

    _assert_refused(response)
    assert _hidden(response.text, "confirm_id") == [str(step)]
    assert _hidden(response.text, "reason") == [_TYPED]
    assert _hidden(response.text, "work_ref") == [_REF]
    assert _hidden(response.text, "step_id") == [str(step)]
    assert _request_status(step) == _PENDING
    resume.assert_not_awaited()


def _form_of(window: str) -> dict[str, Any]:
    """The fields a click in the in-order *window* sends, as the browser reads them."""
    reason = _hidden(window, "reason") or [_reason_field(window)]
    form: dict[str, Any] = {
        "work_ref": _hidden(window, "work_ref")[0],
        "step_id": _hidden(window, "step_id"),
        "reason": reason[0],
    }
    confirm_id = _hidden(window, "confirm_id")
    if confirm_id:
        form["confirm_id"] = confirm_id[0]
    return form


def test_a_retry_after_a_refused_yes_approves_no_step_that_joined_the_ticket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A step joins while the person says yes to a dangerous step, and the yes gets a 429.

    The refused window marks the step as new and keeps no yes. A second try
    in the next window is a fresh start: it asks about the dangerous step
    again and approves nothing.
    """
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    session_id = _session()
    dangerous = _seed(1, "dangerous")
    resume = _fake_resume(failing_ops=set())
    # At the limit: the run stops at the dangerous step and asks.
    asked = _in_order(session_id, resume, reason=_TYPED)
    assert _hidden(asked.text, "confirm_id") == [str(dangerous)]
    joined = _seed(2, "caution")

    refused = _in_order(session_id, resume, **_form_of(asked.text))
    monkeypatch.setattr(limits, "_now", lambda: _NOW + 60)
    retry = _in_order(session_id, resume, **_form_of(refused.text))

    _assert_refused(refused)
    assert retry.status_code == 200, retry.text
    assert (_request_status(dangerous), _request_status(joined)) == (_PENDING, _PENDING)
    resume.assert_not_awaited()
    # The refused window: the new step is marked, and the yes is gone.
    assert "data-approval-in-order-unseen" in refused.text
    assert refused.text.count("data-approval-in-order-new") == 1
    assert _hidden(refused.text, "confirm_id") == []
    assert _hidden(refused.text, "step_id") == [str(dangerous), str(joined)]
    assert _reason_field(refused.text) == _TYPED
    assert 'data-confirm="in-order-start"' in refused.text
    # The second try asks about the dangerous step, as a fresh start does.
    assert _hidden(retry.text, "confirm_id") == [str(dangerous)]


def test_a_refused_start_marks_a_step_that_joined_the_ticket_as_new(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    session_id = _session()
    resume = _fake_resume(failing_ops=set())
    assert _in_order(session_id, resume, work_ref="").status_code == 422
    seen = _seed(1, "caution")
    joined = _seed(2, "caution")

    response = _in_order(session_id, resume, reason=_TYPED, step_id=[str(seen)])

    _assert_refused(response)
    assert "data-approval-in-order-unseen" in response.text
    assert "New: step 2 (op.step2)" in response.text
    assert response.text.count("data-approval-in-order-new") == 1
    assert _hidden(response.text, "step_id") == [str(seen), str(joined)]
    assert _reason_field(response.text) == _TYPED
    assert (_request_status(seen), _request_status(joined)) == (_PENDING, _PENDING)
    resume.assert_not_awaited()


def test_a_refused_plain_in_order_post_shows_the_sentence_in_the_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_DECIDE_LIMIT="1")
    session_id = _session()
    resume = _fake_resume(failing_ops=set())
    assert _post_in_order(session_id, resume, work_ref="").status_code == 422
    step = _seed(1, "caution")

    # The helper sends no ``HX-Request`` header: a plain form post.
    response = _post_in_order(session_id, resume, reason=_TYPED)

    _assert_refused(response)
    shown = _refused_page(response)
    assert TOO_MANY_APPROVAL_STEPS in shown
    assert _TYPED in shown
    assert _request_status(step) == _PENDING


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

    _assert_refused(response)
    assert "HX-Redirect" not in response.headers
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

    _assert_refused(response)
    assert "location" not in response.headers


def test_a_challenge_that_ended_uses_up_no_touch(monkeypatch: pytest.MonkeyPatch) -> None:
    """No prompt starts for a card that took too long, so the new card can start one."""
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1")
    touch = _Touch()
    first = touch.card()
    (ended,) = _challenges()
    _set_challenge(ended.id, expires_at=datetime.now(UTC) - timedelta(seconds=1))

    new_card = touch.start(ended.id)

    assert new_card.status_code == 200, new_card.text
    assert "That took too long. Here is a new match code." in new_card.text
    assert _match_code(new_card.text) != _match_code(first.text)
    assert _limit_rows() == []
    # The new card starts the first prompt of the window.
    started = touch.start(_challenges()[-1].id)
    assert started.status_code == 204, started.text
    assert "HX-Redirect" in started.headers
    # The prompt was counted: the next start is over the limit of one.
    _assert_refused(_start(touch))


def test_a_start_that_cannot_reach_keycloak_uses_up_no_touch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1")
    touch = _Touch()
    assert touch.card().status_code == 200
    with patch(
        "meho_backplane.ui.routes.approvals.touch.prepare_authorization_request",
        side_effect=httpx.ConnectError("no answer"),
    ):
        not_started = touch.start(_challenges()[-1].id)
    assert not_started.status_code == 200, not_started.text
    assert "HX-Redirect" not in not_started.headers
    assert TOO_MANY_APPROVAL_STEPS not in not_started.text

    started = _start(touch)

    assert started.status_code == 204, started.text
    assert _limit_rows() == []


def test_with_the_passkey_touch_off_a_start_counts_nothing_and_starts_nothing(
    monkeypatch: pytest.MonkeyPatch, approval_step_counter: Any
) -> None:
    """The start route answers only while the touch is on, so its limit has no switch."""
    touch = _Touch()
    assert touch.card().status_code == 200
    challenge = _challenges()[-1]
    _set(monkeypatch, APPROVAL_PRESENCE_TOUCH="off", APPROVAL_TOUCH_START_LIMIT="1")

    answers = [touch.start(challenge.id) for _ in range(3)]

    assert [answer.status_code for answer in answers] == [200, 200, 200]
    assert all("HX-Redirect" not in answer.headers for answer in answers)
    assert approval_step_counter.calls == 0


def test_a_touch_start_does_not_use_up_the_decision_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1", APPROVAL_DECIDE_LIMIT="1")
    touch = _Touch()
    assert _start(touch).status_code == 204
    _assert_refused(_start(touch))

    response = _click(touch, "approve")

    assert TOO_MANY_APPROVAL_STEPS not in response.text
    assert _request_status(touch.rid) == _APPROVED


@pytest.mark.parametrize("htmx", [True, False], ids=["htmx", "plain"])
def test_with_valkey_down_a_touch_does_not_start_and_the_person_can_still_approve(
    htmx: bool,
) -> None:
    touch = _Touch()
    with patch(_GET_CLIENT, BrokenValkey):
        response = _start(touch, htmx=htmx)

        _assert_refused(response, 503)
        assert "HX-Redirect" not in response.headers
        assert "location" not in response.headers
        assert TOUCH_LIMIT_UNAVAILABLE in response.text
        assert _request_status(touch.rid) == _PENDING
        assert _limit_rows() == []

        # The sign-in check still decides: the normal approve works.
        _click(touch, "approve")
    assert _request_status(touch.rid) == _APPROVED


def _pending_sign_ins() -> list[str]:
    """The pending sign-ins in the store, oldest first, by the hash of their ``state``."""

    async def _keys() -> list[str]:
        async with get_sessionmaker()() as session:
            rows = await session.scalars(
                select(UIPendingFlow.state_hash).order_by(UIPendingFlow.created_at)
            )
            return list(rows)

    return asyncio.run(_keys())


def _full_store_of_other_people(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """A store of pending sign-ins that is full: one more would drop the oldest."""
    monkeypatch.setattr(verifier_store, "MAX_PENDING_FLOWS", 2)
    verifier_store.reset_verifier_store_for_testing()
    store = verifier_store.get_verifier_store()
    for state in ("sign-in-of-person-b", "sign-in-of-person-c"):
        asyncio.run(
            store.put(state, code_verifier="v", return_to="/ui/", browser_binding=f"b-{state}")
        )
    return _pending_sign_ins()


@pytest.fixture
def _own_store_of_pending_sign_ins() -> Any:
    yield
    verifier_store.reset_verifier_store_for_testing()


@pytest.mark.usefixtures("_own_store_of_pending_sign_ins")
def test_a_touch_start_over_the_limit_takes_no_place_in_the_store_of_pending_sign_ins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A refused touch cannot finish, so it must not push out a sign-in that can."""
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1")
    touch = _Touch()
    others = _full_store_of_other_people(monkeypatch)
    # The start that is allowed stores its pending sign-in, in the place of the oldest.
    assert _start(touch).status_code == 204
    (allowed,) = touch.query["state"]
    assert _pending_sign_ins() == [others[1], verifier_store._state_hash(allowed)]

    response = _start(touch)

    _assert_refused(response)
    assert _pending_sign_ins() == [others[1], verifier_store._state_hash(allowed)]


@pytest.mark.usefixtures("_own_store_of_pending_sign_ins")
def test_a_touch_start_that_cannot_be_counted_takes_no_place_in_the_store_of_pending_sign_ins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    touch = _Touch()
    others = _full_store_of_other_people(monkeypatch)

    with patch(_GET_CLIENT, BrokenValkey):
        response = _start(touch)

    _assert_refused(response, 503)
    assert _pending_sign_ins() == others


@pytest.mark.parametrize("status_code", [429, 503])
def test_a_refused_touch_start_shows_the_same_card_with_the_typed_reason(
    monkeypatch: pytest.MonkeyPatch, status_code: int
) -> None:
    """A second try sends the same challenge and the same reason, from both forms of the card."""
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1")
    touch = _Touch()
    if status_code == 429:
        assert _start(touch).status_code == 204
    card = touch.card(_TYPED)
    challenge = _challenges()[-1]

    with patch(_GET_CLIENT, BrokenValkey if status_code == 503 else limits.get_broadcast_client):
        response = touch.start(challenge.id, _TYPED)

    _assert_refused(response, status_code)
    assert 'data-testid="approval-touch-card"' in response.text
    assert f"Could not complete ({status_code})" in response.text
    assert _match_code(response.text) == _match_code(card.text)
    assert _hidden(response.text, "challenge_id") == [str(challenge.id)]
    # "Touch to approve" and "Approve without a passkey" both send the reason.
    assert _hidden(response.text, "reason") == [_TYPED, _TYPED]
    assert len(_challenges()) == (2 if status_code == 429 else 1)
    assert _request_status(touch.rid) == _PENDING


@pytest.mark.parametrize("status_code", [429, 503])
def test_a_refused_plain_touch_start_shows_the_sentence_in_the_page(
    monkeypatch: pytest.MonkeyPatch, status_code: int
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1")
    touch = _Touch()
    if status_code == 429:
        assert _start(touch, htmx=False).status_code == 303

    with patch(_GET_CLIENT, BrokenValkey if status_code == 503 else limits.get_broadcast_client):
        response = _start(touch, htmx=False, reason=_TYPED)

    _assert_refused(response, status_code)
    shown = _refused_page(response)
    assert f"Could not complete ({status_code})" in shown
    assert (TOO_MANY_APPROVAL_STEPS if status_code == 429 else TOUCH_LIMIT_UNAVAILABLE) in shown
    assert _TYPED in shown
    assert "location" not in response.headers


@pytest.mark.parametrize("htmx", [True, False], ids=["htmx", "plain"])
def test_a_touch_that_could_not_be_counted_is_on_the_audit_row_of_the_approve(htmx: bool) -> None:
    """The row and the result page name the counter as the cause, not Keycloak."""
    touch = _Touch()
    with patch(_GET_CLIENT, BrokenValkey):
        _assert_refused(_start(touch, htmx=htmx), 503)
    challenge = _challenges()[-1]

    _click(touch, "approve")

    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {
        "result": "not_started_counter_unavailable",
        "challenge_id": str(challenge.id),
    }
    page = _page(touch, "")
    assert "MEHO could not count the passkey touch, so it did not start it." in page
    assert "MEHO approved the request with your sign-in, as before." in page
    assert "Keycloak" not in _result_section(page)


@pytest.mark.parametrize("htmx", [True, False], ids=["htmx", "plain"])
def test_a_touch_start_over_the_limit_is_on_the_audit_row_of_the_approve(
    monkeypatch: pytest.MonkeyPatch, htmx: bool
) -> None:
    """An approve without a passkey after a 429 says that a touch was tried, and why not."""
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1")
    touch = _Touch()
    assert _start(touch, htmx=htmx).status_code == (204 if htmx else 303)
    _assert_refused(_start(touch, htmx=htmx))
    challenge = _challenges()[-1]

    _click(touch, "approve")

    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() == {
        "result": "not_started_rate_limited",
        "challenge_id": str(challenge.id),
    }
    page = _page(touch, "")
    assert (
        "MEHO did not start the passkey touch: too many passkey touches were started "
        "in a short time."
    ) in " ".join(page.split())
    assert "MEHO approved the request with your sign-in, as before." in page
    # The refusal itself keeps its own audit row, as before.
    (row,) = _limit_rows()
    assert (row.path, row.payload["kind"], row.payload["limit"]) == (
        RATE_LIMITED_PATH,
        "touch_start",
        1,
    )


def test_a_start_that_works_after_a_refused_one_drops_the_note_of_the_refused_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The note is for an approve without a passkey. A touch that starts later needs none."""
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1")
    touch = _Touch()
    assert _start(touch).status_code == 204
    _assert_refused(_start(touch))
    assert [kept.reason for kept in _kept_starts(touch.rid)] == ["not_started_rate_limited"]
    monkeypatch.setattr(limits, "_now", lambda: _NOW + 60)
    assert _start(touch).status_code == 204
    assert _kept_starts(touch.rid) == []

    _click(touch, "approve")

    assert _request_status(touch.rid) == _APPROVED
    assert touch.recorded() is None


def test_a_refused_touch_start_whose_audit_row_cannot_be_written_answers_the_audit_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Never 429 for a refusal that has no audit row. No touch starts."""
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="1")
    touch = _Touch()
    assert _start(touch).status_code == 204

    with patch.object(limits, "get_sessionmaker", _no_database):
        response = _start(touch)

    assert response.status_code == 500, response.text
    assert "audit_write_failed" in response.text
    assert "HX-Redirect" not in response.headers
    assert STEP_REFUSED_HEADER not in response.headers
    assert _request_status(touch.rid) == _PENDING
    assert _limit_rows() == []


def test_with_the_touch_limit_off_every_start_goes_to_keycloak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="0")
    touch = _Touch()
    with patch(_GET_CLIENT, BrokenValkey):
        for _ in range(3):
            assert _start(touch).status_code == 204


# ---------------------------------------------------------------------------
# The console script that puts a refused step into the page
# ---------------------------------------------------------------------------

_SCRIPT = static_src_dir() / "app" / "approval-step-refused.js"

requires_node = pytest.mark.skipif(
    shutil.which("node") is None and os.environ.get("MEHO_REQUIRE_NODE") != "1",
    reason="node not on PATH (set MEHO_REQUIRE_NODE=1 to force)",
)

# Loads the script, then calls the listener once per case. A case is
# [status, headers]; the answer is [returned, shouldSwap, isError].
_DRIVER = r"""
"use strict";
const fs = require("fs");
const vm = require("vm");
const cases = JSON.parse(process.argv[2]);
let listener = null;
const window = {};
const body = { addEventListener: (name, fn) => { if (name === "htmx:beforeSwap") listener = fn; } };
vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), { document: { body }, window });
const out = cases.map(([status, headers]) => {
  const lower = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;
  const xhr = { status, getResponseHeader: (name) => lower[name.toLowerCase()] ?? null };
  const detail = { xhr, shouldSwap: false, isError: true };
  const returned = listener({ detail });
  return [returned, detail.shouldSwap, detail.isError];
});
process.stdout.write(JSON.stringify(out));
"""

_HTML = {"content-type": "text/html; charset=utf-8"}


def _run_script(cases: list[tuple[int, dict[str, str]]]) -> list[list[bool]]:
    result = subprocess.run(
        ["node", "-e", _DRIVER, str(_SCRIPT), json.dumps(cases)],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    answer: list[list[bool]] = json.loads(result.stdout)
    return answer


@requires_node
@pytest.mark.parametrize("status_code", [429, 503])
def test_the_console_script_swaps_a_refused_step_in(status_code: int) -> None:
    (answer,) = _run_script([(status_code, {**_HTML, STEP_REFUSED_HEADER: "1"})])

    assert answer == [True, True, False]


@requires_node
@pytest.mark.parametrize(
    "case",
    [
        (429, _HTML),
        (429, {"content-type": "application/json", STEP_REFUSED_HEADER: "1"}),
        (422, {**_HTML, STEP_REFUSED_HEADER: "1"}),
        (500, _HTML),
    ],
    ids=["no-header", "json", "other-status", "server-error"],
)
def test_the_console_script_leaves_every_other_error_answer_alone(
    case: tuple[int, dict[str, str]],
) -> None:
    (answer,) = _run_script([case])

    assert answer == [False, False, True]


def test_every_console_page_loads_the_script_for_a_refused_step() -> None:
    head = (templates_dir() / "_head_assets.html").read_text(encoding="utf-8")

    assert '<script src="/ui/static/src/app/approval-step-refused.js" defer></script>' in head
    assert head.index("htmx.min.js") < head.index("approval-step-refused.js")
    assert f'var HEADER = "{STEP_REFUSED_HEADER}";' in _SCRIPT.read_text(encoding="utf-8")
