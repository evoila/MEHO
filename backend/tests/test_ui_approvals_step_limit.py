# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The per-person limit on approval steps in the web console (#6218).

* A click on Approve or Deny over the decision limit decides nothing. The
  approval window comes back with one sentence, status 429 and
  ``Retry-After``, also for an id that names no request.
* A start of "Approve group in order" over the limit approves nothing.
* The decision limit counts whatever ``APPROVAL_PRESENCE_TOUCH`` says.
* A touch start over the touch limit starts no touch. A start that sends
  no prompt uses up no touch.
* When Valkey is down, a touch does not start, and an approve still works.
* The console script ``approval-step-refused.js`` puts the refused answer
  into the page.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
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
from meho_backplane.ui.paths import static_src_dir, templates_dir
from meho_backplane.ui.routes.approvals.step_limit import STEP_REFUSED_HEADER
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
    _match_code,
    _observe,
    _seed_touch_request,
    _set_challenge,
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
    with patch(_GET_CLIENT, lambda: BrokenValkey()):
        assert _click(touch, "approve", _UNKNOWN).status_code == 404
        response = _click(touch, "approve")
    assert response.status_code == 200, response.text
    assert _request_status(touch.rid) == _APPROVED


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
        "meho_backplane.ui.routes.approvals.touch.build_authorization_request",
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
    with patch(_GET_CLIENT, lambda: BrokenValkey()):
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


def test_with_the_touch_limit_off_every_start_goes_to_keycloak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set(monkeypatch, APPROVAL_TOUCH_START_LIMIT="0")
    touch = _Touch()
    with patch(_GET_CLIENT, lambda: BrokenValkey()):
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
