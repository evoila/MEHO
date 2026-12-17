# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the console "Approve group in order" action (#3597).

``GET`` / ``POST /ui/approvals/in-order`` approve the pending requests of one
change ticket oldest first. Caution steps go on by themselves, a dangerous or
destructive step waits for a per-step yes (``confirm_id``), and the run stops
at the first step whose run fails or whose approval is refused. The steps
after a stop stay pending. A second run skips only the steps that were
approved and ran OK. The run approves only the steps the form listed
(``step_id``): a pending request that joined the ticket later stops it
before anything is approved.

The harness (app, session, CSRF, the patched operator) is the one
``test_ui_approvals.py`` uses. The run of an approved op is replaced by a
stand-in that stores a result on the row the way the real resume does, so
a second run can read it. A second stand-in plays the waiting requester:
it answers ``already_resumed`` and stores the result a little later, the
way the in-process agent waiter does.
"""

from __future__ import annotations

import asyncio
import html
import time
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import quote

import pytest
import respx
from sqlalchemy import select, update

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalPresenceChallenge,
    ApprovalRequest,
    ApprovalRequestStatus,
)
from meho_backplane.operations._secret_values import has_caller_only_fields
from meho_backplane.operations.approved_reveal import (
    SHOW_VALUE_STEP,
    WAITING_FOR_REQUESTER,
    waits_for_requester,
)
from meho_backplane.settings import get_settings
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from meho_backplane.ui.routes.approvals import in_order
from meho_backplane.ui.routes.approvals.in_order import group_warnings
from meho_backplane.ui.routes.work_ref_form import WORK_REF_REFUSED_HEADER
from tests.test_ui_approvals import (
    _RESOLVE_OPERATOR,
    _REVIEWER_SUB,
    _TENANT_A,
    _authenticated_client,
    _bff_env,  # noqa: F401 -- autouse fixture: pins the BFF env for these tests
    _checked_operator,  # noqa: F401 -- autouse fixture: a checked operator login by default
    _csrf_token,
    _decision_approval_auth,
    _operator,
    _request_status,
    _seed_session_sync,
    _seed_tenant,
)

_RESUME = "meho_backplane.ui.routes.approvals.in_order.resume_dispatch_after_approval"
_REF = "gh:example/repo#7"
_REF_Q = quote(_REF, safe="")
_BASE = datetime(2026, 10, 30, 8, 0, tzinfo=UTC)


def _seed(
    step: int,
    level: str,
    *,
    status_value: str = ApprovalRequestStatus.PENDING.value,
    resume_result: dict[str, Any] | None = None,
    principal_sub: str = "agent-7",
    created_at: datetime | None = None,
    op_id: str | None = None,
    reveal_secret: bool = False,
) -> uuid.UUID:
    """Insert step *step* of change ticket ``_REF`` at risk level *level*."""
    rid = uuid.uuid4()
    op_id = op_id or f"op.step{step}"

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                ApprovalRequest(
                    id=rid,
                    tenant_id=_TENANT_A,
                    run_id=None,
                    principal_sub=principal_sub,
                    op_id=op_id,
                    connector_id="linux",
                    target_id=None,
                    params_hash="0" * 64,
                    params={"path": "/etc/example"},
                    proposed_effect={
                        "op_id": op_id,
                        "safety_level": level,
                        "registered_level": level,
                    },
                    preview_hash="1" * 64 if level == "destructive" else None,
                    status=status_value,
                    work_ref=_REF,
                    created_at=created_at or _BASE + timedelta(minutes=step),
                    expires_at=datetime.now(UTC) + timedelta(days=1),
                    resumed_at=_BASE if resume_result is not None else None,
                    resume_result=resume_result,
                    decided_at=_BASE if status_value != "pending" else None,
                    reviewed_by="op-1" if status_value != "pending" else None,
                    reveal_secret=reveal_secret,
                )
            )

    asyncio.run(_do())
    return rid


def _fake_resume(failing_ops: set[str]) -> AsyncMock:
    """Stand in for the run of an approved op; store its result on the row."""

    async def _run(*, operator: Any, request: ApprovalRequest, params: Any) -> SimpleNamespace:
        status = "error" if request.op_id in failing_ops else "ok"
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(ApprovalRequest)
                .where(ApprovalRequest.id == request.id)
                .values(resumed_at=datetime.now(UTC), resume_result={"status": status})
            )
        error = "connector_error: file not found" if status == "error" else None
        return SimpleNamespace(status=status, op_id=request.op_id, result={}, error=error)

    return AsyncMock(side_effect=_run)


async def _store_result(request_id: uuid.UUID, status: str) -> None:
    async with get_sessionmaker()() as session, session.begin():
        error = "connector_error: disk full" if status != "ok" else None
        await session.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == request_id)
            .values(resume_result={"status": status, "error": error})
        )


def _fake_other_caller(results: dict[str, str | None], *, after: float = 0.2) -> AsyncMock:
    """Stand in for a run another caller claimed (``already_resumed``).

    Marks the row as claimed and answers at once. The result named in
    *results* for the op (``None`` for none) lands on the row *after*
    seconds later, from a background task, like the agent waiter's write.
    """
    tasks: list[asyncio.Task[None]] = []

    async def _run(*, operator: Any, request: ApprovalRequest, params: Any) -> SimpleNamespace:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(ApprovalRequest)
                .where(ApprovalRequest.id == request.id)
                .values(resumed_at=datetime.now(UTC))
            )
        status = results.get(request.op_id)
        if status is not None:

            async def _later() -> None:
                await asyncio.sleep(after)
                await _store_result(request.id, status)

            tasks.append(asyncio.get_running_loop().create_task(_later()))
        return SimpleNamespace(status="already_resumed", op_id=request.op_id, result={}, error=None)

    return AsyncMock(side_effect=_run)


def _post(
    session_id: uuid.UUID,
    resume: AsyncMock,
    *,
    sid: str = "kc-sid-1",
    sign_in_age: int | None = 0,
    auth_time: int | None = None,
    operator: Operator | None = None,
    step_ids: list[str] | None = None,
    **form: str,
) -> Any:
    """POST a run as the reviewer.

    *sid* and *auth_time* name the sign-in behind the session: two posts
    with the same pair come from one sign-in. *auth_time* pins the time;
    without it the sign-in is from now minus *sign_in_age* seconds.
    *operator* replaces the default reviewer (an admin). *step_ids* are the
    ids the form lists; by default every request of the ticket now, as if
    the modal had just been rendered.
    """
    if step_ids is None:
        step_ids = _ticket_ids()
    csrf = _csrf_token(session_id)
    # An admin, so the reviewer may approve the dangerous and destructive
    # steps of another person too (#3328).
    operator = operator or _operator(
        tenant_id=_TENANT_A,
        sub=_REVIEWER_SUB,
        role=TenantRole.TENANT_ADMIN,
        sid=sid,
        sign_in_age=sign_in_age,
    )
    if auth_time is not None:
        operator = operator.model_copy(update={"auth_time": auth_time})
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        client.cookies.set(CSRF_COOKIE_NAME, csrf)
        with (
            patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
            patch(_RESUME, resume),
        ):
            return client.post(
                "/ui/approvals/in-order",
                data={"work_ref": _REF, "reason": "change window", "step_id": step_ids, **form},
                headers={CSRF_HEADER_NAME: csrf},
            )


def _ticket_ids() -> list[str]:
    """The ids of every request of change ticket ``_REF``."""

    async def _read() -> list[str]:
        async with get_sessionmaker()() as session:
            rows = await session.scalars(
                select(ApprovalRequest.id).where(ApprovalRequest.work_ref == _REF)
            )
            return [str(rid) for rid in rows]

    return asyncio.run(_read())


def _form_step_ids(body: str) -> list[str]:
    """The ``step_id`` values of the rendered form."""
    marker = 'name="step_id" value="'
    return [part.split('"', 1)[0] for part in body.split(marker)[1:]]


def _get(session_id: uuid.UUID, path: str) -> Any:
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        return client.get(path)


def _plan(session_id: uuid.UUID, operator: Operator | None = None, *, work_ref: str = _REF) -> Any:
    """Open the in-order modal of *work_ref* as *operator* (default: an admin)."""
    operator = operator or _operator(
        tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.TENANT_ADMIN
    )
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            return client.get("/ui/approvals/in-order", params={"work_ref": work_ref})


def _admin() -> Operator:
    """A person in the MEHO-Admins group, with the tenant admin role."""
    return _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.TENANT_ADMIN)


def _step_row(body: str, step: int) -> str:
    """The rendered row of step *step*."""
    return body.split(f'data-approval-in-order-step="{step}"')[1].split("</li>")[0]


def _session() -> uuid.UUID:
    _seed_tenant(_TENANT_A, "tenant-a")
    return _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)


def test_history_offers_in_order_button_only_for_a_ticket_with_pending_steps() -> None:
    session_id = _session()
    _seed(1, "caution")
    _seed(2, "caution")

    filtered = _get(session_id, f"/ui/approvals/list?tab=pending&work_ref={_REF_Q}")
    unfiltered = _get(session_id, "/ui/approvals/list?tab=pending")
    other_tab = _get(session_id, f"/ui/approvals/list?tab=all&work_ref={_REF_Q}")

    assert filtered.status_code == 200
    assert "data-approval-in-order-open" in filtered.text
    assert "/ui/approvals/in-order?work_ref=gh%3Aexample/repo%237" in filtered.text
    assert "data-approval-in-order-open" not in unfiltered.text
    assert "data-approval-in-order-open" not in other_tab.text


def _set_work_ref(request_id: uuid.UUID, work_ref: str) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(ApprovalRequest)
                .where(ApprovalRequest.id == request_id)
                .values(work_ref=work_ref)
            )

    asyncio.run(_do())


@pytest.mark.parametrize(
    ("typed", "stored"),
    [("  " + "x" * 256 + "  ", "x" * 256), ("A\u0308" * 130, "\u00c4" * 130)],
    ids=["padded-256", "decomposed-130"],
)
def test_plan_counts_the_ticket_id_length_after_cleaning(typed: str, stored: str) -> None:
    """The page checks the ticket id like the approvals search box: clean, then count."""
    session_id = _session()
    _set_work_ref(_seed(1, "caution"), stored)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.TENANT_ADMIN)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get("/ui/approvals/in-order", params={"work_ref": typed})

    assert response.status_code == 200, response.text
    assert 'data-approval-in-order-step="1"' in response.text


@pytest.mark.parametrize(
    ("typed", "message"),
    [
        ("CHG\u200b1", "control or invisible characters"),
        ("x" * 257, "at most 256 characters"),
        ("   ", "must name a change ticket"),
    ],
    ids=["invisible", "too-long", "blank"],
)
def test_plan_refuses_a_bad_ticket_id(typed: str, message: str) -> None:
    """A refused value is a 422 window that shows the rule and lists no step."""
    session_id = _session()
    _seed(1, "caution")
    response = _get(session_id, f"/ui/approvals/in-order?work_ref={quote(typed, safe='')}")

    assert response.status_code == 422, response.text
    assert response.headers[WORK_REF_REFUSED_HEADER] == "1"
    assert "data-approval-in-order-refused" in response.text
    assert message in response.text
    assert "data-approval-in-order-step" not in response.text


def test_run_with_a_bad_ticket_id_shows_the_rule_and_approves_nothing() -> None:
    """A POST with a refused ticket id answers with the rule and leaves the steps pending."""
    session_id = _session()
    first = _seed(1, "caution")
    resume = _fake_resume(set())

    response = _post(session_id, resume, work_ref="CHG\u200b1")

    resume.assert_not_awaited()
    assert response.status_code == 422, response.text
    assert response.headers[WORK_REF_REFUSED_HEADER] == "1"
    assert "control or invisible characters" in response.text
    assert _request_status(first) == "pending"


def test_list_and_window_count_the_same_rows_when_a_ticket_is_stored_in_two_forms() -> None:
    """One ticket stored as the cleaned id and, from before the rule, with a space.

    The Pending tab filtered with the text as typed finds both forms, and the
    window lists the same rows: the step numbers in the list and the steps
    in the window agree. Filtered with the cleaned id, both show only the
    cleaned form, and a lone request offers no in-order window.
    """
    session_id = _session()
    first = _seed(1, "caution")
    second = _seed(2, "caution")
    _set_work_ref(second, _REF + " ")
    third = _seed(3, "caution")
    typed = quote(_REF + " ", safe="")

    listed = _get(session_id, f"/ui/approvals/list?tab=pending&order=oldest&work_ref={typed}")
    window = _plan(session_id, work_ref=_REF + " ")

    assert listed.status_code == 200, listed.text
    assert window.status_code == 200, window.text
    assert "data-approval-in-order-open" in listed.text
    for step in (1, 2, 3):
        assert f"Step {step} of 3" in listed.text
        assert f'data-approval-in-order-step="{step}"' in window.text
    assert 'data-approval-in-order-step="4"' not in window.text
    assert _form_step_ids(window.text) == [str(first), str(second), str(third)]

    cleaned = _get(session_id, f"/ui/approvals/list?tab=pending&order=oldest&work_ref={_REF_Q}")
    assert "Step 1 of 2" in cleaned.text
    assert "Step 2 of 2" in cleaned.text
    assert "of 3" not in cleaned.text


def test_plan_lists_steps_oldest_first_with_a_start_form() -> None:
    session_id = _session()
    second = _seed(2, "dangerous")
    first = _seed(1, "caution")

    response = _plan(session_id)

    assert response.status_code == 200, response.text
    text = response.text
    assert text.index("op.step1") < text.index("op.step2")
    assert 'data-confirm="in-order-start"' in text
    assert response.cookies.get(CSRF_COOKIE_NAME)
    # Nothing ran: both rows still wait.
    assert _request_status(first) == "pending"
    assert _request_status(second) == "pending"


def test_plan_says_where_the_run_will_stop_for_a_step_the_person_may_not_approve() -> None:
    """An Operator may not approve another person's destructive step."""
    session_id = _session()
    _seed(1, "caution")
    _seed(2, "destructive")

    body = _plan(session_id, _operator(tenant_id=_TENANT_A)).text

    assert 'data-approve-right="yes"' in _step_row(body, 1)
    refused = _step_row(body, 2)
    assert 'data-approve-right="no"' in refused
    assert 'data-approve-reason="wrong_group"' in refused
    assert "Only an Admin or a Platform Admin may approve" in refused
    assert 'data-approval-in-order-refused="2"' in body
    assert "You cannot approve step 2 of 2 (op.step2). The run will stop there." in body
    # Step 1 can still go: the Start button stays.
    assert 'data-confirm="in-order-start"' in body


_SIGN_IN_URL = (
    "/ui/auth/login?return_to=%2Fui%2Fapprovals%3Ftab%3Dpending%26work_ref%3D"
    + quote(_REF_Q, safe="")
    + "&amp;fresh_sign_in=1"
)


def test_mixed_group_goes_on_waits_at_risky_steps_and_stops_at_the_failure() -> None:
    """Caution steps go on, risky steps wait, and no step asks for a new sign-in.

    One session, two hours old, approves every step: the dangerous step 2
    and the destructive step 3 each wait for a yes, and the page asks for
    no sign-in between them. Step 4 runs and fails, and the run stops;
    step 5 stays pending.
    """
    session_id = _session()
    s1 = _seed(1, "caution")
    s2 = _seed(2, "dangerous")
    s3 = _seed(3, "destructive")
    s4 = _seed(4, "caution")
    s5 = _seed(5, "caution")
    resume = _fake_resume(failing_ops={"op.step4"})
    signed_in = int(time.time()) - 2 * 3600

    # Start: step 1 (caution) runs, the run waits at step 2 (dangerous).
    first = _post(session_id, resume, auth_time=signed_in)
    assert first.status_code == 200, first.text
    assert 'data-approval-in-order-waiting="2"' in first.text
    assert f'name="confirm_id" value="{s2}"' in first.text
    assert first.headers.get("HX-Trigger") == "meho:approval-bump"
    assert first.cookies.get(CSRF_COOKIE_NAME)
    assert [_request_status(r) for r in (s1, s2, s3, s4, s5)] == [
        "approved",
        "pending",
        "pending",
        "pending",
        "pending",
    ]

    # Yes for step 2: step 1 is skipped (ran OK), step 2 runs, the run
    # waits at step 3 (destructive).
    second = _post(session_id, resume, auth_time=signed_in, confirm_id=str(s2))
    assert 'data-approval-in-order-waiting="3"' in second.text
    assert "ran OK before, skipped" in second.text
    assert [_request_status(r) for r in (s1, s2, s3)] == ["approved", "approved", "pending"]

    # Yes for step 3 with the same sign-in: step 3 (destructive) runs with
    # no new sign-in. Step 4 runs and fails, the run stops; step 5 stays
    # pending.
    third = _post(session_id, resume, auth_time=signed_in, confirm_id=str(s3))
    assert 'data-approval-in-order-stopped="4"' in third.text
    assert "connector_error: file not found" in third.text
    assert "Not run: step" in third.text
    for page in (first, second, third):
        assert "needs a new sign-in" not in page.text
        assert 'data-action="sign-in-to-approve"' not in page.text
    assert [_request_status(r) for r in (s3, s4, s5)] == ["approved", "approved", "pending"]
    assert [call.kwargs["request"].op_id for call in resume.await_args_list] == [
        "op.step1",
        "op.step2",
        "op.step3",
        "op.step4",
    ]

    # A second run stops at the failed step again and never decides step 5.
    again = _post(session_id, resume)
    assert 'data-approval-in-order-stopped="4"' in again.text
    assert "send it again" in again.text
    assert _request_status(s5) == "pending"
    assert resume.await_count == 4


def test_other_caller_claims_the_run_and_it_fails_stops_the_run() -> None:
    """``already_resumed`` is not success: the run waits for the stored result."""
    session_id = _session()
    s1 = _seed(1, "caution")
    s2 = _seed(2, "caution")
    resume = _fake_other_caller({"op.step1": "error"})

    with patch.object(in_order, "_RESULT_POLL_SECONDS", 0.02):
        response = _post(session_id, resume)

    assert 'data-approval-in-order-stopped="1"' in response.text
    assert "The waiting requester ran it" in response.text
    assert "connector_error: disk full" in response.text
    assert _request_status(s1) == "approved"
    assert _request_status(s2) == "pending"
    assert resume.await_count == 1


def test_other_caller_claims_the_run_and_it_ends_ok_goes_on() -> None:
    session_id = _session()
    s1 = _seed(1, "caution")
    s2 = _seed(2, "caution")
    resume = _fake_other_caller({"op.step1": "ok", "op.step2": "ok"})

    with patch.object(in_order, "_RESULT_POLL_SECONDS", 0.02):
        response = _post(session_id, resume)

    assert "data-approval-in-order-done" in response.text
    assert [_request_status(r) for r in (s1, s2)] == ["approved", "approved"]
    assert [call.kwargs["request"].op_id for call in resume.await_args_list] == [
        "op.step1",
        "op.step2",
    ]


def _resume_that_asks_for_approval(extras: dict[str, Any]) -> AsyncMock:
    """A run whose step makes an approval request of its own; *extras* of its result."""
    waiting = {"status": "awaiting_approval", "extras": extras}

    async def _run(*, operator: Any, request: ApprovalRequest, params: Any) -> SimpleNamespace:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(ApprovalRequest)
                .where(ApprovalRequest.id == request.id)
                .values(resumed_at=datetime.now(UTC), resume_result=waiting)
            )
        return SimpleNamespace(
            status="awaiting_approval",
            op_id=request.op_id,
            result={},
            error="awaiting_approval: 'op.step1' requires approval before execution",
            extras=extras,
        )

    return AsyncMock(side_effect=_run)


def test_a_step_whose_run_waits_for_its_own_approval_names_the_new_request() -> None:
    """A step that made an approval request of its own did not fail: say what happened."""
    session_id = _session()
    s1 = _seed(1, "caution")
    s2 = _seed(2, "caution")
    step_request = str(uuid.uuid4())
    resume = _resume_that_asks_for_approval(
        {"error_code": "awaiting_approval", "approval_request_id": step_request}
    )
    first = _post(session_id, resume)
    again = _post(session_id, resume)

    for response in (first, again):
        assert 'data-approval-in-order-stopped="1"' in response.text
        assert "A step of this operation asked for its own approval." in response.text
        assert f"Its request is {step_request}." in response.text
        assert "waits for its own approval" not in response.text
        assert "The steps after it wait until then" not in response.text
        stopped = response.text.split('data-approval-in-order-stopped="1"', 1)[1]
        stopped_detail = stopped.split("</p>", 2)[1]
        assert stopped_detail.count("Approved") == 1, stopped_detail
        assert "Approved. Approved" not in response.text
        assert "earlier. Approved." not in response.text
        assert "run ended with" not in response.text
        assert "send it again" not in response.text
        stopped_card = stopped.split("</div>", 1)[0]
        for attribute in (
            f'href="/ui/approvals/{step_request}"',
            f'hx-get="/ui/approvals/{step_request}"',
            'hx-target="#meho-approvals-modal-container"',
            'hx-swap="innerHTML"',
        ):
            assert attribute in stopped_card
    assert "Approved earlier." in again.text
    assert _request_status(s1) == "approved"
    assert _request_status(s2) == "pending"
    assert resume.await_count == 1


def test_a_step_request_id_that_is_not_a_uuid_is_not_shown() -> None:
    """An id that is not a UUID gives the sentence for an unknown request."""
    session_id = _session()
    _seed(1, "caution")
    _seed(2, "caution")
    resume = _resume_that_asks_for_approval(
        {"error_code": "awaiting_approval", "approval_request_id": "not-a-uuid"}
    )
    first = _post(session_id, resume)
    again = _post(session_id, resume)

    for response in (first, again):
        assert 'data-approval-in-order-stopped="1"' in response.text
        assert "A step of this operation asked for its own approval." in response.text
        assert "Find that request in the list of all requests." in response.text
        assert "not-a-uuid" not in response.text
        assert 'data-testid="approval-in-order-step-request"' not in response.text


def test_no_stored_result_in_time_stops_the_run_and_the_rerun() -> None:
    """An unknown outcome stops the run; a rerun stops at the same step."""
    session_id = _session()
    s1 = _seed(1, "caution")
    s2 = _seed(2, "caution")
    resume = _fake_other_caller({"op.step1": None})

    with (
        patch.object(in_order, "_RESULT_POLL_SECONDS", 0.02),
        patch.object(in_order, "_RESULT_WAIT_SECONDS", 0.1),
    ):
        first = _post(session_id, resume)
        again = _post(session_id, resume)

    assert 'data-approval-in-order-stopped="1"' in first.text
    assert "has not ended yet" in first.text
    assert 'data-approval-in-order-stopped="1"' in again.text
    assert "has not ended yet" in again.text
    assert "send it again" not in again.text
    assert _request_status(s1) == "approved"
    assert _request_status(s2) == "pending"
    assert resume.await_count == 1


def test_group_larger_than_one_page_is_read_completely() -> None:
    """A change ticket with more requests than one page holds is read whole."""
    session_id = _session()
    page = in_order._PAGE
    last = uuid.uuid4()

    async def _seed_many() -> None:
        async with get_sessionmaker()() as session, session.begin():
            for n in range(1, page + 2):
                done = n <= page
                session.add(
                    ApprovalRequest(
                        id=last if n == page + 1 else uuid.uuid4(),
                        tenant_id=_TENANT_A,
                        run_id=None,
                        principal_sub="agent-7",
                        op_id=f"op.step{n}",
                        connector_id="linux",
                        target_id=None,
                        params_hash="0" * 64,
                        params={"path": "/etc/example"},
                        proposed_effect={
                            "op_id": f"op.step{n}",
                            "safety_level": "caution",
                            "registered_level": "caution",
                        },
                        status="approved" if done else "pending",
                        work_ref=_REF,
                        created_at=_BASE + timedelta(seconds=n),
                        expires_at=datetime.now(UTC) + timedelta(days=1),
                        resumed_at=_BASE if done else None,
                        resume_result={"status": "ok"} if done else None,
                        decided_at=_BASE if done else None,
                        reviewed_by="op-1" if done else None,
                    )
                )

    asyncio.run(_seed_many())
    resume = _fake_resume(failing_ops=set())

    plan = _plan(session_id)
    run = _post(session_id, resume)

    assert f'data-approval-in-order-step="{page + 1}"' in plan.text
    assert "data-approval-in-order-done" in run.text
    assert "Approved 1 step in order" in run.text
    assert _request_status(last) == "approved"
    assert [call.kwargs["request"].op_id for call in resume.await_args_list] == [
        f"op.step{page + 1}"
    ]


def test_an_in_order_approve_of_a_dangerous_step_runs_no_passkey_touch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With the touch setting ``observe``, the in-order yes approves with the sign-in check only.

    It shows no touch card, makes no touch challenge, and its audit row has
    no ``presence_observe``. With ``required`` the run stops at such a step (next test).
    """
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "observe")
    get_settings.cache_clear()
    assert get_settings().approval_presence_touch == "observe"
    session_id = _session()
    s1 = _seed(1, "dangerous")
    resume = _fake_resume(failing_ops=set())

    response = _post(session_id, resume, confirm_id=str(s1))

    assert response.status_code == 200, response.text
    assert "Done. Approved 1 step in order." in response.text
    assert "approval-touch-card" not in response.text
    assert _request_status(s1) == "approved"
    auth = _decision_approval_auth(s1)
    assert isinstance(auth, dict)
    assert "presence_observe" not in auth

    async def _count_challenges() -> int:
        async with get_sessionmaker()() as session:
            return len(list(await session.scalars(select(ApprovalPresenceChallenge))))

    assert asyncio.run(_count_challenges()) == 0


def test_with_the_touch_required_the_in_order_list_stops_at_a_dangerous_step(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With ``required`` (#6216) the in-order yes approves no dangerous step without a touch.

    The caution step before it is approved as today; the run stops at the
    dangerous step with one sentence, and the steps after it stay pending.
    """
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()
    session_id = _session()
    s1 = _seed(1, "caution")
    s2 = _seed(2, "dangerous")
    s3 = _seed(3, "caution")
    resume = _fake_resume(failing_ops=set())

    response = _post(session_id, resume, confirm_id=str(s2))

    assert response.status_code == 200, response.text
    assert "This step needs your passkey touch." in html.unescape(response.text)
    assert [_request_status(r) for r in (s1, s2, s3)] == ["approved", "pending", "pending"]
    assert resume.await_count == 1


def test_a_yes_for_another_request_does_not_approve_the_risky_step() -> None:
    session_id = _session()
    s1 = _seed(1, "dangerous")
    resume = _fake_resume(failing_ops=set())

    response = _post(session_id, resume, confirm_id=str(uuid.uuid4()))

    assert 'data-approval-in-order-waiting="1"' in response.text
    assert _request_status(s1) == "pending"
    resume.assert_not_awaited()


def test_an_old_sign_in_approves_every_step_with_no_new_sign_in() -> None:
    """A sign-in from ten days ago approves the steps: the session is enough."""
    session_id = _session()
    s1 = _seed(1, "caution")
    s2 = _seed(2, "caution")
    resume = _fake_resume(failing_ops=set())

    response = _post(session_id, resume, sign_in_age=10 * 24 * 3600)

    assert "needs a new sign-in" not in response.text
    assert 'data-action="sign-in-to-approve"' not in response.text
    assert [_request_status(r) for r in (s1, s2)] == ["approved", "approved"]
    assert resume.await_count == 2


def _mark_rights_change(rid: uuid.UUID) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(ApprovalRequest, rid)
            assert row is not None
            row.rights_change = True

    asyncio.run(_do())


def _console_admin(sign_in_age: int) -> Operator:
    """The reviewer as an Admin in a console session."""
    admin = _operator(
        tenant_id=_TENANT_A,
        sub=_REVIEWER_SUB,
        role=TenantRole.TENANT_ADMIN,
        sign_in_age=sign_in_age,
    )
    return admin.model_copy(update={"web_session": True})


def test_your_own_change_of_rights_stops_the_run_until_a_fresh_sign_in() -> None:
    """The one step that needs a fresh sign-in: the operator's own change of rights.

    Step 1 runs on the old sign-in. Step 2 is the operator's own change of
    rights: the run stops there and links to a new sign-in. After the new
    sign-in the run goes on: step 1 is skipped, steps 2 and 3 run.
    """
    session_id = _session()
    s1 = _seed(1, "caution")
    s2 = _seed(2, "caution", principal_sub=_REVIEWER_SUB)
    _mark_rights_change(s2)
    s3 = _seed(3, "caution")
    resume = _fake_resume(failing_ops=set())

    stopped = _post(session_id, resume, operator=_console_admin(2 * 3600))

    assert 'data-approval-in-order-stopped="2"' in stopped.text
    assert "This step needs a new sign-in: approving your own change of rights" in stopped.text
    assert f'href="{_SIGN_IN_URL}"' in stopped.text
    assert [_request_status(r) for r in (s1, s2, s3)] == ["approved", "pending", "pending"]
    assert resume.await_count == 1

    went_on = _post(session_id, resume, operator=_console_admin(30))

    assert "needs a new sign-in" not in went_on.text
    assert [_request_status(r) for r in (s1, s2, s3)] == ["approved", "approved", "approved"]
    assert resume.await_count == 3


def test_an_ordinary_run_shows_no_self_approval_line() -> None:
    session_id = _session()
    _seed(1, "caution")
    resume = _fake_resume(failing_ops=set())

    body = _post(session_id, resume).text

    assert "Done. Approved 1 step in order." in body
    assert "approval-self-approved" not in body


def test_rerun_skips_only_steps_that_ran_ok() -> None:
    session_id = _session()
    _seed(1, "caution", status_value="approved", resume_result={"status": "ok"})
    _seed(2, "caution", status_value="approved", resume_result={"status": "error"})
    s3 = _seed(3, "caution")
    resume = _fake_resume(failing_ops=set())

    response = _post(session_id, resume)

    assert 'data-approval-in-order-stopped="2"' in response.text
    assert "ran OK before, skipped" in response.text
    assert _request_status(s3) == "pending"
    resume.assert_not_awaited()


def _fake_reveal_resume() -> AsyncMock:
    """Stand in for the approve of a request that waits for the person who asked.

    Nothing runs: the person who asked runs it later (a reveal, or a call
    whose answer only the caller gets).
    """
    plain = _fake_resume(failing_ops=set())

    async def _run(*, operator: Any, request: ApprovalRequest, params: Any) -> SimpleNamespace:
        if waits_for_requester(request):
            return SimpleNamespace(
                status=WAITING_FOR_REQUESTER, op_id=request.op_id, result=None, error=None
            )
        return await plain(operator=operator, request=request, params=params)

    return AsyncMock(side_effect=_run)


def _value_page_step(request_id: uuid.UUID) -> str:
    """The button and the value page of *request_id*, in the words of the approve answer."""
    return f"the person who asked {SHOW_VALUE_STEP} (`/ui/secret-values/{request_id}`)"


def test_a_read_reveal_waiting_for_the_requester_goes_on() -> None:
    """A read changes nothing, so the steps after it run."""
    session_id = _session()
    s1 = _seed(1, "caution", op_id="vault.kv.read", reveal_secret=True)
    s2 = _seed(2, "caution")

    response = _post(session_id, _fake_reveal_resume())

    assert "data-approval-in-order-done" in response.text
    assert [_request_status(r) for r in (s1, s2)] == ["approved", "approved"]
    # The row of the step says where the person who asked runs it.
    row = html.unescape(_step_row(response.text, 1))
    assert f"It runs once, when {_value_page_step(s1)}, within" in row
    assert "can now get the value" not in row


def test_the_question_at_a_dangerous_reveal_step_does_not_say_it_runs_at_once() -> None:
    session_id = _session()
    s1 = _seed(1, "dangerous", op_id="vault.kv.read", reveal_secret=True)
    s2 = _seed(2, "dangerous")
    resume = _fake_reveal_resume()

    first = html.unescape(_post(session_id, resume).text)

    assert 'data-approval-in-order-waiting="1"' in first
    assert "Step 1 of 2 is dangerous." in first
    assert f"Approving it runs nothing. It runs once, when {_value_page_step(s1)}." in first
    assert "Approving it runs it at once." not in first

    # A dangerous step that shows no hidden values keeps its sentence.
    second = html.unescape(_post(session_id, resume, confirm_id=str(s1)).text)

    assert 'data-approval-in-order-waiting="2"' in second
    assert "Approving it runs it at once." in second
    assert [_request_status(r) for r in (s1, s2)] == ["approved", "pending"]


def test_the_question_at_a_dangerous_handoff_export_says_who_runs_it() -> None:
    """Approving the export of a secret handoff runs nothing. The question
    names both ways it runs, in the words of the approve answer: a waiting
    hosted agent run goes on in its wait; any other requester sends the call
    once more."""
    assert has_caller_only_fields("secret.handoff.export")
    session_id = _session()
    s1 = _seed(1, "dangerous", op_id="secret.handoff.export")
    s2 = _seed(2, "caution")
    resume = _fake_reveal_resume()

    first = html.unescape(_post(session_id, resume).text)

    assert 'data-approval-in-order-waiting="1"' in first
    assert "Step 1 of 2 is dangerous." in first
    assert (
        "Approving it runs nothing. When a hosted agent run asked and still waits, "
        "it runs in that wait. Else it runs once, when the person who asked sends "
        "the call once more."
    ) in first
    assert "Approving it runs it at once." not in first
    # The export shows no hidden value, so the question names no value page.
    assert "/ui/secret-values/" not in first
    assert [_request_status(r) for r in (s1, s2)] == ["pending", "pending"]

    # The yes approves the export and runs nothing. The export changes
    # something when it runs, so the step after it waits.
    second = html.unescape(_post(session_id, resume, confirm_id=str(s1)).text)

    assert 'data-approval-in-order-stopped="1"' in second
    assert (
        "It did not run yet. When a hosted agent run asked and still waits, it runs "
        "in that wait. Else it runs once, when the person who asked sends the call "
        "once more."
    ) in second
    assert [_request_status(r) for r in (s1, s2)] == ["approved", "pending"]


def test_a_write_reveal_waiting_for_the_requester_stops_the_run() -> None:
    """A credential write that asked for the values runs only when the person
    who asked gets them, so the steps after it wait."""
    session_id = _session()
    s1 = _seed(1, "caution", op_id="vault.kv.put", reveal_secret=True)
    s2 = _seed(2, "caution")
    resume = _fake_reveal_resume()

    response = _post(session_id, resume)

    assert 'data-approval-in-order-stopped="1"' in response.text
    assert "The steps after it wait until then" in response.text
    assert f"It runs once, when {_value_page_step(s1)}." in html.unescape(response.text)
    assert _request_status(s1) == "approved"
    assert _request_status(s2) == "pending"
    assert resume.await_count == 1


def test_a_reveal_on_an_op_of_class_other_stops_the_run() -> None:
    """Only a read counts as a read. An op the class rules do not know (for
    example an apply) may change something, so the steps after it wait."""
    session_id = _session()
    s1 = _seed(1, "caution", op_id="k8s.apply", reveal_secret=True)
    s2 = _seed(2, "caution")
    resume = _fake_reveal_resume()

    response = _post(session_id, resume)

    assert 'data-approval-in-order-stopped="1"' in response.text
    assert "The steps after it wait until then" in response.text
    assert _request_status(s1) == "approved"
    assert _request_status(s2) == "pending"
    assert resume.await_count == 1


def test_an_earlier_approved_reveal_not_yet_fetched_stops_with_a_clear_message() -> None:
    """On a new run, a reveal approved earlier and not fetched yet still holds
    the steps after it. The message says it waits for the person who asked,
    not that its run failed."""
    session_id = _session()
    s1 = _seed(1, "caution", status_value="approved", op_id="vault.kv.put", reveal_secret=True)
    s2 = _seed(2, "caution")
    resume = _fake_reveal_resume()

    response = _post(session_id, resume)

    assert 'data-approval-in-order-stopped="1"' in response.text
    assert "Approved earlier. It did not run yet" in response.text
    assert f"It runs once, when {_value_page_step(s1)}." in html.unescape(response.text)
    assert "did not end OK" not in response.text
    assert _request_status(s2) == "pending"
    resume.assert_not_awaited()


def test_rejected_predecessor_stops_the_run() -> None:
    session_id = _session()
    _seed(1, "caution", status_value="rejected")
    s2 = _seed(2, "caution")
    resume = _fake_resume(failing_ops=set())

    response = _post(session_id, resume)

    assert 'data-approval-in-order-stopped="1"' in response.text
    assert _request_status(s2) == "pending"


def test_run_without_csrf_token_is_refused() -> None:
    session_id = _session()
    s1 = _seed(1, "caution")
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.post("/ui/approvals/in-order", data={"work_ref": _REF})

    assert response.status_code == 403
    assert _request_status(s1) == "pending"


def test_group_warnings_name_mixed_requesters_and_equal_times() -> None:
    rows = [
        ApprovalRequest(principal_sub="alice", created_at=_BASE),
        ApprovalRequest(principal_sub="bob", created_at=_BASE),
    ]

    warnings = group_warnings(rows)

    assert any("2 requesters (alice, bob)" in w for w in warnings)
    assert any("Steps 1 and 2 were created at the same time" in w for w in warnings)
    assert group_warnings(rows[:1]) == []


def test_a_caution_step_added_after_the_plan_was_shown_is_not_approved() -> None:
    """A request that joins the ticket after the plan was rendered stops the run.

    MEHO approves nothing, marks the new step and offers a fresh Start that
    lists it. Only that second Start approves both steps.
    """
    session_id = _session()
    s1 = _seed(1, "caution")
    plan = _plan(session_id)
    shown = _form_step_ids(plan.text)
    assert shown == [str(s1)]
    s2 = _seed(2, "caution")
    resume = _fake_resume(failing_ops=set())

    blocked = _post(session_id, resume, step_ids=shown)

    assert blocked.status_code == 200, blocked.text
    assert "data-approval-in-order-unseen" in blocked.text
    assert "MEHO approved nothing" in blocked.text
    assert "step 2 (op.step2)" in blocked.text
    assert "data-approval-in-order-new" in _step_row(blocked.text, 2)
    assert "data-approval-in-order-new" not in _step_row(blocked.text, 1)
    assert 'data-confirm="in-order-start"' in blocked.text
    assert "HX-Trigger" not in blocked.headers
    assert [_request_status(r) for r in (s1, s2)] == ["pending", "pending"]
    resume.assert_not_awaited()

    again = _post(session_id, resume, step_ids=_form_step_ids(blocked.text))

    assert "data-approval-in-order-done" in again.text
    assert [_request_status(r) for r in (s1, s2)] == ["approved", "approved"]


def test_a_step_added_while_the_run_waits_stops_the_yes() -> None:
    """The yes for a risky step covers only the list it was shown with."""
    session_id = _session()
    s1 = _seed(1, "dangerous")
    resume = _fake_resume(failing_ops=set())
    first = _post(session_id, resume)
    assert 'data-approval-in-order-waiting="1"' in first.text
    shown = _form_step_ids(first.text)
    s2 = _seed(2, "caution")

    response = _post(session_id, resume, step_ids=shown, confirm_id=str(s1))

    assert "data-approval-in-order-unseen" in response.text
    assert [_request_status(r) for r in (s1, s2)] == ["pending", "pending"]
    resume.assert_not_awaited()


def test_a_post_without_step_ids_approves_nothing() -> None:
    session_id = _session()
    s1 = _seed(1, "caution")
    resume = _fake_resume(failing_ops=set())

    response = _post(session_id, resume, step_ids=[])

    assert "data-approval-in-order-unseen" in response.text
    assert _request_status(s1) == "pending"
    resume.assert_not_awaited()


def test_a_step_id_that_is_not_a_request_id_is_refused() -> None:
    session_id = _session()
    s1 = _seed(1, "caution")
    resume = _fake_resume(failing_ops=set())

    response = _post(session_id, resume, step_ids=["not-an-id"])

    assert response.status_code == 422
    assert _request_status(s1) == "pending"
    resume.assert_not_awaited()
