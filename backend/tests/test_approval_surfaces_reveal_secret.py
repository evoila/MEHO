# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every approval surface shows when an approved run returns hidden values.

A request whose requester sent ``reveal_secret: true`` keeps the choice on
its row (``approval_request.reveal_secret``), and the approved run returns
the secret values of the answer to the requester. The approver sees it:

* REST (``ApprovalRequestView.reveal_secret``) and MCP
  (``meho_approvals_list`` / ``meho_approvals_get``) carry the field.
* The console request window names it in the detail list on every status,
  and in the warning above the Approve button of a pending request.
* The in-order window marks the step.

A request without the flag shows none of this.
"""

from __future__ import annotations

import asyncio
import html
import uuid
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import quote

import pytest
import respx
from sqlalchemy import update

from meho_backplane.api.v1.approvals import _view
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.mcp.tools.approvals import _get_handler, _list_handler, _row_to_dict
from meho_backplane.operations._secret_values import _CALLER_ONLY_FIELDS
from meho_backplane.operations.approved_reveal import (
    SHOW_VALUE_STEP,
    WAITING_FOR_REQUESTER,
    result_waiting_for_requester,
)
from meho_backplane.operations.requester_run_text import approved_step
from meho_backplane.ui.routes.approvals import run_watch
from meho_backplane.ui.routes.approvals.render import project_request_to_view
from meho_backplane.ui.templating import get_templates
from tests.test_ui_approvals import (
    _RESOLVE_OPERATOR,
    _REVIEWER_SUB,
    _TENANT_A,
    _TENANT_B,
    _authenticated_client,
    _bff_env,  # noqa: F401 -- autouse fixture: pins the BFF env for these tests
    _operator,
    _seed_request,
    _seed_session_sync,
    _seed_tenant,
)

_REF = "change-ticket-9"
_ROW_MARK = "data-approval-reveal-secret"
_GATE_MARK = "data-approval-gate-reveal-secret"
_STEP_MARK = "data-approval-in-order-reveal-secret"


_PERSON = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)


def _set_reveal(request_id: uuid.UUID) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(ApprovalRequest)
                .where(ApprovalRequest.id == request_id)
                .values(reveal_secret=True)
            )

    asyncio.run(_do())


def _load(request_id: uuid.UUID) -> ApprovalRequest:
    async def _do() -> ApprovalRequest:
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            return row

    return asyncio.run(_do())


def _gate_banner(body: str) -> str:
    """The warning above the decision forms, up to the forms."""
    return body.split('data-approval-gate="confirm"')[1].split("<form")[0]


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _modal(request_id: uuid.UUID) -> str:
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{request_id}")
    assert response.status_code == 200, response.text
    return str(response.text)


@pytest.fixture(autouse=True)
def _tenant() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")


def _seed(*, reveal: bool, **kwargs: Any) -> uuid.UUID:
    rid = _seed_request(tenant_id=_TENANT_A, op_id="vault.kv.read", **kwargs)
    if reveal:
        _set_reveal(rid)
    return rid


# ---------------------------------------------------------------------------
# REST, MCP and the console view dict
# ---------------------------------------------------------------------------


def test_read_views_carry_the_reveal_choice() -> None:
    shown = _load(_seed(reveal=True))
    plain = _load(_seed(reveal=False))

    assert _view(shown, operator=_PERSON).reveal_secret is True
    assert _row_to_dict(shown)["reveal_secret"] is True
    assert project_request_to_view(shown)["reveal_secret"] is True

    assert _view(plain, operator=_PERSON).reveal_secret is False
    assert _row_to_dict(plain)["reveal_secret"] is False
    assert project_request_to_view(plain)["reveal_secret"] is False
    assert _view(plain, operator=_PERSON).model_dump(mode="json")["reveal_secret"] is False


def test_rest_view_says_when_the_approved_request_waits_for_the_requester() -> None:
    read = _load(_seed(reveal=True))
    plain = _load(_seed(reveal=False))
    write_rid = _seed_request(tenant_id=_TENANT_A, op_id="vault.kv.put")
    _set_reveal(write_rid)
    write = _load(write_rid)

    assert _view(read, operator=_PERSON).waits_for_requester is True
    assert _view(read, operator=_PERSON).reveal_changes_something is False
    assert _view(plain, operator=_PERSON).waits_for_requester is False
    assert _view(plain, operator=_PERSON).reveal_changes_something is False
    # A write that asked for the values also waits for the person who asked,
    # and the view says it changes something when it runs.
    assert _view(write, operator=_PERSON).waits_for_requester is True
    assert _view(write, operator=_PERSON).reveal_changes_something is True
    # An op the class rules do not know as a read (here an apply) counts as
    # a change too: only a read is a read.
    other_rid = _seed_request(tenant_id=_TENANT_A, op_id="k8s.apply")
    _set_reveal(other_rid)
    other = _load(other_rid)
    assert _view(other, operator=_PERSON).waits_for_requester is True
    assert _view(other, operator=_PERSON).reveal_changes_something is True


def test_mcp_list_and_get_return_the_reveal_choice() -> None:
    rid = _seed(reveal=True)
    plain = _seed(reveal=False)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    got = asyncio.run(_get_handler(operator, {"approval_request_id": str(rid)}))
    listed = asyncio.run(_list_handler(operator, {"status": "pending"}))

    assert got["reveal_secret"] is True
    by_id = {item["id"]: item["reveal_secret"] for item in listed["items"]}
    assert by_id == {str(rid): True, str(plain): False}


# ---------------------------------------------------------------------------
# Console request window
# ---------------------------------------------------------------------------


def test_modal_of_a_pending_reveal_request_says_the_requester_sees_the_values_once() -> None:
    body = _modal(_seed(reveal=True))

    assert _ROW_MARK in body
    assert "Returned to the requester" in body
    assert _GATE_MARK in body
    assert "Approving lets the requester see the hidden values once" in body


def test_modal_of_a_pending_reveal_request_says_that_approving_runs_nothing() -> None:
    """Approving runs nothing; the person who asked runs it with "Show value"."""
    banner = _one_line(html.unescape(_gate_banner(_modal(_seed(reveal=True)))))

    assert "Approving runs nothing" in banner
    assert f"when the person who asked {SHOW_VALUE_STEP}" in banner
    assert "Deciding runs the parked write" not in banner
    assert "Approving dispatches" not in banner
    assert "immediately" not in banner


def test_modal_of_a_pending_plain_request_says_that_approving_runs_it() -> None:
    banner = _one_line(html.unescape(_gate_banner(_modal(_seed(reveal=False)))))

    assert "Deciding runs the parked write" in banner
    assert "Approving dispatches" in banner
    assert "Approving runs nothing" not in banner
    assert SHOW_VALUE_STEP not in banner


def _approve_confirmation(body: str) -> str:
    """The last text a person reads before the approve is sent, up to its buttons."""
    return body.split('data-approval-confirm="approve"')[1].split("<button")[0]


def test_final_confirmation_of_a_reveal_request_says_that_approving_runs_nothing() -> None:
    """The same words as the banner: the person who asked runs it with "Show value"."""
    confirmation = _one_line(html.unescape(_approve_confirmation(_modal(_seed(reveal=True)))))

    assert "Approving runs nothing." in confirmation
    assert f"runs once, when the person who asked {SHOW_VALUE_STEP}." in confirmation
    assert "There is no un-approve." in confirmation
    assert "Approving dispatches" not in confirmation
    assert "immediately" not in confirmation


def test_final_confirmation_of_a_plain_request_says_that_approving_runs_it() -> None:
    confirmation = _one_line(html.unescape(_approve_confirmation(_modal(_seed(reveal=False)))))

    assert "Approving dispatches" in confirmation
    assert "immediately" in confirmation
    assert "There is no un-approve." in confirmation
    assert "Approving runs nothing" not in confirmation
    assert SHOW_VALUE_STEP not in confirmation


def _seed_export(
    monkeypatch: pytest.MonkeyPatch, *, reveal: bool = False, work_ref: str | None = None
) -> uuid.UUID:
    """A pending ``secret.handoff.export``: its answer has a field only the caller gets."""
    monkeypatch.setitem(_CALLER_ONLY_FIELDS, "secret.handoff.export", frozenset({"handoff_token"}))
    return _seed_request(
        tenant_id=_TENANT_A,
        op_id="secret.handoff.export",
        connector_id="secret-broker-1.x",
        reveal_secret=reveal,
        work_ref=work_ref,
    )


_CALLS_AGAIN_STEP = (
    "When a hosted agent run asked and still waits, it runs in that wait. "
    "Else it runs once, when the person who asked sends the call once more."
)


def test_the_dialog_of_an_export_without_reveal_says_the_call_is_sent_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The approve creates no handoff: the dialog does not say it runs now."""
    rid = _seed_export(monkeypatch)
    assert project_request_to_view(_load(rid))["calls_again"] is True
    body = _modal(rid)
    banner = _one_line(html.unescape(_gate_banner(body)))
    confirmation = _one_line(html.unescape(_approve_confirmation(body)))

    assert "Approving runs nothing" in banner
    assert _CALLS_AGAIN_STEP in banner
    assert "data-approval-gate-calls-again" in body
    assert "Approving runs nothing." in confirmation
    assert f"does not run now. {_CALLS_AGAIN_STEP}" in confirmation
    for text in (banner, confirmation):
        assert "immediately" not in text
        assert "Approving dispatches" not in text
        # Not a reveal: there is no value page to name.
        assert SHOW_VALUE_STEP not in text
    assert _GATE_MARK not in body


def test_the_dialog_of_an_export_with_reveal_keeps_the_value_page_step(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A request stored with ``reveal_secret`` goes the reveal way, not the call-again way."""
    rid = _seed_export(monkeypatch, reveal=True)
    assert project_request_to_view(_load(rid))["calls_again"] is False
    body = _modal(rid)
    confirmation = _one_line(html.unescape(_approve_confirmation(body)))

    assert _GATE_MARK in body
    assert "data-approval-gate-calls-again" not in body
    assert f"runs once, when the person who asked {SHOW_VALUE_STEP}." in confirmation
    assert _CALLS_AGAIN_STEP not in confirmation


def test_the_early_step_confirm_of_an_export_says_the_call_is_sent_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Step 2 of a change ticket whose step 1 still waits: the early-approve confirm."""
    # Step 1 is older, so the order does not depend on the random ids.
    _seed(reveal=False, work_ref=_REF, created_at=datetime(2026, 1, 1, 9, 0, tzinfo=UTC))
    rid = _seed_export(monkeypatch, work_ref=_REF)
    body = _modal(rid)
    early = _one_line(html.unescape(body.split('data-approval-confirm="out-of-order"')[1]))
    early = early.split("</p>")[0]

    assert f"This does not run now. {_CALLS_AGAIN_STEP} It cannot be un-approved." in early
    assert "runs at once" not in early
    assert "gets the values" not in early


def _seed_rejected_step(tenant_id: uuid.UUID) -> None:
    """An earlier step of the change ticket that a person rejected, so it never ran."""
    _seed_request(
        tenant_id=tenant_id,
        op_id="vault.kv.write",
        work_ref=_REF,
        status_value=ApprovalRequestStatus.REJECTED.value,
        reviewed_by=_REVIEWER_SUB,
        decided_at=datetime(2026, 1, 1, 9, 0, tzinfo=UTC),
        created_at=datetime(2026, 1, 1, 9, 0, tzinfo=UTC),
    )


def test_the_blocked_step_texts_of_an_export_say_the_call_is_sent_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An export after a rejected step: neither text says it runs now or on "Show value"."""
    _seed_rejected_step(_TENANT_A)
    rid = _seed_export(monkeypatch, work_ref=_REF)
    body = _modal(rid)
    banner = _one_line(html.unescape(body.split('data-approval-chain-blocked="rejected"')[1]))
    banner = banner.split("</p>")[0]
    confirm = _one_line(html.unescape(body.split('data-approval-confirm="blocked-step"')[1]))
    confirm = confirm.split("</p>")[0]

    assert "was rejected, so it never ran" in banner
    assert (
        "If this step needs it, it runs without it when the hosted agent run continues "
        "or the person who asked sends the call once more."
    ) in banner
    assert f"Approving this step runs nothing now. {_CALLS_AGAIN_STEP}" in confirm
    for text in (banner, confirm):
        assert "gets the values" not in text
        assert "runs this step without it" not in text
        assert "runs it at once" not in text


def test_a_rejected_step_of_another_tenant_does_not_block_an_export(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The same change ticket name in a second tenant is a different ticket."""
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_rejected_step(_TENANT_B)
    body = _modal(_seed_export(monkeypatch, work_ref=_REF))

    assert "data-approval-chain-blocked" not in body
    assert 'data-approval-confirm="blocked-step"' not in body


def test_a_plain_request_has_no_call_again_mark() -> None:
    rid = _seed(reveal=False)
    assert project_request_to_view(_load(rid))["calls_again"] is False
    assert "data-approval-gate-calls-again" not in _modal(rid)


def test_modal_of_a_decided_reveal_request_still_names_it() -> None:
    rid = _seed(
        reveal=True,
        status_value=ApprovalRequestStatus.REJECTED.value,
        reviewed_by=_REVIEWER_SUB,
    )

    body = _modal(rid)

    assert _ROW_MARK in body
    # A decided request has no decision forms, so no warning above them.
    assert _GATE_MARK not in body


def test_modal_without_the_flag_shows_no_reveal_line() -> None:
    body = _modal(_seed(reveal=False))

    assert _ROW_MARK not in body
    assert _GATE_MARK not in body
    assert "hidden values" not in body


# ---------------------------------------------------------------------------
# In-order window
# ---------------------------------------------------------------------------


def test_in_order_window_marks_only_the_reveal_step() -> None:
    _seed(reveal=True, work_ref=_REF)
    _seed(reveal=False, work_ref=_REF)
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB, role=TenantRole.TENANT_ADMIN)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/in-order?work_ref={quote(_REF, safe='')}")

    assert response.status_code == 200, response.text
    assert response.text.count(_STEP_MARK) == 1
    # The note of the step names the one way to the value: the button on the value page.
    page = html.unescape(response.text)
    assert f"It runs once, when the requester {SHOW_VALUE_STEP}." in page
    assert "gets the hidden values" not in page
    # The text above the list does not say that every approval runs at once.
    opening = _one_line(page)
    assert (
        "Each approval runs the operation at once, with two exceptions. Approving such a "
        "step runs nothing. A step that shows hidden values to the requester runs once, "
        f"when the person who asked {SHOW_VALUE_STEP}. A step whose answer only the caller "
        "gets (for example the export of a secret handoff) runs in the wait of a hosted "
        "agent run that asked and still waits. Else it runs once, when the person who "
        "asked sends the call once more."
    ) in opening
    assert "Each approval runs the operation at once. MEHO goes on" not in opening


# ---------------------------------------------------------------------------
# Approving a read reveal starts no run
# ---------------------------------------------------------------------------


def test_console_approve_of_a_read_reveal_starts_no_run() -> None:
    """The approve card says the requester can get the value; no background run starts."""
    rid = _seed(
        reveal=True,
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
        decided_at=datetime.now(UTC),
    )
    row = _load(rid)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    service = MagicMock(side_effect=AssertionError("no background run for a read reveal"))
    with patch.object(run_watch, "get_operation_run_service", service):
        state = asyncio.run(run_watch.start_approved_run(operator, row))

    assert state["result_state"] == WAITING_FOR_REQUESTER
    assert run_watch.live_run(row, None) == state
    body = (
        get_templates()
        .get_template("approvals/_run_state.html")
        .render(request=project_request_to_view(row), run=state, poll_seconds=5)
    )
    assert 'data-testid="approval-run-waiting-for-requester"' in body
    assert "You do not see the value" in body
    # The card says the next step with the words of the approve answer: the
    # button, and the value page of this request.
    card = _one_line(html.unescape(body))
    next_step = result_waiting_for_requester(row).extras["next_step"]
    assert f"the person who asked {SHOW_VALUE_STEP} (`/ui/secret-values/{rid}`)" in next_step
    assert state["next_step"] == next_step
    assert f"{next_step} You do not see the value." in card
    assert "fetches the value" not in card
    service.assert_not_called()


def test_the_approved_card_of_a_call_again_request_names_both_ways_it_can_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A call whose answer only the caller gets: the card does not name the person alone.

    It runs in the wait of a hosted agent run that asked and still waits.
    Else the person who asked sends the call once more. The words are those
    of the approve answer.
    """
    monkeypatch.setitem(_CALLER_ONLY_FIELDS, "secret.handoff.export", frozenset({"handoff_token"}))
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="secret.handoff.export",
        connector_id="secret-broker-1.x",
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
        decided_at=datetime.now(UTC),
    )
    row = _load(rid)
    state = run_watch.live_run(row, None)
    assert state is not None
    assert state["result_state"] == WAITING_FOR_REQUESTER
    assert state["calls_again"] is True

    body = (
        get_templates()
        .get_template("approvals/_run_state.html")
        .render(request=project_request_to_view(row), run=state, poll_seconds=5)
    )
    card = _one_line(html.unescape(body))

    assert "Approved. The operation did not run." in card
    assert approved_step(rid) in card
    assert "You do not see" not in card
    # The same words as the approve answer.
    shared = "When a hosted agent run asked and still waits, it runs in that wait."
    assert shared in approved_step(rid)
    assert "The person who asked can now send the call once more." not in card


def test_the_approved_card_is_true_when_the_one_who_asked_approved_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An Admin may approve their own request, and the one who asked gets the answer.

    So the card prints the approve answer. It does not say "You do not see it".
    """
    monkeypatch.setitem(_CALLER_ONLY_FIELDS, "secret.handoff.export", frozenset({"handoff_token"}))
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id="secret.handoff.export",
        connector_id="secret-broker-1.x",
        principal_sub=_REVIEWER_SUB,
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
        decided_at=datetime.now(UTC),
    )
    row = _load(rid)
    assert row.principal_sub == row.reviewed_by
    state = run_watch.live_run(row, None)
    assert state is not None
    assert state["result_state"] == WAITING_FOR_REQUESTER
    assert state["calls_again"] is True

    body = (
        get_templates()
        .get_template("approvals/_run_state.html")
        .render(request=project_request_to_view(row), run=state, poll_seconds=5)
    )
    card = _one_line(html.unescape(body))

    assert "Approved. The operation did not run." in card
    assert approved_step(rid) in card
    assert "You do not see" not in card


def test_the_decided_card_of_an_approved_reveal_names_the_button_and_the_value_page() -> None:
    """The whole card after an approve, as the approver sees it."""
    rid = _seed(
        reveal=True,
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
        decided_at=datetime.now(UTC),
    )
    row = _load(rid)

    body = (
        get_templates()
        .get_template("approvals/_decided.html")
        .render(
            request=project_request_to_view(row),
            decision="approved",
            run=run_watch.live_run(row, None),
            poll_seconds=5,
            self_approval_message=None,
        )
    )

    card = _one_line(html.unescape(body))
    assert f"the person who asked {SHOW_VALUE_STEP} (`/ui/secret-values/{rid}`)" in card


def test_console_approve_of_a_plain_read_still_starts_its_run() -> None:
    """A request without the flag runs on the approve, as before."""
    rid = _seed(
        reveal=False,
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
        decided_at=datetime.now(UTC),
    )
    row = _load(rid)
    assert run_watch.live_run(row, None) == {
        "result_state": "not_started",
        "outcome": None,
        "polling": False,
        "run_id": None,
    }
