# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An approve in the console answers at once; the page follows the run (#5110).

The approved operation runs in the background. The outcome card and the
approvals list say "running", then ask the server again until the run
ends, and a notice on any page says when it ended.

The run is the real background run (``OperationRunService``); only the
approved operation itself is a stand-in that runs until the test releases
it. It claims the run and stores its result the way the real resume does.
The client keeps one event loop for the whole test (``with client:``), so
the background run goes on between requests.
"""

from __future__ import annotations

import asyncio
import threading
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestStatus,
    OperationRun,
    OperationRunOrigin,
    OperationRunStatus,
)
from meho_backplane.operations._errors import result_already_resumed
from meho_backplane.operations.approval_queue import (
    approval_result_state,
    claim_resume,
    persist_resume_result,
)
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from tests.test_ui_approvals import (
    _REQUESTER_SUB,
    _RESOLVE_OPERATOR,
    _RESUME_DISPATCH,
    _REVIEWER_SUB,
    _TENANT_A,
    _TENANT_B,
    _bff_env,  # noqa: F401 -- autouse fixture: pins the BFF env for these tests
    _build_app,
    _checked_operator,  # noqa: F401 -- autouse fixture: a checked operator login by default
    _csrf_token,
    _operator,
    _seed_request,
    _seed_session_sync,
    _seed_tenant,
)

_OP_ID = "vsphere.vm.create"
_RUN_AUDIT_ID = "55555555-5555-5555-5555-555555555555"
_OK = {"status": "ok", "op_id": _OP_ID, "result": {"vm": "vm-1"}, "audit_id": _RUN_AUDIT_ID}
_FAILED = {
    "status": "error",
    "op_id": _OP_ID,
    "audit_id": _RUN_AUDIT_ID,
    "extras": {"error_code": "connector_vault_forbidden"},
}


class _SlowOperation:
    """The approved operation: claims the run, waits for the test, stores *envelope*."""

    def __init__(self, request_id: uuid.UUID, envelope: dict[str, Any]) -> None:
        self.request_id = request_id
        self.envelope = envelope
        self.release = threading.Event()
        self.finished = threading.Event()
        self.calls = 0

    async def __call__(self, **_: object) -> dict[str, Any]:
        self.calls += 1
        assert await claim_resume(self.request_id)
        # The cap keeps a route that waits for this operation from hanging the
        # test: the approve then returns late and ``finished`` is already set.
        for _ in range(250):
            if self.release.is_set():
                break
            await asyncio.sleep(0.02)
        await persist_resume_result(self.request_id, self.envelope, parked_op_id=_OP_ID)
        self.finished.set()
        return self.envelope


class _OtherCallerRuns:
    """The approved operation, when another caller (the requester) won the run claim."""

    def __init__(self, request_id: uuid.UUID) -> None:
        self.request_id = request_id

    async def __call__(self, **_: object) -> Any:
        assert await claim_resume(self.request_id)
        return result_already_resumed(_OP_ID, self.request_id, 0.0)


def _client() -> tuple[TestClient, str]:
    _seed_tenant(_TENANT_A, "tenant-a")
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=_REVIEWER_SUB)
    csrf = _csrf_token(session_id)
    client = TestClient(_build_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    client.cookies.set(CSRF_COOKIE_NAME, csrf)
    return client, csrf


def _in_loop[T](client: TestClient, fn: Callable[[], Awaitable[T]]) -> T:
    """Run *fn* on the client's event loop, where the background run lives."""
    assert client.portal is not None
    return client.portal.call(fn)


def _stored(client: TestClient, request_id: uuid.UUID) -> ApprovalRequest:
    async def _read() -> ApprovalRequest:
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            return row

    return _in_loop(client, _read)


def _runs_of(client: TestClient, request_id: uuid.UUID) -> list[OperationRun]:
    async def _read() -> list[OperationRun]:
        async with get_sessionmaker()() as session:
            stmt = select(OperationRun).where(OperationRun.approval_request_id == request_id)
            return list((await session.execute(stmt)).scalars().all())

    return _in_loop(client, _read)


def _runs_until_ended(client: TestClient, request_id: uuid.UUID) -> list[OperationRun]:
    """Read the runs of *request_id* until one exists and none is still going (10 seconds)."""
    deadline = time.monotonic() + 10
    while True:
        runs = _runs_of(client, request_id)
        ended = bool(runs) and all(
            run.status not in (OperationRunStatus.PENDING.value, OperationRunStatus.RUNNING.value)
            for run in runs
        )
        if ended or time.monotonic() > deadline:
            return runs
        time.sleep(0.05)


def _approve(client: TestClient, csrf: str, request_id: uuid.UUID) -> tuple[str, float]:
    started = time.monotonic()
    response = client.post(
        f"/ui/approvals/{request_id}/approve",
        data={"reason": "looks safe"},
        headers={CSRF_HEADER_NAME: csrf},
    )
    assert response.status_code == 200, response.text
    return response.text, time.monotonic() - started


def _ask_until(client: TestClient, url: str, done: Callable[[str], bool]) -> str:
    """GET *url* until *done* says the answer is final (at most 10 seconds)."""
    deadline = time.monotonic() + 10
    while True:
        body = client.get(url).text
        if done(body) or time.monotonic() > deadline:
            return body
        time.sleep(0.05)


def _has_ended(body: str) -> bool:
    return "hx-trigger" not in body


def test_slow_operation_answers_at_once_then_shows_ran_ok() -> None:
    """The approve answers before the operation ends; the page later shows "ran OK"."""
    client, csrf = _client()
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    operation = _SlowOperation(rid, _OK)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
        patch(_RESUME_DISPATCH, operation),
        client,
    ):
        card, _ = _approve(client, csrf, rid)

        # No clock: the operation waits for the test, so it cannot have ended yet.
        assert not operation.finished.is_set()
        assert "Approved. The operation is running." in card
        assert "Closing does not stop the operation." in card
        assert f'hx-get="/ui/approvals/{rid}/run"' in card
        run_id = str(_runs_of(client, rid)[0].id)
        assert f'data-meho-watch-run="{run_id}"' in card
        # The request says the run started; the list row says running and asks again.
        assert approval_result_state(_stored(client, rid)).value == "started"  # type: ignore[union-attr]
        listing = client.get("/ui/approvals/list?tab=approved").text
        assert 'data-result-state="running"' in listing
        assert f'hx-get="/ui/approvals/{rid}/row"' in listing
        assert "/ui/runs/notices" not in listing

        operation.release.set()
        card = _ask_until(client, f"/ui/approvals/{rid}/run", _has_ended)
        row = _ask_until(client, f"/ui/approvals/{rid}/row", _has_ended)

        assert approval_result_state(_stored(client, rid)).value == "executed"  # type: ignore[union-attr]

    assert "Request approved" in card
    assert "ran OK" in card
    assert "hx-get" not in card
    assert f'data-meho-run-seen="{run_id}"' in card
    assert 'data-result-state="executed"' in row
    assert "ran OK" in row
    assert 'hx-get="/ui/approvals/' + str(rid) + '/row"' not in row
    assert operation.calls == 1


def test_failing_operation_shows_run_failed_with_the_audit_link() -> None:
    """A run that fails ends as "run failed", with the link to its audit row."""
    client, csrf = _client()
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    operation = _SlowOperation(rid, _FAILED)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
        patch(_RESUME_DISPATCH, operation),
        client,
    ):
        card, _ = _approve(client, csrf, rid)
        assert "Approved. The operation is running." in card

        operation.release.set()
        card = _ask_until(client, f"/ui/approvals/{rid}/run", _has_ended)
        row = _ask_until(client, f"/ui/approvals/{rid}/row", _has_ended)
        state = approval_result_state(_stored(client, rid))

    assert state is not None and state.value == "failed"
    assert "Approved, but the run failed" in card
    assert "connector_vault_forbidden" in card
    assert f'href="/ui/audit?audit_id={_RUN_AUDIT_ID}"' in card
    assert 'data-result-state="failed"' in row
    assert "run failed" in row


def _awaiting_step(step_request_id: uuid.UUID | None) -> dict[str, Any]:
    """The result of a run in which a step made an approval request of its own."""
    extras: dict[str, Any] = {"error_code": "awaiting_approval"}
    if step_request_id is not None:
        extras["approval_request_id"] = str(step_request_id)
    return {"status": "awaiting_approval", "op_id": _OP_ID, "extras": extras}


def _run_to_end(envelope: dict[str, Any]) -> tuple[uuid.UUID, str, str, str]:
    """Approve a request whose run ends with *envelope*; the card, list row and dialog."""
    client, csrf = _client()
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    operation = _SlowOperation(rid, envelope)
    operation.release.set()
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)
    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
        patch(_RESUME_DISPATCH, operation),
        client,
    ):
        _approve(client, csrf, rid)
        card = _ask_until(client, f"/ui/approvals/{rid}/run", _has_ended)
        row = _ask_until(client, f"/ui/approvals/{rid}/row", _has_ended)
        dialog = client.get(f"/ui/approvals/{rid}").text
    return rid, card, row, dialog


_STEP_ASKED = "A step of the run asked for its own approval."
_UNTRUE_LATER = ("waits for its own approval", "needs its own approval")


def test_a_run_whose_step_waits_for_approval_links_the_new_request() -> None:
    """Nothing failed: the card says a step asked for approval, and links its request."""
    step_request = uuid.uuid4()
    _, card, row, dialog = _run_to_end(_awaiting_step(step_request))

    assert 'data-result-state="waits_for_step_approval"' in card
    assert "Approved. A step of the run asked for its own approval." in card
    assert f'href="/ui/approvals/{step_request}"' in card
    assert "Approved, but the run failed" not in card
    assert "did not succeed" not in card
    assert 'data-result-state="waits_for_step_approval"' in row
    assert "a step asked for approval" in row
    assert "run failed" not in row
    assert 'data-testid="approval-run-waits-for-step"' in dialog
    assert _STEP_ASKED in dialog
    assert f'href="/ui/approvals/{step_request}"' in dialog
    assert "did not succeed" not in dialog
    for body in (card, dialog):
        assert f'hx-get="/ui/approvals/{step_request}"' in body
        assert 'hx-target="#meho-approvals-modal-container"' in body
        assert 'hx-swap="innerHTML"' in body
    for body in (card, row, dialog):
        for words in _UNTRUE_LATER:
            assert words not in body


def test_a_run_whose_step_waits_for_an_unknown_request_points_to_the_list() -> None:
    """Without the id of the new request, the card points to the list of all requests."""
    _, card, _, dialog = _run_to_end(_awaiting_step(None))

    assert "Approved. A step of the run asked for its own approval." in card
    assert "Find that request in the" in card
    assert 'href="/ui/approvals?tab=all"' in card
    assert 'data-testid="approval-run-next-request"' not in card
    assert "Approved, but the run failed" not in card
    assert 'href="/ui/approvals?tab=all"' in dialog
    for body in (card, dialog):
        assert "tab=pending" not in body
        for words in _UNTRUE_LATER:
            assert words not in body


def test_the_words_stay_true_after_the_step_request_is_refused() -> None:
    """The step's own request is refused later: the card and dialog still say what happened."""
    client, csrf = _client()
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    step_request = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    operation = _SlowOperation(rid, _awaiting_step(step_request))
    operation.release.set()
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    async def _refuse_step_request() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(ApprovalRequest, step_request)
            assert row is not None
            row.status = ApprovalRequestStatus.REJECTED.value
            row.decided_at = datetime.now(UTC)

    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
        patch(_RESUME_DISPATCH, operation),
        client,
    ):
        _approve(client, csrf, rid)
        _ask_until(client, f"/ui/approvals/{rid}/run", _has_ended)
        _in_loop(client, _refuse_step_request)
        card = client.get(f"/ui/approvals/{rid}/run").text
        dialog = client.get(f"/ui/approvals/{rid}").text
        refused = _stored(client, step_request).status

    assert refused == ApprovalRequestStatus.REJECTED.value
    for body in (card, dialog):
        assert _STEP_ASKED in body
        for words in _UNTRUE_LATER:
            assert words not in body


def test_closing_the_dialog_does_not_stop_the_run() -> None:
    """Nobody asks again after the approve: the run still ends and stores its result."""
    client, csrf = _client()
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    operation = _SlowOperation(rid, _OK)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
        patch(_RESUME_DISPATCH, operation),
        client,
    ):
        _approve(client, csrf, rid)
        operation.release.set()
        # The result is stored by the operation itself, a moment before the
        # run row is marked as ended. Wait for the row that the test reads.
        runs = _runs_until_ended(client, rid)
        stored = _stored(client, rid)

    assert stored.resume_result is not None
    assert stored.resume_result["status"] == "ok"
    assert [run.status for run in runs] == [OperationRunStatus.SUCCEEDED.value]


def test_a_second_approve_is_refused_and_the_operation_runs_once() -> None:
    """The second approve gets "already decided"; one run, one call of the operation."""
    client, csrf = _client()
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    operation = _SlowOperation(rid, _OK)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
        patch(_RESUME_DISPATCH, operation),
        client,
    ):
        _approve(client, csrf, rid)
        again, _ = _approve(client, csrf, rid)
        operation.release.set()
        _ask_until(client, f"/ui/approvals/{rid}/run", _has_ended)
        runs = _runs_of(client, rid)

    assert "This request was already approved." in again
    assert operation.calls == 1
    assert len(runs) == 1
    assert runs[0].origin == OperationRunOrigin.APPROVAL_RESUME.value


def _seed_run(
    *,
    approval_request_id: uuid.UUID | None,
    status: OperationRunStatus,
    result: dict[str, Any] | None = None,
    tenant_id: uuid.UUID = _TENANT_A,
    identity_sub: str = _REVIEWER_SUB,
    origin: OperationRunOrigin = OperationRunOrigin.APPROVAL_RESUME,
) -> uuid.UUID:
    run_id = uuid.uuid4()

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                OperationRun(
                    id=run_id,
                    tenant_id=tenant_id,
                    identity_sub=identity_sub,
                    origin=origin.value,
                    connector_id="vsphere-1.x",
                    op_id=_OP_ID,
                    approval_request_id=approval_request_id,
                    status=status.value,
                    result=result,
                )
            )

    asyncio.run(_do())
    return run_id


def _approved(*, resumed_minutes_ago: float | None) -> uuid.UUID:
    now = datetime.now(UTC)
    return _seed_request(
        tenant_id=_TENANT_A,
        principal_sub=_REQUESTER_SUB,
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by=_REVIEWER_SUB,
        decided_at=now,
        resumed_at=(
            now - timedelta(minutes=resumed_minutes_ago)
            if resumed_minutes_ago is not None
            else None
        ),
    )


def test_a_run_that_ended_without_a_result_is_not_running_forever() -> None:
    """A run that died (for example in a restart) ends the asking with "no result"."""
    client, _ = _client()
    rid = _approved(resumed_minutes_ago=1)
    _seed_run(approval_request_id=rid, status=OperationRunStatus.UNCERTAIN)

    with respx.mock(assert_all_called=False), client:
        card = client.get(f"/ui/approvals/{rid}/run").text
        row = client.get(f"/ui/approvals/{rid}/row").text
        listing = client.get("/ui/approvals/list?tab=approved").text

    assert "Approved, but the run ended without a result" in card
    assert "Do not run it again." in card
    assert "hx-trigger" not in card
    assert 'data-result-state="ended_no_result"' in row
    assert "no result: check it" in row
    assert "hx-trigger" not in row
    assert f'hx-get="/ui/approvals/{rid}/row"' not in listing


def test_a_run_that_was_never_started_by_this_server_stops_asking_at_the_outcome_list() -> None:
    """Started elsewhere, no result, no run row: asks again only until it is "outcome unknown"."""
    client, _ = _client()
    fresh = _approved(resumed_minutes_ago=1)
    old = _approved(resumed_minutes_ago=60)

    with respx.mock(assert_all_called=False), client:
        fresh_row = client.get(f"/ui/approvals/{fresh}/row").text
        old_row = client.get(f"/ui/approvals/{old}/row").text

    assert "hx-trigger" in fresh_row
    assert 'data-result-state="started"' in fresh_row
    assert "hx-trigger" not in old_row
    assert 'data-result-state="started_no_result"' in old_row
    assert "no result: check it" in old_row


def test_an_old_started_request_shows_that_it_has_no_result() -> None:
    """The card of an old started request says "no result" and to check the target."""
    client, _ = _client()
    rid = _approved(resumed_minutes_ago=60)

    with respx.mock(assert_all_called=False), client:
        card = client.get(f"/ui/approvals/{rid}/run").text

    assert "hx-trigger" not in card
    assert 'data-result-state="started_no_result"' in card
    assert "Approved, but MEHO has no result" in card
    assert "Check the target first." in card
    assert "still going" not in card


def test_a_checked_old_started_request_does_not_ask_again() -> None:
    """Marked as checked on the "outcome unknown" tab: the run is still old, so no asking."""
    client, _ = _client()
    rid = _approved(resumed_minutes_ago=60)

    async def _mark_checked() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(ApprovalRequest, rid)
            assert row is not None
            row.outcome_checked_at = datetime.now(UTC)
            row.outcome_checked_by = _REVIEWER_SUB
            row.outcome_check_verdict = "happened"
            row.outcome_check_reason = "started_no_result"

    asyncio.run(_mark_checked())

    with respx.mock(assert_all_called=False), client:
        card = client.get(f"/ui/approvals/{rid}/run").text
        row = client.get(f"/ui/approvals/{rid}/row").text

    assert "hx-trigger" not in card
    assert "hx-trigger" not in row
    assert 'data-result-state="started_no_result"' in card
    assert "still going" not in card


def test_a_retry_after_a_failed_background_run_does_not_show_the_old_failure() -> None:
    """A re-run makes no background run: the old run's failure is left out until the re-run ends."""
    client, _ = _client()
    rid = _approved(resumed_minutes_ago=10)
    old_run = _seed_run(
        approval_request_id=rid, status=OperationRunStatus.SUCCEEDED, result=_FAILED
    )

    async def _rerun_started() -> None:
        async with get_sessionmaker()() as session, session.begin():
            run = await session.get(OperationRun, old_run)
            row = await session.get(ApprovalRequest, rid)
            assert run is not None and row is not None
            run.created_at = datetime.now(UTC) - timedelta(minutes=10)
            row.resume_result = None
            row.rerun_started_at = datetime.now(UTC)

    asyncio.run(_rerun_started())

    with respx.mock(assert_all_called=False), client:
        card = client.get(f"/ui/approvals/{rid}/run").text
        row = client.get(f"/ui/approvals/{rid}/row").text
        notices = _notices(client, old_run)
        _in_loop(client, lambda: persist_resume_result(rid, _OK, parked_op_id=_OP_ID))
        card_after = client.get(f"/ui/approvals/{rid}/run").text
        row_after = client.get(f"/ui/approvals/{rid}/row").text

    assert 'data-result-state="started"' in card
    assert "hx-trigger" in card
    assert "run failed" not in card
    assert 'data-result-state="started"' in row
    assert "hx-trigger" in row
    assert "run failed" not in row
    assert "data-run-ended" not in notices
    assert "Request approved" in card_after
    assert "hx-trigger" not in card_after
    assert 'data-result-state="executed"' in row_after


def test_run_state_routes_are_tenant_scoped() -> None:
    """A request of another tenant is a 404 on both routes."""
    client, _ = _client()
    _seed_tenant(_TENANT_B, "tenant-b")
    other = _seed_request(
        tenant_id=_TENANT_B,
        status_value=ApprovalRequestStatus.APPROVED.value,
        decided_at=datetime.now(UTC),
    )

    with respx.mock(assert_all_called=False), client:
        assert client.get(f"/ui/approvals/{other}/run").status_code == 404
        assert client.get(f"/ui/approvals/{other}/row").status_code == 404


# ---------------------------------------------------------------------------
# "The run has ended" notice
# ---------------------------------------------------------------------------


def _notices(client: TestClient, *run_ids: uuid.UUID) -> str:
    query = "&".join(f"run_id={rid}" for rid in run_ids)
    response = client.get(f"/ui/runs/notices?{query}")
    assert response.status_code == 200, response.text
    return response.text


def test_notice_shows_when_the_run_has_ended() -> None:
    """A running run gets no notice; an ended one gets a notice with the request link."""
    client, csrf = _client()
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    operation = _SlowOperation(rid, _OK)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
        patch(_RESUME_DISPATCH, operation),
        client,
    ):
        _approve(client, csrf, rid)
        run_id = _runs_of(client, rid)[0].id
        while_running = _notices(client, run_id)
        operation.release.set()
        # The notice shows only once the run row is marked as ended, a moment
        # after the card already shows the stored result.
        _runs_until_ended(client, rid)
        ended = _notices(client, run_id)

    assert "data-run-ended" not in while_running
    assert f'data-run-ended="{run_id}"' in ended
    assert 'data-run-state="executed"' in ended
    assert "The run has ended: ran OK" in ended
    assert _OP_ID in ended
    assert f'hx-get="/ui/approvals/{rid}"' in ended
    assert "data-run-notice-close" in ended
    assert "onclick" not in ended


def test_notice_when_another_caller_runs_the_operation() -> None:
    """The background run lost the run claim: the card watches it; the notice follows the result."""
    client, csrf = _client()
    rid = _seed_request(tenant_id=_TENANT_A, principal_sub=_REQUESTER_SUB)
    operator = _operator(tenant_id=_TENANT_A, sub=_REVIEWER_SUB)

    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator),
        patch(_RESUME_DISPATCH, _OtherCallerRuns(rid)),
        client,
    ):
        card, _ = _approve(client, csrf, rid)
        run_id = _runs_of(client, rid)[0].id
        card = _ask_until(
            client, f"/ui/approvals/{rid}/run", lambda body: 'data-result-state="started"' in body
        )
        # The person moved to another page: only the notice route is asked.
        while_running = _notices(client, run_id)
        _in_loop(client, lambda: persist_resume_result(rid, _OK, parked_op_id=_OP_ID))
        _runs_until_ended(client, rid)
        ended = _notices(client, run_id)

    assert 'data-result-state="started"' in card
    assert f'data-meho-watch-run="{run_id}"' in card
    assert "data-run-ended" not in while_running
    assert f'data-run-ended="{run_id}"' in ended
    assert "The run has ended: ran OK" in ended


def test_notice_of_a_failed_and_of_a_lost_run() -> None:
    """A failed run says "run failed"; a run that died says "no result: check it"."""
    client, _ = _client()
    failed_request = _approved(resumed_minutes_ago=1)
    failed = _seed_run(
        approval_request_id=failed_request,
        status=OperationRunStatus.SUCCEEDED,
        result=_FAILED,
    )
    lost = _seed_run(
        approval_request_id=_approved(resumed_minutes_ago=1), status=OperationRunStatus.FAILED
    )

    with respx.mock(assert_all_called=False), client:
        body = _notices(client, failed, lost)

    assert "The run has ended: run failed" in body
    assert "The run has ended: no result: check it" in body


def test_notice_is_only_for_the_person_who_started_the_run() -> None:
    """Another person's run, another tenant's run and an unknown id get a hidden marker only."""
    client, _ = _client()
    _seed_tenant(_TENANT_B, "tenant-b")
    someone_else = _seed_run(
        approval_request_id=None,
        status=OperationRunStatus.SUCCEEDED,
        result=_OK,
        identity_sub="someone-else",
        origin=OperationRunOrigin.DIRECT,
    )
    other_tenant = _seed_run(
        approval_request_id=None,
        status=OperationRunStatus.SUCCEEDED,
        result=_OK,
        tenant_id=_TENANT_B,
        origin=OperationRunOrigin.DIRECT,
    )
    unknown = uuid.uuid4()

    with respx.mock(assert_all_called=False), client:
        body = _notices(client, someone_else, other_tenant, unknown)

    assert "data-run-notice " not in body
    assert "The run has ended" not in body
    for rid in (someone_else, other_tenant, unknown):
        assert f'data-run-ended="{rid}" data-run-notice-drop' in body


def test_notice_of_a_run_without_an_approval_has_no_request_link() -> None:
    """The notice is not tied to approvals: a plain run gets it without a link."""
    client, _ = _client()
    plain = _seed_run(
        approval_request_id=None,
        status=OperationRunStatus.SUCCEEDED,
        result=_OK,
        origin=OperationRunOrigin.DIRECT,
    )

    with respx.mock(assert_all_called=False), client:
        body = _notices(client, plain)

    assert "The run has ended: ran OK" in body
    assert "View request" not in body


def test_notice_route_refuses_too_many_ids() -> None:
    client, _ = _client()
    query = "&".join(f"run_id={uuid.uuid4()}" for _ in range(21))
    with respx.mock(assert_all_called=False), client:
        assert client.get(f"/ui/runs/notices?{query}").status_code == 422


def test_every_page_loads_the_notice_script_and_its_corner() -> None:
    """``base.html`` carries the notice script and the corner the notices go to."""
    client, _ = _client()
    with respx.mock(assert_all_called=False), client:
        body = client.get("/ui/approvals").text
    assert '<script src="/ui/static/src/app/run-notices.js" defer></script>' in body
    assert 'id="meho-run-notices"' in body
