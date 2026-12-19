# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approvals page on a phone (#6000).

* The Pending tab lists the requests this person may approve first, each
  with a "Waiting for you" badge. The check is the same one the approve
  uses. When the person cannot be checked, the list is refused and shows
  no request, as on REST.
* The decision window opens from the bottom on a phone, and its decision
  bar (Deny / Approve) sticks to the bottom of the window, so the buttons
  are in reach without scrolling.
* The rows stack on a phone, the text wraps instead of being cut, and the
  Review button fills the row.

The console has no browser test harness, so these tests pin the markup
that makes the phone layout work. The look itself was checked in a real
browser at 390 px and 1366 px wide.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
import respx
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import update

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.operations.approval_queue import ApprovePolicy
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.routes.approvals import routes
from meho_backplane.ui.routes.approvals.waiting import WaitingFirstPager
from tests._console_app import console_app
from tests.test_ui_approvals import (
    _HX_HEADERS,
    _RESOLVE_OPERATOR,
    _REVIEWER_SUB,
    _SOFT_LIFT,
    _TENANT_A,
    _authenticated_client,
    _bff_env,  # noqa: F401 -- autouse fixture: pins the BFF env for these tests
    _checked_operator,  # noqa: F401 -- autouse fixture: a checked operator login by default
    _operator,
    _seed_request,
    _seed_session_sync,
    _seed_tenant,
)

_WAITING_BADGE = "Waiting for you"

#: The card of a request the Operator who reads the list may not approve: own and
#: ``destructive`` (Operator / ``destructive`` / own = no).
_NOT_FOR_ME: dict[str, object] = {"safety_level": "destructive", "registered_level": "destructive"}


def _row(op_id: str, principal_sub: str = "agent-7") -> ApprovalRequest:
    level = "destructive" if principal_sub == _REVIEWER_SUB else "caution"
    return ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=_TENANT_A,
        principal_sub=principal_sub,
        op_id=op_id,
        connector_id="vsphere-1.x",
        params_hash="0" * 64,
        params={},
        proposed_effect={"op_id": op_id, "safety_level": level, "registered_level": level},
        status=ApprovalRequestStatus.PENDING.value,
        created_at=datetime(2026, 6, 15, 12, 0, tzinfo=UTC),
    )


def _row_ops(body: str) -> list[str]:
    """The op ids of the history rows, in page order."""
    rows = body.split('id="approvals-history-rows"', 1)[1]
    return re.findall(r'aria-label="(?:Review|View) approval request for ([^"]+)"', rows)


def _waiting_ops(body: str) -> list[str]:
    """The op ids of the rows marked "waiting for you", in page order."""
    return [
        m.group(1)
        for m in re.finditer(
            r"<li [^>]*data-waiting-for-me>.*?approval request for ([^\"]+)\"", body, re.DOTALL
        )
    ]


def _get_list(url: str, resolve_operator: AsyncMock) -> str:
    """GET a list *url*, with *resolve_operator* standing in for the person check.

    It stands in for both lifts: the page's role check and the shared soft
    lift the Pending tab uses for the "waiting for you" order.
    """
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with (
            patch(_RESOLVE_OPERATOR, new=resolve_operator),
            patch(_SOFT_LIFT, new=resolve_operator),
        ):
            response = client.get(url, headers=_HX_HEADERS)
    assert response.status_code == 200, response.text
    return response.text


# ---------------------------------------------------------------------------
# The order: waiting for you first
# ---------------------------------------------------------------------------


def test_pager_puts_approvable_rows_first_and_keeps_order() -> None:
    own_a = _row("own.a", principal_sub=_REVIEWER_SUB)
    other_a = _row("other.a")
    own_b = _row("own.b", principal_sub=_REVIEWER_SUB)
    other_b = _row("other.b")
    pager = WaitingFirstPager(
        _operator(tenant_id=_TENANT_A), offset=0, size=25, policy=ApprovePolicy()
    )

    pager.add([own_a, other_a])
    pager.add([own_b, other_b])
    rows, has_more, waiting = pager.page()

    assert [r.op_id for r in rows] == ["other.a", "other.b", "own.a", "own.b"]
    assert waiting == {other_a.id, other_b.id}
    assert has_more is False


def test_pager_cuts_later_pages_across_both_groups() -> None:
    others = [_row(f"other.{i}") for i in range(3)]
    owns = [_row(f"own.{i}", principal_sub=_REVIEWER_SUB) for i in range(3)]
    pager = WaitingFirstPager(
        _operator(tenant_id=_TENANT_A), offset=2, size=2, policy=ApprovePolicy()
    )

    pager.add(owns + others)
    rows, has_more, waiting = pager.page()

    assert [r.op_id for r in rows] == ["other.2", "own.0"]
    assert waiting == {others[2].id}
    assert has_more is True


def test_pager_marks_nothing_for_a_role_that_cannot_decide() -> None:
    read_only = _operator(tenant_id=_TENANT_A, role=TenantRole.READ_ONLY)
    pager = WaitingFirstPager(read_only, offset=0, size=25, policy=ApprovePolicy())

    pager.add([_row("a"), _row("b")])
    rows, _, waiting = pager.page()

    assert [r.op_id for r in rows] == ["a", "b"]
    assert waiting == set()


def test_pending_tab_lists_requests_waiting_for_me_first() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    # Newest first: own.new is the newest, so without the split it leads.
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="other.old",
        created_at=datetime(2026, 6, 15, 10, 0, tzinfo=UTC),
    )
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="own.new",
        principal_sub=_REVIEWER_SUB,
        proposed_effect=_NOT_FOR_ME,
        created_at=datetime(2026, 6, 15, 12, 0, tzinfo=UTC),
    )
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="other.mid",
        created_at=datetime(2026, 6, 15, 11, 0, tzinfo=UTC),
    )
    operator = _operator(tenant_id=_TENANT_A)

    body = _get_list("/ui/approvals/list?tab=pending", AsyncMock(return_value=operator))

    assert _row_ops(body) == ["other.mid", "other.old", "own.new"]
    assert _waiting_ops(body) == ["other.mid", "other.old"]
    assert body.count(_WAITING_BADGE) == 2


@pytest.mark.parametrize(
    ("failure", "status_code"),
    [
        (HTTPException(status_code=401, detail="ui_session_required"), 401),
        (OSError("down"), 500),
    ],
)
def test_pending_tab_is_refused_when_the_person_cannot_be_checked(
    failure: Exception, status_code: int
) -> None:
    """A session whose login cannot be checked gets an error, never the list of requests."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    client = TestClient(console_app(), follow_redirects=False, raise_server_exceptions=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))

    with (
        respx.mock(assert_all_called=False),
        patch(_RESOLVE_OPERATOR, new=AsyncMock(side_effect=failure)),
    ):
        response = client.get("/ui/approvals/list?tab=pending", headers=_HX_HEADERS)

    assert response.status_code == status_code, response.text
    assert "vsphere.vm.create" not in response.text
    assert "approvals-history-rows" not in response.text


def test_other_tabs_do_not_mark_waiting_rows() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="pending.one")
    operator = AsyncMock(return_value=_operator(tenant_id=_TENANT_A))

    body = _get_list("/ui/approvals/list?tab=all", operator)

    assert _row_ops(body) == ["pending.one"]
    assert _WAITING_BADGE not in body
    # Once, for the role check of the page; the waiting-first order asks no second time.
    operator.assert_awaited_once()


def _seed_newer_others_and_one_older_waiting() -> None:
    """25 newer requests this person cannot approve, and one older they can."""
    _seed_tenant(_TENANT_A, "tenant-a")
    for i in range(25):
        _seed_request(
            tenant_id=_TENANT_A,
            op_id=f"own.{i:02d}",
            principal_sub=_REVIEWER_SUB,
            proposed_effect=_NOT_FOR_ME,
            created_at=datetime(2026, 6, 15, 12, i, tzinfo=UTC),
        )
    _seed_request(
        tenant_id=_TENANT_A,
        op_id="older.waiting",
        created_at=datetime(2026, 6, 15, 9, 0, tzinfo=UTC),
    )


def test_waiting_request_behind_a_full_page_comes_first_on_page_one() -> None:
    _seed_newer_others_and_one_older_waiting()
    operator = AsyncMock(return_value=_operator(tenant_id=_TENANT_A))

    page_one = _get_list("/ui/approvals/list?tab=pending&order=newest", operator)
    page_two = _get_list(
        "/ui/approvals/list?tab=pending&order=newest&offset=25&partial=rows", operator
    )

    ops_one = _row_ops(page_one)
    assert ops_one[0] == "older.waiting"
    assert _waiting_ops(page_one) == ["older.waiting"]
    assert ops_one[1:] == [f"own.{i:02d}" for i in range(24, 0, -1)]
    # "Load more" goes on in the same order: the one row left is the oldest own one.
    ops_two = re.findall(r'aria-label="Review approval request for ([^"]+)"', page_two)
    assert ops_two == ["own.00"]
    assert _WAITING_BADGE not in page_two


def test_waiting_request_behind_many_batches_still_comes_first() -> None:
    # A batch of 4 makes the 26 seeded requests span 7 queries, the same
    # shape as 500 newer requests the person cannot approve and one they can.
    _seed_newer_others_and_one_older_waiting()
    operator = AsyncMock(return_value=_operator(tenant_id=_TENANT_A))

    with patch("meho_backplane.ui.routes.approvals.routes._WAITING_SCAN_BATCH", 4):
        page_one = _get_list("/ui/approvals/list?tab=pending&order=newest", operator)
        page_two = _get_list(
            "/ui/approvals/list?tab=pending&order=newest&offset=25&partial=rows", operator
        )

    ops_one = _row_ops(page_one)
    assert ops_one[0] == "older.waiting"
    assert _waiting_ops(page_one) == ["older.waiting"]
    assert ops_one[1:] == [f"own.{i:02d}" for i in range(24, 0, -1)]
    ops_two = re.findall(r'aria-label="Review approval request for ([^"]+)"', page_two)
    assert ops_two == ["own.00"]


def test_request_decided_between_batches_does_not_hide_a_waiting_request() -> None:
    # The list first takes the bell's count (one query, #6932). Then a batch of
    # 5 reads the 26 seeded requests in 6 queries. Someone approves the newest
    # request just before the last query. With a counted offset
    # the queue moves up by one row, and the last query would start after the
    # oldest request: the one waiting for this person.
    # The bell's count comes from count_pending, so the list page calls list_pending six times.
    _seed_newer_others_and_one_older_waiting()
    operator = AsyncMock(return_value=_operator(tenant_id=_TENANT_A))
    real_list_pending = routes.list_pending
    calls = 0

    async def list_pending_with_a_decision(db_session: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 6:
            first = (await real_list_pending(db_session, **{**kwargs, "after": None}))[0]
            await db_session.execute(
                update(ApprovalRequest)
                .where(ApprovalRequest.id == first.id)
                .values(status=ApprovalRequestStatus.APPROVED.value)
            )
        return await real_list_pending(db_session, **kwargs)

    with (
        patch("meho_backplane.ui.routes.approvals.routes._WAITING_SCAN_BATCH", 5),
        patch(
            "meho_backplane.ui.routes.approvals.routes.list_pending",
            new=list_pending_with_a_decision,
        ),
    ):
        page_one = _get_list("/ui/approvals/list?tab=pending&order=newest", operator)

    assert calls == 6
    ops_one = _row_ops(page_one)
    assert ops_one[0] == "older.waiting"
    assert _waiting_ops(page_one) == ["older.waiting"]
    # The approved request was still pending when the first batch read it.
    assert ops_one[1:] == [f"own.{i:02d}" for i in range(24, 0, -1)]


# ---------------------------------------------------------------------------
# The phone markup
# ---------------------------------------------------------------------------


def test_history_rows_stack_and_wrap_on_a_phone() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")
    operator = _operator(tenant_id=_TENANT_A)

    body = _get_list("/ui/approvals/list?tab=pending", AsyncMock(return_value=operator))

    row = body.split('id="approvals-history-rows"', 1)[1].split("<li ", 1)[1].split(">", 1)[0]
    assert "flex-col" in row
    assert "sm:flex-row" in row
    # The text wraps on a phone and is cut to one line from sm up.
    assert "[overflow-wrap:anywhere] sm:truncate" in body
    # The Review button fills the row on a phone and is large.
    assert "btn btn-md w-full shrink-0 sm:btn-sm sm:w-auto" in body
    # The six status tabs may wrap to a second line instead of pushing the page sideways.
    assert 'class="tabs tabs-boxed w-fit max-w-full"' in body


def _modal_body(rid: uuid.UUID) -> str:
    session_id = _seed_session_sync(tenant_id=_TENANT_A)
    operator = _operator(tenant_id=_TENANT_A)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")
    assert response.status_code == 200, response.text
    return response.text


def test_decision_window_opens_from_the_bottom_with_a_sticky_decision_bar() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A)

    body = _modal_body(rid)

    assert 'class="modal modal-bottom sm:modal-middle"' in body
    before_bar, bar = body.split("data-approval-decision-bar", 1)
    bar_tag = before_bar.rsplit("<div", 1)[1]
    assert "sticky" in bar_tag
    assert "-bottom-6" in bar_tag
    # Both decisions and both confirm steps are in the bar.
    for marker in (
        'data-action="reject"',
        'data-action="approve"',
        'data-confirm="reject"',
        'data-confirm="approve"',
    ):
        assert marker in bar
    # The reason field is above the bar, not in it; the confirm forms read it by id.
    assert 'id="meho-approval-reason"' in before_bar
    assert 'id="meho-approval-reason"' not in bar
    assert bar.count('hx-include="#meho-approval-reason"') == 2
    # Large buttons that share the row on a phone.
    assert "btn btn-md btn-error btn-outline flex-1 gap-1 sm:btn-sm sm:flex-none" in bar
    assert "btn btn-md btn-primary flex-1 gap-1 sm:btn-sm sm:flex-none" in bar


def test_decided_request_has_no_decision_bar() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        status_value=ApprovalRequestStatus.APPROVED.value,
        reviewed_by="op-99",
        decided_at=datetime(2026, 6, 15, 13, 0, tzinfo=UTC),
    )

    body = _modal_body(rid)

    assert 'class="modal modal-bottom sm:modal-middle"' in body
    assert "data-approval-decision-bar" not in body


def test_bell_panel_opens_from_the_bottom_and_stacks_rows() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_request(tenant_id=_TENANT_A, op_id="vsphere.vm.create")
    session_id = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        response = client.get("/ui/approvals", headers=_HX_HEADERS)

    assert response.status_code == 200, response.text
    body = response.text
    assert 'class="modal modal-bottom sm:modal-middle"' in body
    assert "flex flex-col items-stretch gap-2 py-3 sm:flex-row" in body
    assert "btn btn-md btn-primary w-full shrink-0 sm:btn-sm sm:w-auto" in body
