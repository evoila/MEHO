# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The web interface shows who may approve by the one approve rule, not by stored routing.

* The request window names the roles the approve rule lets approve. The
  group kinds that approver routing stored on a request change nothing.
* The bell list names no approver.
* There is no "For you" tab, and the bell counts every pending request
  of the tenant, also past the rows the bell list shows.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from unittest.mock import AsyncMock, patch

import respx
from sqlalchemy import update

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from tests._approve_rule_helpers import window_row
from tests.test_ui_approvals import (
    _HX_HEADERS,
    _RESOLVE_OPERATOR,
    _TENANT_A,
    _TENANT_B,
    _authenticated_client,
    _bff_env,  # noqa: F401 -- autouse fixture: pins the BFF env for these tests
    _new_notice_baseline,
    _operator,
    _seed_request,
    _seed_session_sync,
    _seed_tenant,
)

#: The roles the approve rule lets approve another person's ``caution`` change.
_WHO = "An Operator, an Admin or a Platform Admin."


def _routed(op_id: str, kinds: list[str] | None) -> uuid.UUID:
    """A pending caution request of another person, with stored group kinds (old data)."""
    rid = _seed_request(
        tenant_id=_TENANT_A,
        op_id=op_id,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(ApprovalRequest)
                .where(ApprovalRequest.id == rid)
                .values(approver_roles=kinds, approver_rule="install:routing[0]")
            )

    asyncio.run(_do())
    return rid


def _get(url: str, operator: Operator, *, htmx: bool = False) -> tuple[int, str]:
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=operator.sub)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(url, headers=_HX_HEADERS if htmx else None)
    return response.status_code, response.text


def _admin() -> Operator:
    return _operator(tenant_id=_TENANT_A, role=TenantRole.TENANT_ADMIN)


def test_the_window_names_the_roles_of_the_approve_rule_not_the_stored_kinds() -> None:
    """The stored kinds name only Admins. An Operator approves ``caution``; the window says so."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _routed("demo.network.change", ["Admins"])

    code, body = _get(f"/ui/approvals/{rid}", _operator(tenant_id=_TENANT_A))

    assert code == 200, body
    assert window_row(body, "data-approval-who-can-approve") == _WHO
    assert "Members of MEHO-" not in body
    assert 'data-approve-right="yes"' in body


def test_the_bell_list_names_no_approver() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _routed("demo.network.change", ["Admins"])

    code, body = _get("/ui/approvals", _operator(tenant_id=_TENANT_A), htmx=True)

    assert code == 200, body
    assert "demo.network.change" in body
    assert "Who can approve" not in body
    assert "data-approval-who-can-approve" not in body


def test_there_is_no_for_you_tab() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")

    code, _body = _get("/ui/approvals/list?tab=for_you", _operator(tenant_id=_TENANT_A), htmx=True)
    pending_code, pending = _get(
        "/ui/approvals/list?tab=pending", _operator(tenant_id=_TENANT_A), htmx=True
    )

    assert code == 422
    assert pending_code == 200
    assert "For you" not in pending


def test_the_bell_counts_every_pending_request() -> None:
    """Also the requests this person may not approve: a Reader approves nothing.

    The Reader has the ``approver`` flag, so the bell shows a count; a
    Reader without it gets none (``tests/test_reader_approval_pages_parity.py``).
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _routed("demo.network.change", ["Admins"])
    _routed("demo.compute.change", ["Operators"])

    code, body = _get(
        "/ui/approvals/badge",
        _operator(tenant_id=_TENANT_A, role=TenantRole.READ_ONLY, approver=True),
    )

    assert code == 200, body
    assert 'data-pending-count="2"' in body
    assert "for you" not in body


def test_the_bell_and_the_pending_tab_count_past_the_rows_of_the_bell_list() -> None:
    """With 51 pending requests the bell says 51; the bell list shows 50 rows."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    for index in range(51):
        _seed_request(tenant_id=_TENANT_A, op_id=f"demo.change.n{index:02d}")
    _seed_request(tenant_id=_TENANT_B, op_id="demo.change.other-tenant")
    operator = _operator(tenant_id=_TENANT_A)

    badge_code, badge = _get("/ui/approvals/badge", operator)
    list_code, pending = _get("/ui/approvals/list?tab=pending", operator, htmx=True)
    panel_code, panel = _get("/ui/approvals", operator, htmx=True)

    assert (badge_code, list_code, panel_code) == (200, 200, 200)
    assert 'data-pending-count="51"' in badge
    assert 'aria-label="51 pending approval requests"' in badge
    assert _new_notice_baseline(pending) == 51
    assert len(set(re.findall(r"demo\.change\.n\d\d", panel))) == 50
    assert "demo.change.other-tenant" not in panel
