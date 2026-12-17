# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The "may I approve this?" sign in the web interface (#3329).

The request window shows whether the person may approve the request and
why not. The answer comes from the same service checks as the approve, so
the Approve button state matches what the click then does. After a
self-approval, the outcome card says so.
"""

from __future__ import annotations

import asyncio
import uuid
from unittest.mock import AsyncMock, patch

import respx
from sqlalchemy import update

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.operations.approval_rights import WEB_APPROVAL_HINT
from tests.test_ui_approvals import (
    _RESOLVE_OPERATOR,
    _REVIEWER_SUB,
    _TENANT_A,
    _authenticated_client,
    _bff_env,  # noqa: F401 -- autouse fixture: pins the BFF env for these tests
    _dispatch_result,
    _operator,
    _post_decision,
    _request_status,
    _seed_destructive_request,
    _seed_request,
    _seed_session_sync,
    _seed_tenant,
)


def _admin(**kwargs: object) -> Operator:
    """A person in the MEHO-Admins group."""
    return _operator(tenant_id=_TENANT_A, role=TenantRole.TENANT_ADMIN, **kwargs)  # type: ignore[arg-type]


def _own_destructive_request() -> uuid.UUID:
    return _seed_request(
        tenant_id=_TENANT_A,
        principal_sub=_REVIEWER_SUB,
        op_id="vsphere.vm.destroy",
        proposed_effect={
            "op_id": "vsphere.vm.destroy",
            "safety_level": "destructive",
            "registered_level": "destructive",
        },
        preview_hash="preview-hash",
    )


def _modal(operator: Operator, rid: uuid.UUID) -> str:
    """Open the request window of *rid* as *operator*."""
    session_id = _seed_session_sync(tenant_id=_TENANT_A, operator_sub=operator.sub)
    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_id)
        with patch(_RESOLVE_OPERATOR, new_callable=AsyncMock, return_value=operator):
            response = client.get(f"/ui/approvals/{rid}")
    assert response.status_code == 200, response.text
    return response.text


def _approve_button(body: str) -> str:
    return body.split('data-action="approve"')[1].split("</button>")[0]


def test_another_persons_change_shows_yes_without_a_self_approval_line() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        proposed_effect={"safety_level": "caution", "registered_level": "caution"},
    )

    body = _modal(_operator(tenant_id=_TENANT_A), rid)

    assert 'data-approve-right="yes"' in body
    assert 'data-approve-reason="ok"' in body
    assert "You may approve this change." in body
    assert 'data-approval-confirm="self-approval"' not in body


def test_an_admin_may_approve_another_persons_destructive_change() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_destructive_request()

    body = _modal(_operator(tenant_id=_TENANT_A, role=TenantRole.TENANT_ADMIN), rid)

    assert 'data-approve-right="yes"' in body
    assert "disabled" not in _approve_button(body)


def test_an_operator_cannot_approve_their_own_destructive_change() -> None:
    """Operator / ``destructive`` / own = no: the text names the rule and who may approve."""
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _own_destructive_request()

    body = _modal(_operator(tenant_id=_TENANT_A), rid)

    assert 'data-approve-reason="own_change"' in body
    assert "You cannot approve your own destructive change" in body
    assert "disabled" in _approve_button(body)


def _rights_change_request() -> uuid.UUID:
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(
        tenant_id=_TENANT_A,
        principal_sub=_REVIEWER_SUB,
        op_id="demo.change",
        proposed_effect={
            "op_id": "demo.change",
            "safety_level": "caution",
            "registered_level": "caution",
        },
    )

    async def _mark() -> None:
        async with get_sessionmaker()() as session:
            await session.execute(
                update(ApprovalRequest).where(ApprovalRequest.id == rid).values(rights_change=True)
            )
            await session.commit()

    asyncio.run(_mark())
    return rid


def _console(operator: Operator) -> Operator:
    """*operator* as the web console's own sign-in builds it."""
    return operator.model_copy(update={"web_session": True})


def test_a_marked_request_says_only_an_admin_approves() -> None:
    rid = _rights_change_request()

    body = _modal(_console(_operator(tenant_id=_TENANT_A, sub="person-op")), rid)

    assert "data-approval-rights-change" in body
    assert "An Admin approves it in the web console" in body
    assert 'data-approve-reason="rights_change"' in body
    assert "This is a change of rights. Only an admin may approve it." in body
    assert "disabled" in _approve_button(body)


def test_a_marked_request_may_be_approved_by_another_admin() -> None:
    rid = _rights_change_request()
    admin = _operator(tenant_id=_TENANT_A, role=TenantRole.TENANT_ADMIN, sub="second-admin")

    body = _modal(_console(admin), rid)

    assert "data-approval-rights-change" in body
    assert 'data-approve-right="yes"' in body
    assert 'data-approve-reason="ok"' in body


def test_the_admin_who_asked_may_approve_their_own_marked_request() -> None:
    rid = _rights_change_request()

    body = _modal(_console(_admin()), rid)

    assert "data-approval-rights-change" in body
    assert 'data-approve-right="yes"' in body
    assert 'data-approve-reason="own_change"' in body
    assert "disabled" not in _approve_button(body)


def test_the_admin_who_asked_approves_their_own_marked_request_with_a_click() -> None:
    rid = _rights_change_request()

    response = _post_decision(_console(_admin()), rid)

    assert response.status_code == 200, response.text  # type: ignore[attr-defined]
    assert _request_status(rid) == ApprovalRequestStatus.APPROVED.value


def test_the_button_matches_what_the_click_does() -> None:
    """Disabled for a person the approve refuses; enabled for a person it allows."""
    _seed_tenant(_TENANT_A, "tenant-a")
    refused = _seed_destructive_request()
    allowed = _own_destructive_request()
    operator = _operator(tenant_id=_TENANT_A)
    admin = _admin()

    assert "disabled" in _approve_button(_modal(operator, refused))
    assert "disabled" not in _approve_button(_modal(admin, allowed))

    resume_mock = AsyncMock(return_value=_dispatch_result())
    _post_decision(operator, refused, resume_mock=resume_mock)
    _post_decision(admin, allowed)

    assert _request_status(refused) == ApprovalRequestStatus.PENDING.value
    assert _request_status(allowed) == ApprovalRequestStatus.APPROVED.value
    resume_mock.assert_not_awaited()


def test_an_ordinary_approval_shows_no_self_approval_line() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A)

    response = _post_decision(_operator(tenant_id=_TENANT_A), rid)

    assert response.status_code == 200, response.text  # type: ignore[attr-defined]
    assert 'data-testid="approval-self-approved"' not in response.text  # type: ignore[attr-defined]


def test_a_refused_reject_carries_no_web_hint() -> None:
    """The hint is for approve refusals only, as on the command line.

    A Reader's reject gets the ``403 insufficient_role`` of REST, before any
    dialog is built.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    rid = _seed_request(tenant_id=_TENANT_A)
    read_only = _operator(tenant_id=_TENANT_A, role=TenantRole.READ_ONLY)

    response = _post_decision(read_only, rid, action="reject")

    assert response.status_code == 403, response.text  # type: ignore[attr-defined]
    assert response.json() == {"detail": "insufficient_role"}  # type: ignore[attr-defined]
    body = response.text  # type: ignore[attr-defined]
    assert "approval-refusal-hint" not in body
    assert WEB_APPROVAL_HINT not in body
    assert _request_status(rid) == ApprovalRequestStatus.PENDING.value
