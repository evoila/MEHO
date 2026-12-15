# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The "Run approvals" pages of the web console (``/ui/run-approvals``).

Each test signs in through the console's own sign-in routes and calls the
real console app, like :mod:`tests.test_ui_policy_page`. The run approvals
are stored rows; the service rules are tested in :mod:`tests.test_run_approvals`.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, RunApproval
from tests.test_ui_connectors_registry_review import (  # noqa: F401 -- the autouse fixture applies by import
    _CONNECTOR_ID,
    _OP_ADMIN,
    _OP_ID,
    _OP_OPERATOR,
    _TENANT_A,
    _bff_env,
    _edit_headers,
    _seed_connector,
    _seed_tenant,
)
from tests.test_ui_policy_page import _signed_in

_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_SERVICE = "svc-build-robot"


def _seed_run_approval(
    tenant_id: uuid.UUID = _TENANT_A, *, work_ref: str = "run-0001"
) -> uuid.UUID:
    now = datetime.now(UTC)
    row = RunApproval(
        tenant_id=tenant_id,
        principal_sub=_SERVICE,
        work_ref=work_ref,
        entries=[{"connector_id": _CONNECTOR_ID, "op_id": _OP_ID}],
        reason="build <one> VM",
        requested_at=now,
        expires_at=now + timedelta(hours=1),
    )

    async def _do() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            session.add(row)
        return row.id

    return asyncio.run(_do())


def _stored(run_approval_id: uuid.UUID) -> RunApproval:
    async def _do() -> RunApproval:
        async with get_sessionmaker()() as session:
            row = await session.get(RunApproval, run_approval_id)
            assert row is not None
            return row

    return asyncio.run(_do())


def _audit_op_ids() -> list[object]:
    async def _do() -> list[object]:
        async with get_sessionmaker()() as session:
            rows = (await session.scalars(select(AuditLog))).all()
        return [row.payload.get("op_id") for row in rows]

    return asyncio.run(_do())


@pytest.fixture
def two_tenants() -> tuple[uuid.UUID, uuid.UUID]:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution", enabled=True)
    return _seed_run_approval(_TENANT_A), _seed_run_approval(_TENANT_B, work_ref="run-of-b")


def test_list_and_detail_show_only_the_own_tenant(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    own, other = two_tenants
    with _signed_in(monkeypatch, TenantRole.OPERATOR, sub=_OP_OPERATOR) as (client, _csrf):
        page = client.get("/ui/run-approvals")
        detail = client.get(f"/ui/run-approvals/{own}")
        foreign = client.get(f"/ui/run-approvals/{other}")
        foreign_revoke = client.post(
            f"/ui/run-approvals/{other}/revoke", headers=_edit_headers(_csrf), data={}
        )
    assert page.status_code == 200, page.text
    assert f'data-run-approval-row="{own}"' in page.text
    assert str(other) not in page.text
    assert "run-of-b" not in page.text
    assert detail.status_code == 200, detail.text
    assert _OP_ID in detail.text
    # The reason is escaped, never markup.
    assert "build &lt;one&gt; VM" in detail.text
    assert foreign.status_code == 404
    assert foreign_revoke.status_code == 404
    assert _stored(other).revoked_at is None


def test_a_reader_gets_no_page(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    own, _other = two_tenants
    with _signed_in(monkeypatch, TenantRole.READ_ONLY, sub=_OP_OPERATOR) as (client, csrf):
        page = client.get("/ui/run-approvals")
        approve = client.post(f"/ui/run-approvals/{own}/approve", headers=_edit_headers(csrf))
    assert page.status_code == 403
    assert "operator_required" in page.text
    assert approve.status_code == 403
    assert _stored(own).approved_at is None


def test_approve_without_a_fresh_sign_in_stores_nothing(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    own, _other = two_tenants
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, fresh_sign_in=False) as (client, csrf):
        answer = client.post(f"/ui/run-approvals/{own}/approve", headers=_edit_headers(csrf))
    assert answer.status_code == 200, answer.text
    assert "data-run-approval-error" in answer.text
    assert "data-run-approval-sign-in" in answer.text
    assert _stored(own).approved_at is None


def test_approve_with_a_fresh_sign_in_is_stored(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    own, _other = two_tenants
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, sub=_OP_ADMIN) as (client, csrf):
        answer = client.post(f"/ui/run-approvals/{own}/approve", headers=_edit_headers(csrf))
    assert answer.status_code == 200, answer.text
    assert 'data-run-approval-done="approved"' in answer.text, answer.text
    assert _stored(own).approved_by_sub == _OP_ADMIN
    assert _audit_op_ids().count("run_approval.approve") == 1


def test_revoke_turns_down_a_pending_list(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    own, _other = two_tenants
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, sub=_OP_ADMIN) as (client, csrf):
        answer = client.post(
            f"/ui/run-approvals/{own}/revoke",
            headers=_edit_headers(csrf),
            data={"reason": "not this week"},
        )
    assert answer.status_code == 200, answer.text
    assert 'data-run-approval-done="revoked"' in answer.text, answer.text
    row = _stored(own)
    assert row.revoked_by_sub == _OP_ADMIN
    assert row.revoked_reason == "not this week"


def test_a_machine_login_may_not_approve(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    own, _other = two_tenants
    with _signed_in(monkeypatch, TenantRole.OPERATOR, sub=_OP_OPERATOR, principal_kind="agent") as (
        client,
        csrf,
    ):
        answer = client.post(f"/ui/run-approvals/{own}/approve", headers=_edit_headers(csrf))
    assert answer.status_code == 403
    assert "human_principal_required" in answer.text
    assert _stored(own).approved_at is None


def test_a_form_without_the_csrf_token_is_refused(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    own, _other = two_tenants
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, sub=_OP_ADMIN) as (client, _csrf):
        answer = client.post(f"/ui/run-approvals/{own}/approve", headers={"HX-Request": "true"})
    assert answer.status_code == 403
    assert "csrf_token_invalid" in answer.text
    assert _stored(own).approved_at is None


def test_pages_have_no_inline_script(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    own, _other = two_tenants
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, sub=_OP_ADMIN) as (client, _csrf):
        detail = client.get(f"/ui/run-approvals/{own}")
    content = detail.text.split("data-run-approval-page", 1)[1].split("</main>")[0]
    assert "<script" not in content
    assert not re.search(r"\son[a-z]+=", content)
    assert 'hx-post="/ui/run-approvals/' in content
