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
from meho_backplane.auth.sign_in_use import SignInUse, earlier_sign_in_uses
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
    assert "No target" in content
    assert ">any<" not in content


def test_console_approve_is_seen_by_earlier_sign_in_uses_and_refused_is_ignored(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    """A committed console approve consumes the sign-in; a refused attempt does not."""
    own, _other = two_tenants
    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, sub=_OP_ADMIN) as (client, csrf):
        ok = client.post(f"/ui/run-approvals/{own}/approve", headers=_edit_headers(csrf))
    assert ok.status_code == 200, ok.text
    assert 'data-run-approval-done="approved"' in ok.text

    async def _check_committed() -> tuple[list[SignInUse], str, int]:
        async with get_sessionmaker()() as session:
            rows = (await session.scalars(select(AuditLog))).all()
            approve_rows = [
                r
                for r in rows
                if r.path == f"/ui/run-approvals/{own}/approve"
                and isinstance(r.payload, dict)
                and r.payload.get("op_id") == "run_approval.approve"
            ]
            assert len(approve_rows) == 1
            auth = approve_rows[0].payload["approval_auth"]
            uses = await earlier_sign_in_uses(
                session,
                sub=_OP_ADMIN,
                sign_in_key=auth["sign_in_key"],
                auth_time=auth["auth_time"],
            )
            return uses, auth["sign_in_key"], auth["auth_time"]

    uses, _committed_key, _auth_time = asyncio.run(_check_committed())
    assert uses == [SignInUse("approval")]


def test_refused_console_approve_does_not_consume_sign_in(
    monkeypatch: pytest.MonkeyPatch, two_tenants: tuple[uuid.UUID, uuid.UUID]
) -> None:
    """A refused console approve (HTTP 200) must never poison the sign-in use ledger."""
    own, _other = two_tenants

    # Mark the run approval revoked first so the console approve is refused with HTTP 200.
    async def _revoke_first() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(RunApproval, own)
            assert row is not None
            row.revoked_at = datetime.now(UTC)
            row.revoked_by_sub = _OP_ADMIN

    asyncio.run(_revoke_first())

    with _signed_in(monkeypatch, TenantRole.TENANT_ADMIN, sub=_OP_ADMIN) as (client, csrf):
        refused = client.post(f"/ui/run-approvals/{own}/approve", headers=_edit_headers(csrf))
    assert refused.status_code == 200, refused.text
    assert "data-run-approval-error" in refused.text

    async def _check_refused_rows() -> None:
        async with get_sessionmaker()() as session:
            rows = (await session.scalars(select(AuditLog))).all()
            refused_rows = [
                r
                for r in rows
                if r.path == f"/ui/run-approvals/{own}/approve"
                and isinstance(r.payload, dict)
                and r.payload.get("outcome") == "refused"
            ]
            assert len(refused_rows) == 1
            assert "approval_auth" not in refused_rows[0].payload
            # Even if an older refused row carried a sign_in_key, earlier_sign_in_uses ignores it.
            refused_rows[0].payload = {
                **refused_rows[0].payload,
                "approval_auth": {"sign_in_key": "refused-key-123"},
            }
            await session.flush()
            uses = await earlier_sign_in_uses(
                session,
                sub=_OP_ADMIN,
                sign_in_key="refused-key-123",
                auth_time=int(datetime.now(UTC).timestamp()),
            )
            assert uses == []

    asyncio.run(_check_refused_rows())


def test_list_paginates_past_200_run_approvals_with_status_filter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """201 matching approvals expose Next/Previous links without dropping row 201."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, safety_level="caution", enabled=True)
    now = datetime.now(UTC)

    async def _seed_many() -> None:
        async with get_sessionmaker()() as session, session.begin():
            for idx in range(201):
                session.add(
                    RunApproval(
                        tenant_id=_TENANT_A,
                        principal_sub=_SERVICE,
                        work_ref=f"run-page-{idx:03d}",
                        entries=[{"connector_id": _CONNECTOR_ID, "op_id": _OP_ID}],
                        reason="batch run",
                        requested_at=now - timedelta(seconds=idx),
                        expires_at=now + timedelta(hours=1),
                    )
                )
            session.add(
                RunApproval(
                    tenant_id=_TENANT_A,
                    principal_sub=_SERVICE,
                    work_ref="run-revoked-other",
                    entries=[{"connector_id": _CONNECTOR_ID, "op_id": _OP_ID}],
                    reason="revoked",
                    requested_at=now + timedelta(seconds=5),
                    expires_at=now + timedelta(hours=1),
                    revoked_at=now,
                    revoked_by_sub=_OP_ADMIN,
                )
            )

    asyncio.run(_seed_many())

    with _signed_in(monkeypatch, TenantRole.OPERATOR, sub=_OP_OPERATOR) as (client, _csrf):
        page1 = client.get("/ui/run-approvals?status=pending")
        page2 = client.get("/ui/run-approvals?status=pending&offset=200")

    assert page1.status_code == 200, page1.text
    assert page1.text.count("data-run-approval-row=") == 200
    assert "run-revoked-other" not in page1.text
    assert "data-run-approvals-next" in page1.text
    assert "status=pending&amp;offset=200" in page1.text
    assert "data-run-approvals-prev" not in page1.text

    assert page2.status_code == 200, page2.text
    assert page2.text.count("data-run-approval-row=") == 1
    assert "run-page-200" in page2.text
    assert "data-run-approvals-prev" in page2.text
    assert "status=pending&amp;offset=0" in page2.text
    assert "data-run-approvals-next" not in page2.text
