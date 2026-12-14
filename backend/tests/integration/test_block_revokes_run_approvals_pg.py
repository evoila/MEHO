# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""PostgreSQL test: a block revokes the live run approvals of the person who approved.

The SQLite tests are in ``tests/test_run_approvals.py``. Here the same
step runs on PostgreSQL, where the times carry a time zone and the update
gives back the ids it changed:

* a block in one tenant revokes the live run approval of the person there,
  with one audit row;
* an expired one, one in another tenant and one of another person stay.

Without Docker the ``async_pg_url`` fixture skips the test; CI runs it.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import block_principal, reset_block_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, PrincipalBlock, RunApproval

# The two tenants the ``pg_engine`` fixture seeds.
_TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
_TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")
_APPROVER = "pg-approver"


def _row(
    tenant_id: uuid.UUID, work_ref: str, *, approver: str = _APPROVER, expired: bool = False
) -> RunApproval:
    now = datetime.now(UTC)
    return RunApproval(
        tenant_id=tenant_id,
        principal_sub="svc-pg",
        work_ref=work_ref,
        entries=[{"connector_id": "vmware-rest-9.0", "op_id": "POST:/vcenter/vm"}],
        reason="build",
        requested_at=now - timedelta(hours=2),
        expires_at=now - timedelta(hours=1) if expired else now + timedelta(hours=1),
        approved_at=now - timedelta(hours=2),
        approved_by_sub=approver,
    )


@pytest.fixture
async def _rows(pg_engine: None) -> AsyncIterator[dict[str, uuid.UUID]]:
    rows = {
        "live": _row(_TENANT_A, "run-live"),
        "expired": _row(_TENANT_A, "run-expired", expired=True),
        "other_tenant": _row(_TENANT_B, "run-other-tenant"),
        "other_person": _row(_TENANT_A, "run-other-person", approver="pg-other"),
    }
    async with get_sessionmaker()() as session, session.begin():
        session.add_all(rows.values())
    reset_block_cache()
    yield {name: row.id for name, row in rows.items()}
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(delete(PrincipalBlock).where(PrincipalBlock.sub == _APPROVER))
    reset_block_cache()


async def test_a_block_revokes_only_the_live_run_approval_in_its_tenant(
    _rows: dict[str, uuid.UUID],
) -> None:
    admin = Operator(
        sub="pg-admin",
        name=None,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
    )

    _, ended = await block_principal(admin, _APPROVER, "left the team")

    assert ended == 1
    async with get_sessionmaker()() as session:
        query = select(RunApproval).where(RunApproval.principal_sub == "svc-pg")
        stored = {row.id: row for row in (await session.scalars(query)).all()}
        audit = [
            row
            for row in (await session.scalars(select(AuditLog))).all()
            if row.payload.get("op_id") == "run_approval.revoke"
        ]
    assert stored[_rows["live"]].revoked_at is not None
    assert stored[_rows["live"]].revoked_by_sub == "pg-admin"
    for name in ("expired", "other_tenant", "other_person"):
        assert stored[_rows[name]].revoked_at is None, name
    (row,) = audit
    assert row.tenant_id == _TENANT_A
    assert row.payload["run_approval_id"] == str(_rows["live"])
