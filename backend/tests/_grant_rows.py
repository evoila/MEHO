# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Shared helpers for tests that write or count standing-grant rows."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, SandboxDeleteGrant, ServicePrincipalGrant, Target


def soon(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


async def seed_grant_row(
    *,
    model: type[ServicePrincipalGrant] | type[SandboxDeleteGrant],
    tenant_id: uuid.UUID,
    principal_sub: str,
    op_id: str,
    connector_id: str,
    target_id: uuid.UUID | None = None,
    target_product: str | None = None,
    target_name_pattern: str | None = None,
    expires_at: datetime | None = None,
    revoked_at: datetime | None = None,
) -> uuid.UUID:
    """Write a grant row straight into one of the two grant tables."""
    grant_id = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(
            model(
                id=grant_id,
                tenant_id=tenant_id,
                principal_sub=principal_sub,
                op_id=op_id,
                connector_id=connector_id,
                target_id=target_id,
                target_product=target_product,
                target_name_pattern=target_name_pattern,
                reason="seeded by a test",
                created_by_sub="op-admin",
                expires_at=expires_at,
                revoked_at=revoked_at,
            )
        )
        await session.commit()
    return grant_id


async def seed_grant_on_each_target(
    *,
    tenant_id: uuid.UUID,
    product: str,
    principal_sub: str,
    op_id: str,
    connector_id: str,
    expires_at: datetime | None = None,
    revoked_at: datetime | None = None,
) -> list[uuid.UUID]:
    """One standing grant row for each live target of *product*, each naming its target id."""
    async with get_sessionmaker()() as session:
        target_ids = (
            await session.scalars(
                select(Target.id).where(
                    Target.tenant_id == tenant_id,
                    Target.product == product,
                    Target.deleted_at.is_(None),
                )
            )
        ).all()
    assert target_ids, f"no target of {product!r} to name in the grant"
    return [
        await seed_grant_row(
            model=ServicePrincipalGrant,
            tenant_id=tenant_id,
            principal_sub=principal_sub,
            op_id=op_id,
            connector_id=connector_id,
            target_id=target_id,
            expires_at=expires_at,
            revoked_at=revoked_at,
        )
        for target_id in target_ids
    ]


async def grant_use_rows(grant_id: uuid.UUID | None = None) -> list[AuditLog]:
    """The ``approval.decision`` rows a grant use writes (``decision='auto-approved'``)."""
    async with get_sessionmaker()() as session:
        result = await session.execute(
            select(AuditLog).where(
                AuditLog.method == "APPROVAL", AuditLog.path == "approval.decision"
            )
        )
        rows = result.scalars().all()
    return [
        row
        for row in rows
        if row.payload.get("decision") == "auto-approved"
        and (grant_id is None or row.payload.get("grant_id") == str(grant_id))
    ]


async def rows_in(model: Any) -> int:
    async with get_sessionmaker()() as session:
        return int((await session.execute(select(func.count()).select_from(model))).scalar_one())


async def seed_grant_on_the_target(**fields: Any) -> uuid.UUID:
    """:func:`seed_grant_on_each_target` for a product with one target; gives the grant id."""
    (grant_id,) = await seed_grant_on_each_target(**fields)
    return grant_id
