# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Store the row of a step, with the facts that make it a declared read or not.

Whether a step of a multi-step operation is a declared read is read from
the row the call would use
(:func:`~meho_backplane.operations.declared_effects.is_declared_read`). A
test that needs a step to be a read, a change, or neither stores that row
here. When the row is stored already, only its three facts change.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations._lookup import parse_connector_id

__all__ = ["store_step_row"]


async def store_step_row(
    connector_id: str,
    op_id: str,
    effect: str | None,
    *,
    changes_rights: bool | None = False,
    credential: str | None = "none",
    source_kind: str = "typed",
    tenant_id: uuid.UUID | None = None,
    op_class: str | None = None,
) -> None:
    """Store the row of *op_id* on *connector_id*, built in, or *tenant_id*'s own."""
    product, version, impl_id = parse_connector_id(connector_id)
    async with get_sessionmaker()() as session, session.begin():
        row = await session.scalar(
            select(EndpointDescriptor).where(
                EndpointDescriptor.product == product,
                EndpointDescriptor.version == version,
                EndpointDescriptor.impl_id == impl_id,
                EndpointDescriptor.op_id == op_id,
                EndpointDescriptor.tenant_id.is_(None)
                if tenant_id is None
                else EndpointDescriptor.tenant_id == tenant_id,
            )
        )
        if row is None:
            row = EndpointDescriptor(
                tenant_id=tenant_id,
                product=product,
                version=version,
                impl_id=impl_id,
                op_id=op_id,
                source_kind=source_kind,
                method="GET" if source_kind == "ingested" else None,
                path=f"/{op_id}" if source_kind == "ingested" else None,
                safety_level="safe",
                requires_approval=False,
                parameter_schema={},
            )
            session.add(row)
        row.effect = effect
        row.changes_rights = changes_rights
        row.credential = credential if row.source_kind != "ingested" else None
        row.op_class = op_class
