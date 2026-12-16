# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A grant for the agents of a test that is about something else.

An agent login with no matching grant is refused, and so is the agent of a
hosted agent run. A test whose subject is not the grant gives its agents
the set a person picks as "read everything": one row for every operation
on every target, with the verdict ``auto-execute``. With it a ``safe`` call
runs at once, and every other level waits for a person.

The tests of the grant rule itself are in ``test_agent_grant_required.py``.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission

__all__ = ["give_read_everything"]


async def give_read_everything(
    tenant_id: uuid.UUID, *principal_subs: str, created_by_sub: str = "test-admin"
) -> None:
    """Store the "read everything" grant for each of *principal_subs* in *tenant_id*.

    A grant is keyed on the agent's client identity (``agent:<name>``) or on
    the ``sub`` of its token. An agent that already has the row keeps it.
    *created_by_sub* is the person who gave the grant.
    """
    async with get_sessionmaker()() as session:
        for principal_sub in principal_subs:
            found = await session.scalar(
                select(AgentPermission.id).where(
                    AgentPermission.tenant_id == tenant_id,
                    AgentPermission.principal_sub == principal_sub,
                    AgentPermission.op_pattern == "*",
                    AgentPermission.target_scope == "*",
                )
            )
            if found is None:
                session.add(
                    AgentPermission(
                        tenant_id=tenant_id,
                        principal_sub=principal_sub,
                        op_pattern="*",
                        target_scope="*",
                        verdict="auto-execute",
                        created_by_sub=created_by_sub,
                    )
                )
        await session.commit()
