# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Convert the rows of the old policy model at every start.

Migration ``0206`` makes these changes when the upgrade runs its database
step. With your own PostgreSQL, or with a rolling update, a 0.49 server
keeps serving after that step, so 0.49 can store such a row after it. MEHO
makes the same changes at every start, ahead of the first request. An edit
that a 0.49 pod stores after the first 0.50 pod has started gets its raise
at the next start of a 0.50 pod.

* A per-operation edit with "approval on" becomes the risk level
  ``destructive``, and its flag is cleared. "Approval off" only clears the
  flag; the risk level stays. MEHO 0.50 stores no flag
  (:func:`~meho_backplane.operations.op_policy.apply_policy_edit`), so a row
  with a flag comes from an older release.
* A live sandbox delete grant ends. MEHO 0.50 makes no delete grant and
  reads none.

Standing grants and run approvals are not changed here: a row of 0.49 and
a row of 0.50 look the same in those tables.

It is safe to run twice: a second run finds nothing to change. On
PostgreSQL, the pods that start at the same moment take one lock in turn,
so they end in the same state. A failure stops the start
(:class:`OldPolicyRowsError`): MEHO does not serve while an old edit can
let a call run with no person.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Final, cast

import structlog
from sqlalchemy import CursorResult, Update, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import OperationPolicyOverride, SandboxDeleteGrant

__all__ = ["OldPolicyRowsError", "convert_old_policy_rows"]

# The same user and reason as migration 0206 writes.
_ENDED_BY: Final = "system:policy-0.50"
_ENDED_REASON: Final = "policy model of release 0.50: make it again"
# The key of pg_advisory_xact_lock; it collides with no other key of MEHO.
_LOCK_KEY: Final[int] = 0x4D45_484F_504F_4C30  # "MEHOPOL0"


class OldPolicyRowsError(RuntimeError):
    """The start step could not convert the rows of the old policy model."""


async def convert_old_policy_rows() -> None:
    """Convert the old per-operation edits and end the live delete grants.

    All three changes commit together, or none does. Raises
    :class:`OldPolicyRowsError` when the database refuses them.
    """
    try:
        async with get_sessionmaker()() as session, session.begin():
            conn = await session.connection()
            if conn.dialect.name == "postgresql":
                await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_KEY})
            flag = OperationPolicyOverride.requires_approval
            counts = [
                await _changed(session, statement)
                for statement in (
                    update(OperationPolicyOverride)
                    .where(flag.is_(True))
                    .values(safety_level="destructive", requires_approval=None),
                    update(OperationPolicyOverride)
                    .where(flag.is_(False))
                    .values(requires_approval=None),
                    update(SandboxDeleteGrant)
                    .where(SandboxDeleteGrant.revoked_at.is_(None))
                    .values(
                        revoked_at=datetime.now(UTC),
                        revoked_by_sub=_ENDED_BY,
                        revoked_reason=_ENDED_REASON,
                    ),
                )
            ]
    except Exception as exc:
        raise OldPolicyRowsError(
            "MEHO stops its start: it could not convert the per-operation edits "
            "and end the delete grants of an older release. Check the database, "
            "then start MEHO once more."
        ) from exc
    if any(counts):
        structlog.get_logger().info(
            "old_policy_rows_converted",
            edits_raised=counts[0],
            edits_flag_cleared=counts[1],
            delete_grants_ended=counts[2],
        )


async def _changed(session: AsyncSession, statement: Update) -> int:
    """Run one update and return how many rows it changed."""
    result = cast(
        "CursorResult[Any]",
        await session.execute(statement.execution_options(synchronize_session=False)),
    )
    return result.rowcount
