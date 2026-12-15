# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Convert the rows of the old policy model at every start.

Migration ``0206`` makes these changes when the upgrade runs its database
step. With your own PostgreSQL, or with a rolling update, a 0.49 server
can serve after that step and store such a row. MEHO makes the same changes
at every start, ahead of the first request. An edit that a 0.49 pod stores
after a pod with this change has started is converted at the next start of
a release with this change.

* A per-operation edit with "approval on" becomes the risk level
  ``destructive``, and its flag is cleared. "Approval off" only clears the
  flag; the risk level stays. MEHO 0.50 stores no flag
  (:func:`~meho_backplane.operations.op_policy.apply_policy_edit`), so a row
  with a flag comes from an older release.
* A live sandbox delete grant ends. MEHO 0.50 makes no delete grant and
  reads none.

Standing grants and run approvals are not changed here: a row of 0.49 and
a row of 0.50 look the same in those tables. At each call MEHO checks them
by the rules of 0.50.

It is safe to run twice: a second run finds nothing to change. On
PostgreSQL, the pods that start at the same moment take one lock in turn,
so they end in the same state. Then the step takes the lock that a policy
edit of the same operation takes
(:func:`~meho_backplane.operations.op_policy._lock_operation`), for each
operation it converts. So an edit on a serving pod and the step take turns,
and each one reads what the other stored. An update changes only a row
that holds its flag when the update runs: the step never writes over an
edit that a pod of 0.50 or later has just stored. The updates take the
ids in batches of :data:`_BATCH`, in the same transaction. The step holds
one lock per operation it converts, in the database's shared lock table
(``max_locks_per_transaction``). The step waits at most
:data:`_LOCK_WAIT` for a lock. A failure, also a wait that runs out, stops
the start (:class:`OldPolicyRowsError`): MEHO serves only after the edits
of an older release are converted.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Final

import structlog
from sqlalchemy import Update, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import OperationPolicyOverride, SandboxDeleteGrant
from meho_backplane.operations.op_policy import OpKey, _lock_operation

__all__ = ["OldPolicyRowsError", "convert_old_policy_rows"]

# The same user and reason as migration 0206 writes.
_ENDED_BY: Final = "system:policy-0.50"
_ENDED_REASON: Final = "policy model of release 0.50: make it again"
# The key of pg_advisory_xact_lock; it collides with no other key of MEHO.
_LOCK_KEY: Final[int] = 0x4D45_484F_504F_4C30  # "MEHOPOL0"
# How long the step waits for a lock (PostgreSQL lock_timeout).
_LOCK_WAIT: Final = "60s"
# The most row ids in one update. The PostgreSQL driver takes at most 32,767
# parameters in one statement.
_BATCH: Final = 10_000


class OldPolicyRowsError(RuntimeError):
    """The start step could not convert the rows of the old policy model."""


async def convert_old_policy_rows() -> None:
    """Convert the old per-operation edits and end the live delete grants.

    All three changes commit together, or none does. Raises
    :class:`OldPolicyRowsError` when the database refuses them, or when a
    lock is not free within :data:`_LOCK_WAIT`.
    """
    try:
        async with get_sessionmaker()() as session, session.begin():
            conn = await session.connection()
            if conn.dialect.name == "postgresql":
                await session.execute(
                    text("SELECT set_config('lock_timeout', :wait, true)"), {"wait": _LOCK_WAIT}
                )
                await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_KEY})
            ids = await _lock_flagged_edits(session)
            flag = OperationPolicyOverride.requires_approval
            counts = [0, 0]
            for start in range(0, len(ids), _BATCH):
                mine = OperationPolicyOverride.id.in_(ids[start : start + _BATCH])
                counts[0] += await _changed(
                    session,
                    update(OperationPolicyOverride)
                    .where(mine, flag.is_(True))
                    .values(safety_level="destructive", requires_approval=None),
                    OperationPolicyOverride.id,
                )
                counts[1] += await _changed(
                    session,
                    update(OperationPolicyOverride)
                    .where(mine, flag.is_(False))
                    .values(requires_approval=None),
                    OperationPolicyOverride.id,
                )
            ended = await _changed(
                session,
                update(SandboxDeleteGrant)
                .where(SandboxDeleteGrant.revoked_at.is_(None))
                .values(
                    revoked_at=datetime.now(UTC),
                    revoked_by_sub=_ENDED_BY,
                    revoked_reason=_ENDED_REASON,
                ),
                SandboxDeleteGrant.id,
            )
            counts.append(ended)
    except Exception as exc:
        raise OldPolicyRowsError(
            "MEHO stops its start: it could not convert the per-operation edits "
            "and end the delete grants of an older release. Check the database, "
            "also for a session that holds a lock, then start MEHO once more. If the "
            "database answers 'out of shared memory', raise max_locks_per_transaction "
            "and start MEHO once more."
        ) from exc
    if any(counts):
        structlog.get_logger().info(
            "old_policy_rows_converted",
            edits_raised=counts[0],
            edits_flag_cleared=counts[1],
            delete_grants_ended=counts[2],
        )


async def _lock_flagged_edits(session: AsyncSession) -> list[uuid.UUID]:
    """Take the edit lock of each operation with a flagged edit; return the ids of those edits.

    The locks are taken in a fixed order. An edit holds the lock of one
    operation only, so the two never wait for each other in a circle.
    """
    rows = (
        await session.execute(
            select(
                OperationPolicyOverride.id,
                OperationPolicyOverride.product,
                OperationPolicyOverride.version,
                OperationPolicyOverride.impl_id,
                OperationPolicyOverride.op_id,
            ).where(OperationPolicyOverride.requires_approval.is_not(None))
        )
    ).all()
    keys = {OpKey(r.product, r.version, r.impl_id, r.op_id) for r in rows}
    for key in sorted(keys, key=lambda k: (k.product, k.version, k.impl_id, k.op_id)):
        await _lock_operation(session, key)
    return [r.id for r in rows]


async def _changed(
    session: AsyncSession, statement: Update, column: InstrumentedAttribute[uuid.UUID]
) -> int:
    """Run one update and return how many rows it changed."""
    result = await session.execute(
        statement.returning(column).execution_options(synchronize_session=False)
    )
    return len(result.all())
