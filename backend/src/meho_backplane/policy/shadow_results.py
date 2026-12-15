# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Read and clean up the stored results of the old policy evaluator's shadow runs.

The old evaluator is gone, and MEHO writes no new result. The rows that an
earlier release wrote to ``policy_shadow_counts`` and
``policy_shadow_differences`` stay readable until they are 30 days old.

:func:`read_results` is the read path of ``GET /api/v1/audit/policy-shadow``.
:func:`delete_older_than` removes rows older than :data:`KEEP_DAYS`; the
flight-recorder clean-up loop calls it once per tick.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, delete, func, or_, select, tuple_

from meho_backplane.audit_query.cursor import CursorPosition
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.policy.shadow_models import PolicyShadowCount, PolicyShadowDifference

__all__ = [
    "DELETE_MAX_ROWS",
    "KEEP_DAYS",
    "ShadowCounts",
    "ShadowResults",
    "delete_older_than",
    "hour_of",
    "read_results",
]

#: Rows older than this many days are removed by :func:`delete_older_than`.
KEEP_DAYS = 30

#: The most rows of each table that one :func:`delete_older_than` removes.
DELETE_MAX_ROWS = 10_000


@dataclass(frozen=True)
class ShadowCounts:
    """The three counts of one kind."""

    compared: int = 0
    differed: int = 0
    failed: int = 0


@dataclass(frozen=True)
class ShadowResults:
    """The counts and one page of the differences of a time range, newest first.

    ``next_page`` is where the next page starts, or ``None`` on the last page.
    """

    since: datetime
    until: datetime
    counts: dict[str, ShadowCounts]
    differences: list[PolicyShadowDifference]
    next_page: CursorPosition | None


def hour_of(moment: datetime) -> datetime:
    """The start of the hour of *moment*, in UTC."""
    return moment.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


async def read_results(
    *,
    tenant_id: uuid.UUID,
    since: datetime,
    until: datetime,
    owner_sub: str | None,
    limit: int,
    after: CursorPosition | None = None,
) -> ShadowResults:
    """The counts and one page of up to *limit* differences, of whole hours from *since* to *until*.

    *since* is moved back and *until* forward to the start of an hour, so
    the counts and the differences cover the same range. The counts are
    for the whole range. The differences are ordered by ``occurred_at``,
    then ``id``, newest first; *after* is the ``next_page`` of the page
    before. *owner_sub* limits the read to the rows of one login, as
    :func:`~meho_backplane.audit_query.own_rows_sub` says.
    """
    start = hour_of(since)
    end = hour_of(until)
    if end < until:
        end += timedelta(hours=1)
    counts_query = (
        select(
            PolicyShadowCount.kind,
            func.sum(PolicyShadowCount.compared),
            func.sum(PolicyShadowCount.differed),
            func.sum(PolicyShadowCount.failed),
        )
        .where(PolicyShadowCount.tenant_id == tenant_id)
        .where(PolicyShadowCount.hour >= start, PolicyShadowCount.hour < end)
        .group_by(PolicyShadowCount.kind)
    )
    rows_query = (
        select(PolicyShadowDifference)
        .where(PolicyShadowDifference.tenant_id == tenant_id)
        .where(PolicyShadowDifference.occurred_at >= start)
        .where(PolicyShadowDifference.occurred_at < end)
        .order_by(PolicyShadowDifference.occurred_at.desc(), PolicyShadowDifference.id.desc())
        .limit(limit + 1)
    )
    if after is not None:
        rows_query = rows_query.where(
            or_(
                PolicyShadowDifference.occurred_at < after.ts,
                and_(
                    PolicyShadowDifference.occurred_at == after.ts,
                    PolicyShadowDifference.id < after.id,
                ),
            )
        )
    if owner_sub is not None:
        counts_query = counts_query.where(PolicyShadowCount.caller_sub == owner_sub)
        rows_query = rows_query.where(PolicyShadowDifference.caller_sub == owner_sub)
    async with get_sessionmaker()() as session:
        counts = {
            kind: ShadowCounts(int(compared or 0), int(differed or 0), int(failed or 0))
            for kind, compared, differed, failed in (await session.execute(counts_query)).all()
        }
        differences = list((await session.scalars(rows_query)).all())
    next_page = None
    if len(differences) > limit:
        differences = differences[:limit]
        last = differences[-1]
        next_page = CursorPosition(ts=last.occurred_at, id=last.id)
    return ShadowResults(
        since=start, until=end, counts=counts, differences=differences, next_page=next_page
    )


async def delete_older_than(now: datetime) -> int:
    """Remove rows older than :data:`KEEP_DAYS` before *now*; return how many went.

    At most :data:`DELETE_MAX_ROWS` rows of each table go per call; the
    next call removes the rest.
    """
    cutoff = now - timedelta(days=KEEP_DAYS)
    old_differences = (
        select(PolicyShadowDifference.id)
        .where(PolicyShadowDifference.occurred_at < cutoff)
        .limit(DELETE_MAX_ROWS)
    )
    count_key = (
        PolicyShadowCount.tenant_id,
        PolicyShadowCount.hour,
        PolicyShadowCount.kind,
        PolicyShadowCount.caller_sub,
    )
    old_counts = select(*count_key).where(PolicyShadowCount.hour < cutoff).limit(DELETE_MAX_ROWS)
    async with get_sessionmaker()() as session:
        dropped = await session.execute(
            delete(PolicyShadowDifference).where(
                PolicyShadowDifference.id.in_(old_differences.scalar_subquery())
            )
        )
        dropped_counts = await session.execute(
            delete(PolicyShadowCount).where(tuple_(*count_key).in_(old_counts))
        )
        await session.commit()
    return int(dropped.rowcount or 0) + int(dropped_counts.rowcount or 0)  # type: ignore[attr-defined]
