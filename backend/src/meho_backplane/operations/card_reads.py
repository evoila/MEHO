# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The reads of the import card, made once for all operations, not once per operation.

The import card of a tenant's policy file
(:mod:`meho_backplane.policy.agent_rules_plan`) asks the policy gate about
every operation the tenant can see, for three roles and two files. The gate
reads the database for each call: the operator overrides, the stored row of
each step of a multi-step operation, the standing grants and the read scope
of a service login. With 10,000 operations that was more than 100,000 reads,
and the backplane stopped answering its health check.

While :func:`card_reads` is open, those reads answer from what it loaded once:

* every override the tenant can see (the install's and its own), by operation;
* the operations the tenant can use: the rows the card asks about;
* each other answer, kept the first time it is read (:func:`remembered`).

A request that decides many single calls without the card's loads opens
:func:`one_request`: only the answers of :func:`remembered` are kept, for
example the stored policy files and the level in force of each operation
(:mod:`~meho_backplane.operations.decide_call`). Nothing is kept after the
block, so the next request reads a changed policy or level.

The gate itself does not change: it asks the same questions and gets the
same answers. Only the place the answers come from changes. Where the
loaded data cannot answer exactly (another tenant, a key with two rows),
the read goes to the database as before. A loaded row or override of
another tenant is never kept: its operation is read from the database too.
Nothing is written while it is
open, so nothing loaded goes stale.

Only the card and the askers that decide many operations open them. Every
other call reads the database as before.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable, Hashable, Iterable, Iterator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import EndpointDescriptor, OperationPolicyOverride

__all__ = [
    "NOT_LOADED",
    "card_overrides",
    "card_reads",
    "card_reads_open",
    "card_usable_row",
    "one_request",
    "remembered",
]

#: The answer of :func:`card_usable_row` when the loaded data cannot answer.
NOT_LOADED: Final[Any] = object()

_Key = tuple[str, str, str, str]


@dataclass
class _Reads:
    tenant_id: uuid.UUID
    overrides: dict[_Key, list[OperationPolicyOverride]]
    usable: dict[_Key, EndpointDescriptor]
    #: Keys with more than one row: the database answers them, as before.
    ask_database: set[_Key]


_CURRENT: ContextVar[_Reads | None] = ContextVar("card_reads", default=None)
#: The answers of :func:`remembered` in the open request, or ``None``.
_KEPT: ContextVar[dict[Hashable, Any] | None] = ContextVar("card_reads_kept", default=None)


def _key(row: EndpointDescriptor | OperationPolicyOverride) -> _Key:
    return (row.product, row.version, row.impl_id, row.op_id)


def _seen_by(row: EndpointDescriptor | OperationPolicyOverride, tenant_id: uuid.UUID) -> bool:
    """True when *row* is the install's or *tenant_id*'s own."""
    return row.tenant_id is None or row.tenant_id == tenant_id


@asynccontextmanager
async def card_reads(
    session: AsyncSession, tenant_id: uuid.UUID, usable: Iterable[EndpointDescriptor]
) -> AsyncIterator[None]:
    """Answer the gate's reads for *tenant_id* from one load while the block runs.

    *usable* is every row the tenant can use, found the way a call finds
    its row (:func:`~meho_backplane.operations._lookup.usable_row`). One
    read loads the overrides. A row of another tenant is not kept: the
    database answers for its operation.
    """
    rows = list(usable)
    counts = Counter(_key(row) for row in rows)
    for row in rows:
        if not _seen_by(row, tenant_id):
            counts[_key(row)] += 1
    overrides = (
        await session.execute(
            select(OperationPolicyOverride).where(
                or_(
                    OperationPolicyOverride.tenant_id.is_(None),
                    OperationPolicyOverride.tenant_id == tenant_id,
                )
            )
        )
    ).scalars()
    by_op: dict[_Key, list[OperationPolicyOverride]] = {}
    for override in overrides:
        if _seen_by(override, tenant_id):
            by_op.setdefault(_key(override), []).append(override)
    reads = _Reads(
        tenant_id=tenant_id,
        overrides=by_op,
        usable={_key(row): row for row in rows if counts[_key(row)] == 1},
        ask_database={key for key, count in counts.items() if count > 1},
    )
    token = _CURRENT.set(reads)
    try:
        with one_request():
            yield
    finally:
        _CURRENT.reset(token)


@contextmanager
def one_request() -> Iterator[None]:
    """Keep the answers of :func:`remembered` while the block runs, for one request.

    Open it around a request that decides many operations and writes
    nothing. Inside an open request the answers stay the ones kept there.
    """
    if _KEPT.get() is not None:
        yield
        return
    token = _KEPT.set({})
    try:
        yield
    finally:
        _KEPT.reset(token)


def card_reads_open() -> bool:
    """True while :func:`card_reads` is open."""
    return _CURRENT.get() is not None


def _for(tenant_id: Any) -> _Reads | None:
    reads = _CURRENT.get()
    if reads is None or tenant_id != reads.tenant_id:
        return None
    return reads


def card_overrides(tenant_id: Any) -> dict[_Key, list[OperationPolicyOverride]] | None:
    """Every override *tenant_id* can see by operation, or ``None`` when not loaded for it.

    The key is ``(product, version, impl_id, op_id)``. The lists are shared
    with the card: a caller reads them and never changes them.
    """
    reads = _for(tenant_id)
    return None if reads is None else reads.overrides


def card_usable_row(tenant_id: Any, product: str, version: str, impl_id: str, op_id: str) -> Any:
    """The row of the operation that *tenant_id* can use, ``None``, or :data:`NOT_LOADED`.

    The rows are shared with the card: a caller reads them and never
    changes them.
    """
    reads = _for(tenant_id)
    key = (product, version, impl_id, op_id)
    if reads is None or key in reads.ask_database:
        return NOT_LOADED
    return reads.usable.get(key)


async def remembered(key: Hashable, load: Callable[[], Awaitable[Any]]) -> Any:
    """The answer of *load*, read once while :func:`one_request` or :func:`card_reads` is open.

    *key* names the read with all its inputs, the tenant too. With neither
    open, *load* runs every time.
    """
    kept = _KEPT.get()
    if kept is None:
        return await load()
    if key not in kept:
        kept[key] = await load()
    return kept[key]
