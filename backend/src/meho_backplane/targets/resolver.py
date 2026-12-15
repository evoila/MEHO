# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Resolver for the universal ``target`` → ``Target`` ORM row lookup.

:func:`resolve_target` is called by every route and CLI verb that accepts
a ``--target`` / ``target`` parameter. The algorithm (from consumer-needs.md
§G3 and the consumer's #110 fix) is:

1. Exact name match for the tenant — ``WHERE tenant_id = ? AND name = ?
   AND deleted_at IS NULL``. If unique, return immediately.
2. Element-equality alias match — ``query = ANY(aliases)`` on PostgreSQL,
   Python-side set-membership on other dialects (SQLite dev/test path).
   The consumer's #110 incident showed that substring matching caused
   ``--target k8s`` to resolve to either ``rke2-meho`` or ``rke2-ops``
   ambiguously; element-equality is the correct semantic.
3. If steps 1 and 2 both return nothing, run a prefix-ILIKE near-miss
   query (up to 5 candidates) and raise :exc:`TargetNotFoundError` with
   the candidates in the ``matches`` field.
4. If step 1 or 2 returns more than one row (defensive — the unique index
   prevents it under normal conditions), raise :exc:`AmbiguousTargetError`.

Every step sees only the targets inside the bound view of the caller
(:mod:`~meho_backplane.targets.caller_view`): the MCP profile that counts
and a hosted agent's connector list. The rows of each step are cut to the
view first, and every answer or error text is built from those rows:

* a hit of step 1 or step 2 outside the view is no hit, so the next step
  runs as for a name that no target has;
* the hits of :exc:`AmbiguousTargetError` and the near-misses of
  :exc:`TargetNotFoundError` name only targets inside the view;
* :func:`resolve_target_by_id` gives ``None`` for a target outside the view.

So a target outside the view gets the answer of a name or id that no
target has, field by field. A read with no bound view raises
:exc:`~meho_backplane.targets.caller_view.NoTargetViewError`.

Every clause filters ``deleted_at IS NULL`` so soft-deleted targets
(G0.14-T4 #1145) are invisible to the resolver. The DELETE handler
stamps ``deleted_at`` and lets the row stay queryable from the
:attr:`AuditLog.target_id` soft-FK, but every dispatch / probe /
list / CLI verb that goes through the resolver sees the row as
"not found" with the live near-misses surfaced exactly as before.

Dialect portability
-------------------

``= ANY(aliases)`` and ``unnest(aliases)`` are PostgreSQL-specific.
On non-PG dialects (SQLite for unit tests) the alias step loads all
tenant targets and filters in Python; the near-miss step falls back to
name-only ILIKE (no ``unnest``). Both paths return identical results;
only the I/O efficiency differs.

Error shape
-----------

Both error classes extend :class:`fastapi.HTTPException` so they
propagate cleanly through FastAPI route handlers. CLI verbs catch them
and render human-readable output.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

import structlog
from fastapi import HTTPException
from sqlalchemy import Select, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import Target as TargetORM
from meho_backplane.targets.caller_view import current_view, rows_in_view, view_hides_rows
from meho_backplane.targets.high_risk import MARK_KEYS, agent_sees_mark
from meho_backplane.targets.schemas import TargetSummary, project_target_to_summary

__all__ = [
    "AmbiguousTargetError",
    "TargetNotFoundError",
    "resolve_target",
    "resolve_target_by_id",
    "target_by_id_stmt",
]

_log = structlog.get_logger(__name__)

#: How many near-miss targets a ``no_target`` answer names at most.
_NEAR_MISS_LIMIT = 5
#: When the view can leave out rows, a near-miss lookup reads candidate rows
#: in pages of this size, until it has 5 rows inside the view or the rows end.
_NEAR_MISS_PAGE_ROWS = 50
#: The most pages a near-miss lookup reads, so a short name never reads every
#: target of a tenant: 10 pages of 50 rows.
_NEAR_MISS_PAGES = 10


class TargetNotFoundError(HTTPException):
    """Raised when no target matches the query within the tenant.

    ``matches`` is a list of :class:`TargetSummary` instances that are
    near-misses (prefix-ILIKE on name; on PG also on aliases). CLI
    verbs render these as suggestions; API routes serialise them via
    ``detail["matches"]``. The optional ``message`` adds a plain-text
    ``detail["message"]``; :func:`resolve_target` never sets it.
    """

    def __init__(
        self,
        query: str,
        matches: list[TargetSummary],
        *,
        message: str | None = None,
    ) -> None:
        detail: dict[str, object] = {
            "error": "no_target",
            "query": query,
            "matches": [_shown_match(m) for m in matches],
        }
        if message is not None:
            detail["message"] = message
        super().__init__(status_code=404, detail=detail)
        self.matches = matches


def _shown_match(match: TargetSummary) -> dict[str, Any]:
    """A near-miss row as an agent may read it: the high risk mark only behind its switch."""
    return match.model_dump(mode="json", exclude=None if agent_sees_mark() else set(MARK_KEYS))


class AmbiguousTargetError(HTTPException):
    """Raised when multiple targets match the query (defensive).

    Under normal operation the ``(tenant_id, name)`` unique index
    prevents exact-name duplicates. This error surfaces if the alias
    step returns more than one row, which the unique index does not
    prevent (two targets can have the same alias). The ``matches``
    field lists all hits so the caller can surface them to the user.
    """

    def __init__(self, query: str, matches: list[TargetSummary]) -> None:
        super().__init__(
            status_code=409,
            detail={
                "error": "ambiguous_target",
                "query": query,
                "matches": [_shown_match(m) for m in matches],
            },
        )


async def _not_found(session: AsyncSession, tenant_id: UUID, query: str) -> TargetNotFoundError:
    """The ``no_target`` error for *query*, with the near-misses inside the view."""
    near = await _near_misses(session, tenant_id, query)
    summaries = [project_target_to_summary(t) for t in near]
    _log.info(
        "target_not_found",
        tenant_id=str(tenant_id),
        query=query,
        near_misses=[s.name for s in summaries],
    )
    return TargetNotFoundError(query, summaries)


async def _pick_one(
    tenant_id: UUID,
    query: str,
    hits: list[TargetORM],
    *,
    event: str,
) -> TargetORM | None:
    """The one row of *hits* inside the view, or ``None`` when none is.

    *hits* is cut to the view first, so a hit outside it counts as no hit.
    More than one hit inside the view is :exc:`AmbiguousTargetError`.
    """
    visible = await rows_in_view(hits)
    if not visible:
        return None
    if len(visible) == 1:
        return visible[0]
    summaries = [project_target_to_summary(t) for t in visible]
    _log.warning(
        event,
        tenant_id=str(tenant_id),
        query=query,
        matches=[s.name for s in summaries],
    )
    raise AmbiguousTargetError(query, summaries)


async def resolve_target(
    session: AsyncSession,
    tenant_id: UUID,
    query: str,
) -> TargetORM:
    """Resolve a name-or-alias query to a :class:`TargetORM` row, tenant-scoped.

    See module docstring for the full algorithm. Returns the matching
    :class:`~meho_backplane.db.models.Target` ORM instance; callers that
    need the Pydantic read shape convert with
    ``Target.model_validate(row, from_attributes=True)``.

    On success the resolved target's ``id`` is bound into structlog's
    contextvars under the key ``target_id`` (G0.3-T4). The
    :class:`~meho_backplane.audit.AuditMiddleware` reads this value at
    audit-write time and writes it to ``audit_log.target_id``. Binding
    happens here — the single canonical exit point — rather than in each
    caller, so no route can accidentally skip the binding.

    Args:
        session: Active async DB session (must be inside an open transaction).
        tenant_id: The tenant scope — only targets belonging to this tenant
            are considered.
        query: The name or alias to resolve.

    Returns:
        The matching :class:`~meho_backplane.db.models.Target` ORM row.

    Raises:
        TargetNotFoundError: No target inside the bound view matches
            *query* in *tenant_id*.
        NoTargetViewError: No view of the targets is bound.
        AmbiguousTargetError: Multiple targets match *query* (alias collision).
    """
    current_view()  # A read with no bound view reads nothing.
    # Step 1: exact name match.
    # Use limit(2) instead of scalar_one_or_none() so data-drift duplicates
    # (unique index violation repaired mid-flight, or a restored backup with
    # a relaxed constraint) raise AmbiguousTargetError (409) rather than
    # leaking MultipleResultsFound as an unhandled 500.
    # ``deleted_at IS NULL`` filter (G0.14-T4 #1145) excludes soft-deleted
    # rows so a re-creation under the same name does not collide with a
    # tombstone, and a stale CLI cache referencing a deleted name resolves
    # to the standard 404 (rather than returning the deleted row).
    stmt = select(TargetORM).where(
        TargetORM.tenant_id == tenant_id,
        TargetORM.name == query,
        TargetORM.deleted_at.is_(None),
    )
    result = await session.execute(stmt.limit(2))
    exact_hits = list(result.scalars().all())
    target = await _pick_one(tenant_id, query, exact_hits, event="ambiguous_exact_name")

    if target is None:
        # Step 2: alias match — dialect-aware.
        alias_hits = await _alias_match(session, tenant_id, query)
        target = await _pick_one(tenant_id, query, alias_hits, event="ambiguous_target")

    if target is None:
        # Step 3: near-miss for 404 detail.
        raise await _not_found(session, tenant_id, query)

    # Single exit point — bind target_id for AuditMiddleware (G0.3-T4) and
    # target_name for the MCP outer-wrapper row's payload (G0.15-T3 #1212).
    # The HTTP audit middleware writes only the typed target_id column; the
    # MCP path additionally drops the canonical name into payload so
    # ``query_audit target=<name>`` matches the MCP envelope row as well as
    # the inner DISPATCH row. Binding here — the single canonical exit
    # point of name-or-alias resolution — keeps the value consistent with
    # the resolved row's identity (aliases collapse to the canonical name).
    structlog.contextvars.bind_contextvars(
        target_id=str(target.id),
        target_name=target.name,
    )
    _log.info("target_resolved", target_id=str(target.id), name=target.name)
    return target


async def resolve_target_by_id(
    session: AsyncSession,
    tenant_id: UUID,
    target_id: UUID,
    *,
    for_update: bool = False,
) -> TargetORM | None:
    """Load a live :class:`TargetORM` row by id, tenant-scoped.

    The approval-queue resume path (G11.7-T1 #1401) stores only the
    target's ``id`` on the :class:`~meho_backplane.db.models.ApprovalRequest`
    row, not the full target object. On approve the REST route must
    re-hydrate the target so a write op whose handler reads
    ``target.host`` / ``target.name`` / ``target.fqdn`` resolves the
    correct connector + target instead of silently dispatching against
    ``target=None``.

    Distinct from :func:`resolve_target` (name-or-alias) — this is the
    id-keyed lookup the resume path needs. The ``deleted_at IS NULL``
    filter mirrors the resolver's soft-delete discipline (G0.14-T4
    #1145): a target soft-deleted between request and approval resolves
    to ``None`` so the caller fails closed (the re-dispatch returns a
    structured ``denied`` result and never executes) rather than
    reviving a tombstoned target or dispatching against ``target=None``.

    Returns ``None`` when no live row matches the id in *tenant_id* (the
    caller decides how to surface the miss); cross-tenant ids are
    invisible by the WHERE clause.

    ``for_update=True`` locks the row until the transaction ends
    (``SELECT ... FOR UPDATE``), so a delete or a change in another
    transaction waits for the caller's change. A delete that commits first
    makes the lookup return ``None``. The locked read also loads the row
    again when the session holds it already, so the caller works on the
    values stored when the lock was taken.

    A target outside the bound view of the caller
    (:mod:`~meho_backplane.targets.caller_view`) is ``None`` too, also
    after the lock: the view is checked on the values the lock loaded.
    """
    current_view()  # A read with no bound view reads nothing.
    result = await session.execute(target_by_id_stmt(tenant_id, target_id, for_update=for_update))
    row = result.scalar_one_or_none()
    if row is None:
        return None
    return row if await rows_in_view([row]) else None


def target_by_id_stmt(
    tenant_id: UUID, target_id: UUID, *, for_update: bool = False
) -> Select[tuple[TargetORM]]:
    """The ``SELECT`` of :func:`resolve_target_by_id`.

    With *for_update* it locks the row (``FOR UPDATE``) and loads it again
    when the session holds it already (``populate_existing``). The
    statement applies no view: only :func:`resolve_target_by_id` runs it.
    """
    stmt = select(TargetORM).where(
        TargetORM.id == target_id,
        TargetORM.tenant_id == tenant_id,
        TargetORM.deleted_at.is_(None),
    )
    if for_update:
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    return stmt


async def _alias_match(
    session: AsyncSession,
    tenant_id: UUID,
    query: str,
) -> list[TargetORM]:
    """Return live targets whose ``aliases`` contain *query* as an exact element.

    ``deleted_at IS NULL`` filter (G0.14-T4 #1145) excludes soft-deleted
    rows so an alias on a retired target does not shadow a live re-creation
    holding the same alias.
    """
    conn = await session.connection()
    if conn.dialect.name == "postgresql":
        stmt = select(TargetORM).where(
            TargetORM.tenant_id == tenant_id,
            TargetORM.deleted_at.is_(None),
            text(":q = ANY(aliases)").bindparams(q=query),
        )
        result = await session.execute(stmt)
        return list(result.scalars().all())
    # Non-PG (SQLite dev/test): load all live tenant targets, filter in Python.
    # Aliases is a list[str] column; element-equality is a Python `in` check.
    stmt = select(TargetORM).where(
        TargetORM.tenant_id == tenant_id,
        TargetORM.deleted_at.is_(None),
    )
    result = await session.execute(stmt)
    return [t for t in result.scalars().all() if query in t.aliases]


async def _near_misses(
    session: AsyncSession,
    tenant_id: UUID,
    query: str,
) -> list[TargetORM]:
    """Return up to 5 live near-miss targets inside the view, for the 404 ``matches`` field.

    ``deleted_at IS NULL`` filter (G0.14-T4 #1145) keeps near-miss
    suggestions to live targets only so an operator typo-correcting
    against a recent deletion is not pointed at the tombstone.

    When the view can leave out rows, the candidates are read in pages of
    :data:`_NEAR_MISS_PAGE_ROWS`, by name, and checked one by one against
    the view, until 5 are inside it, the rows end, or
    :data:`_NEAR_MISS_PAGES` pages are read. So a target outside the view
    never takes the place of one inside it.
    """
    conn = await session.connection()
    prefix = f"{query}%"
    if conn.dialect.name == "postgresql":
        stmt = select(TargetORM).where(
            TargetORM.tenant_id == tenant_id,
            TargetORM.deleted_at.is_(None),
            or_(
                TargetORM.name.ilike(prefix),
                text("EXISTS (SELECT 1 FROM unnest(aliases) AS a WHERE a ILIKE :p)").bindparams(
                    p=prefix
                ),
            ),
        )
    else:
        # SQLite: name ILIKE only (no unnest).
        stmt = select(TargetORM).where(
            TargetORM.tenant_id == tenant_id,
            TargetORM.deleted_at.is_(None),
            TargetORM.name.ilike(prefix),
        )
    if not view_hides_rows():
        return list((await session.execute(stmt.limit(_NEAR_MISS_LIMIT))).scalars().all())
    stmt = stmt.order_by(TargetORM.name, TargetORM.id).limit(_NEAR_MISS_PAGE_ROWS)
    kept: list[TargetORM] = []
    for page in range(_NEAR_MISS_PAGES):
        rows = (await session.execute(stmt.offset(page * _NEAR_MISS_PAGE_ROWS))).scalars().all()
        for row in rows:
            if await rows_in_view([row]):
                kept.append(row)
                if len(kept) == _NEAR_MISS_LIMIT:
                    return kept
        if len(rows) < _NEAR_MISS_PAGE_ROWS:
            break
    return kept
