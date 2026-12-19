# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Private query + cascade helpers for the review-queue service.

Module-level free functions split out of
:mod:`meho_backplane.operations.ingest.service` so the public
:class:`~meho_backplane.operations.ingest.service.ReviewService`
stays under the project's per-file size budget. The query/cascade
helpers are session-bound (they take an :class:`AsyncSession` plus a
scope and never open their own transaction) — composing them in
:class:`ReviewService` keeps the public methods as thin
transaction-scoped coordinators. The enable-time advisory builder at
the bottom is the one session-free exception (it reads the in-process
connector registry, not the DB).

Underscore-prefixed names indicate non-public contract: the
package's ``__init__.py`` does not re-export anything from this
module. v0.2.next refactors are free to reshape the helpers.
"""

from __future__ import annotations

import enum
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Final
from uuid import UUID

import structlog
from sqlalchemy import CursorResult, func, literal, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.connectors.base import Connector
from meho_backplane.db.models import AuditEventClass, AuditLog, EndpointDescriptor, OperationGroup
from meho_backplane.operations._audit import resolve_audit_session_id, work_ref_var
from meho_backplane.operations.embed import build_embedding_text, encode_endpoint_text
from meho_backplane.operations.ingest.api_schemas import EditOpWarning
from meho_backplane.operations.ingest.connector_registration import (
    resolved_auto_shim_class,
    resolved_profiled_connector_class,
)
from meho_backplane.operations.ingest.exceptions import ConnectorNotFoundError
from meho_backplane.operations.ingest.op_allowlist import (
    disallowed_ingested_op_ids,
    is_ingested_row_allowed,
)

_log = structlog.get_logger(__name__)

__all__ = [
    "AUDIT_METHOD",
    "OP_CROSS_TENANT_INGEST",
    "OP_DELETE_CONNECTOR",
    "OP_DISABLE_CONNECTOR",
    "OP_EDIT_GROUP",
    "OP_EDIT_OP",
    "OP_ENABLE_CONNECTOR",
    "OP_ENABLE_GROUP",
    "OP_ENABLE_READS",
    "OP_LLM_GROUPING",
    "OP_PROFILE_STAMP",
    "OP_SOURCE_REPLACED",
    "VALID_SAFETY_LEVELS",
    "ConnectorScope",
    "LoginType",
    "apply_op_overrides",
    "audit_profile_stamp",
    "cascade_is_enabled",
    "enable_time_auto_shim_warnings",
    "legacy_tenant_products",
    "load_group",
    "load_groups",
    "load_ingested_rows_in_scope",
    "load_op",
    "load_ops_in_groups",
    "load_ops_outside_groups",
    "login_type_of",
    "operator_disabled_op_ids",
    "refresh_op_embedding",
    "scope_has_groups",
    "scope_has_rows",
    "select_groups",
    "ungrouped_op_ids",
    "validate_edit_op_args",
    "write_audit_row",
]

#: Audit-row ``method`` value for every service-level row written
#: by this package. Distinct from ``"GET"`` / ``"POST"`` (HTTP
#: rows) and ``"MCP"`` (MCP rows) so G8 audit dashboards can split
#: the three surfaces cleanly.
AUDIT_METHOD: Final[str] = "SERVICE"

#: Op-ids (audit-row ``path`` column) for the mutating actions.
OP_ENABLE_CONNECTOR: Final[str] = "meho_connector_enable"
OP_DISABLE_CONNECTOR: Final[str] = "meho_connector_disable"
OP_ENABLE_GROUP: Final[str] = "meho_connector_enable_group"
OP_ENABLE_READS: Final[str] = "meho_connector_enable_reads"
OP_EDIT_GROUP: Final[str] = "meho_connector_edit_group"
OP_EDIT_OP: Final[str] = "meho_connector_edit_op"
OP_DELETE_CONNECTOR: Final[str] = "meho_connector_delete"
OP_LLM_GROUPING: Final[str] = "meho_connector_llm_grouping"
#: Audit op-id for the first stamp of an :class:`ExecutionProfile` onto an
#: ingested connector (G0.28-T5 #1971). The stamp makes the connector
#: *dispatchable* but deliberately does NOT auto-enable its ops — they stay
#: ``is_enabled=False`` / ``review_status='staged'`` behind the review gate.
#: The audit row makes the dispatchability change durable and attributable.
OP_PROFILE_STAMP: Final[str] = "meho_connector_profile_stamp"
#: Audit op-id for a ``platform_admin`` ingest into another tenant (#3800).
#: The row is attributed to the acting operator; the payload names the
#: target tenant.
OP_CROSS_TENANT_INGEST: Final[str] = "meho_connector_ingest_cross_tenant"
#: Audit op-id for an import whose file takes over the operations of an
#: earlier source of the connector. The payload holds the stored form of the
#: earlier and the new address.
OP_SOURCE_REPLACED: Final[str] = "meho_connector_ingest_source_replaced"

#: Allowed values for :attr:`EndpointDescriptor.safety_level`. The
#: same set is enforced by the DB CHECK constraint; the Python-side
#: validator catches bad input before the round-trip.
VALID_SAFETY_LEVELS: Final[frozenset[str]] = frozenset(
    {"safe", "caution", "dangerous", "destructive"},
)


class _UnsetType(enum.Enum):
    """Sentinel enum whose singleton member marks an omitted PATCH field.

    ``custom_description`` on :meth:`ReviewService.edit_op` has three
    caller intents that ``None`` alone cannot encode: leave the column
    unchanged (field omitted), clear it to SQL NULL (explicit ``null``),
    or set it to a string. ``None`` is a legitimate write value here — the
    clear — so it cannot double as "not supplied". The singleton
    :data:`_UNSET` carries the "not supplied" intent instead, keeping the
    omitted-vs-null distinction the MCP handler resolves via key-presence
    alive all the way down to :func:`apply_op_overrides`. A single-member
    ``Enum`` gives a true singleton, an ``is`` identity check, and clean
    mypy narrowing (``x is _UNSET`` narrows the ``_UnsetType`` arm away).
    """

    UNSET = enum.auto()


#: The "argument not supplied" sentinel for ``edit_op``'s
#: ``custom_description`` (see :class:`_UnsetType`). Only that field needs
#: it: the other overrides hold concrete non-null values, so their
#: "omitted" state coincides with ``None`` without ambiguity.
_UNSET: Final = _UnsetType.UNSET


@dataclass(frozen=True, slots=True)
class ConnectorScope:
    """Resolved ``(product, version, impl_id, tenant_id)`` query scope.

    Built once at the top of every service method from the public
    ``(connector_id, tenant_id)`` arguments so downstream helpers
    take a single tuple instead of repeating the same four
    positional fields.
    """

    product: str
    version: str
    impl_id: str
    tenant_id: UUID | None


# ---------------------------------------------------------------------------
# DB query helpers
# ---------------------------------------------------------------------------


async def select_groups(
    session: AsyncSession,
    scope: ConnectorScope,
) -> list[OperationGroup]:
    """Return every :class:`OperationGroup` row in *scope* sorted by ``group_key``.

    Returns ``[]`` when the scope has no group rows: the review render
    uses this so a connector whose grouping pass produced no buckets
    still lists its ops as ``ungrouped_ops`` (#3870). Callers that need
    "no groups" to be an error use :func:`load_groups`. The "is_None"
    guard matches the SQL semantics SQLAlchemy emits
    (``tenant_id IS NULL`` vs ``tenant_id = :tid``). The deterministic
    sort makes review payloads round-trippable across calls and
    across DB implementations.
    """
    stmt = select(OperationGroup).where(
        OperationGroup.product == scope.product,
        OperationGroup.version == scope.version,
        OperationGroup.impl_id == scope.impl_id,
    )
    if scope.tenant_id is None:
        stmt = stmt.where(OperationGroup.tenant_id.is_(None))
    else:
        stmt = stmt.where(OperationGroup.tenant_id == scope.tenant_id)
    stmt = stmt.order_by(OperationGroup.group_key)
    result = await session.execute(stmt)
    return list(result.scalars().all())


async def load_groups(
    session: AsyncSession,
    scope: ConnectorScope,
    connector_id: str,
) -> list[OperationGroup]:
    """Return every :class:`OperationGroup` row in *scope*, or raise when there are none.

    :func:`select_groups` plus the empty-result guard: an empty result
    → :class:`ConnectorNotFoundError`. The group transition paths use
    this because they have nothing to act on without group rows.
    """
    groups = await select_groups(session, scope)
    if not groups:
        raise ConnectorNotFoundError(
            connector_id=connector_id,
            tenant_id=scope.tenant_id,
        )
    return groups


async def scope_has_groups(
    session: AsyncSession,
    scope: ConnectorScope,
) -> bool:
    """Return whether any :class:`OperationGroup` row exists under *scope*.

    A non-raising existence probe used by the shared scope resolver
    (:meth:`~meho_backplane.operations.ingest.service.ReviewService._resolve_existing_scope`)
    to detect when a ``connector_id`` maps to both a tenant-curated row
    (``tenant_id = scope.tenant_id``) and a built-in row
    (``tenant_id IS NULL``). Unlike :func:`load_groups`, it returns a
    bool instead of raising :class:`ConnectorNotFoundError` on an empty
    result — the resolver needs to test each scope independently before
    deciding between "resolve", "ambiguous", and "not found", so a
    raising helper would force a try/except per probe. ``SELECT 1 ...
    LIMIT 1`` keeps the probe cheap (no row hydration); the same
    ``tenant_id IS NULL`` / ``tenant_id = :tid`` split every sibling
    helper uses honours scope isolation.
    """
    stmt = (
        select(literal(1))
        .select_from(OperationGroup)
        .where(
            OperationGroup.product == scope.product,
            OperationGroup.version == scope.version,
            OperationGroup.impl_id == scope.impl_id,
        )
    )
    if scope.tenant_id is None:
        stmt = stmt.where(OperationGroup.tenant_id.is_(None))
    else:
        stmt = stmt.where(OperationGroup.tenant_id == scope.tenant_id)
    stmt = stmt.limit(1)
    result = await session.execute(stmt)
    return result.scalar_one_or_none() is not None


async def scope_has_rows(
    session: AsyncSession,
    scope: ConnectorScope,
) -> bool:
    """Return whether *scope* holds any group row **or** any descriptor row.

    The existence probe behind the shared read / enable-reads resolver
    (:meth:`~meho_backplane.operations.ingest.service.ReviewService._resolve_existing_scope`).
    A connector whose grouping pass failed has descriptor rows but no
    group rows, and dispatch still serves its enabled ops, so the review
    must find it (#3870). :func:`scope_has_groups` alone would miss it.
    The group probe runs first because it is the common case; the
    descriptor probe is the same ``SELECT 1 ... LIMIT 1`` shape over
    ``endpoint_descriptor`` with the same scope predicate.
    """
    if await scope_has_groups(session, scope):
        return True
    stmt = (
        select(literal(1))
        .select_from(EndpointDescriptor)
        .where(
            EndpointDescriptor.product == scope.product,
            EndpointDescriptor.version == scope.version,
            EndpointDescriptor.impl_id == scope.impl_id,
        )
    )
    if scope.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == scope.tenant_id)
    stmt = stmt.limit(1)
    result = await session.execute(stmt)
    return result.scalar_one_or_none() is not None


async def legacy_tenant_products(
    session: AsyncSession,
    scope: ConnectorScope,
) -> list[str]:
    """Return the former product names the tenant's rows for this id are stored under.

    A ``connector_id`` fixes ``(version, impl_id)``; the product is read
    from the id's first segment. Rows a tenant ingested before a product
    rename (rows saved under the old product name) share
    the id but not the product, so every product-scoped probe misses
    them (#4889). This probe keys on ``(tenant_id, version, impl_id)``
    only and returns the distinct products that differ from
    ``scope.product``, sorted, across both tables. Empty for the
    built-in scope (``tenant_id is None``): built-in rows were moved to
    the current product by migrations, and the built-in copy is shared,
    so no "old copy" reading applies to it.
    """
    if scope.tenant_id is None:
        return []
    products: set[str] = set()
    for model in (EndpointDescriptor, OperationGroup):
        stmt = (
            select(model.product)
            .where(
                model.tenant_id == scope.tenant_id,
                model.version == scope.version,
                model.impl_id == scope.impl_id,
                model.product != scope.product,
            )
            .distinct()
        )
        result = await session.execute(stmt)
        products.update(str(value) for value in result.scalars().all())
    return sorted(products)


async def load_group(
    session: AsyncSession,
    scope: ConnectorScope,
    connector_id: str,
    group_key: str,
) -> OperationGroup:
    """Return a single :class:`OperationGroup` matching ``group_key``.

    Missing → :class:`ConnectorNotFoundError`. The exception also
    covers "connector exists but this group_key doesn't" — same
    conflation as the cross-tenant case, intentionally, to keep
    the operator-facing failure surface uniform.
    """
    stmt = select(OperationGroup).where(
        OperationGroup.product == scope.product,
        OperationGroup.version == scope.version,
        OperationGroup.impl_id == scope.impl_id,
        OperationGroup.group_key == group_key,
    )
    if scope.tenant_id is None:
        stmt = stmt.where(OperationGroup.tenant_id.is_(None))
    else:
        stmt = stmt.where(OperationGroup.tenant_id == scope.tenant_id)
    result = await session.execute(stmt)
    group = result.scalar_one_or_none()
    if group is None:
        raise ConnectorNotFoundError(
            connector_id=connector_id,
            tenant_id=scope.tenant_id,
        )
    return group


async def load_op(
    session: AsyncSession,
    scope: ConnectorScope,
    connector_id: str,
    op_id: str,
) -> EndpointDescriptor:
    """Return a single :class:`EndpointDescriptor` for ``op_id``."""
    stmt = select(EndpointDescriptor).where(
        EndpointDescriptor.product == scope.product,
        EndpointDescriptor.version == scope.version,
        EndpointDescriptor.impl_id == scope.impl_id,
        EndpointDescriptor.op_id == op_id,
    )
    if scope.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == scope.tenant_id)
    result = await session.execute(stmt)
    op = result.scalar_one_or_none()
    if op is None:
        raise ConnectorNotFoundError(
            connector_id=connector_id,
            tenant_id=scope.tenant_id,
        )
    return op


async def load_ops_in_groups(
    session: AsyncSession,
    scope: ConnectorScope,
    group_ids: list[UUID],
) -> list[EndpointDescriptor]:
    """Return every :class:`EndpointDescriptor` whose ``group_id`` is in *group_ids*.

    Returns ``[]`` when no rows match (a freshly-ingested group
    with no operations yet is legal — the staged-status guard
    then applies trivially). Results are sorted by ``op_id`` so
    review payloads round-trip deterministically.
    """
    if not group_ids:
        return []
    stmt = select(EndpointDescriptor).where(
        EndpointDescriptor.product == scope.product,
        EndpointDescriptor.version == scope.version,
        EndpointDescriptor.impl_id == scope.impl_id,
        EndpointDescriptor.group_id.in_(group_ids),
    )
    if scope.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == scope.tenant_id)
    stmt = stmt.order_by(EndpointDescriptor.op_id)
    result = await session.execute(stmt)
    return list(result.scalars().all())


async def load_ops_outside_groups(
    session: AsyncSession,
    scope: ConnectorScope,
    group_ids: list[UUID],
) -> list[EndpointDescriptor]:
    """Return *scope*'s descriptors that are not in any of *group_ids*.

    The complement of :func:`load_ops_in_groups` over the same scope:
    ops with ``group_id IS NULL`` plus any op whose group is not in
    *group_ids*. The review payload lists these as ``ungrouped_ops`` so
    the review shows every op dispatch can serve (#3870). Same
    universe as :func:`count_ops_in_scope` minus the grouped ops, so
    the list length equals the payload's ``ungrouped_op_count``. Sorted
    by ``op_id``.
    """
    stmt = select(EndpointDescriptor).where(
        EndpointDescriptor.product == scope.product,
        EndpointDescriptor.version == scope.version,
        EndpointDescriptor.impl_id == scope.impl_id,
    )
    if group_ids:
        stmt = stmt.where(
            EndpointDescriptor.group_id.is_(None) | EndpointDescriptor.group_id.notin_(group_ids)
        )
    if scope.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == scope.tenant_id)
    stmt = stmt.order_by(EndpointDescriptor.op_id)
    result = await session.execute(stmt)
    return list(result.scalars().all())


async def count_ops_in_scope(session: AsyncSession, scope: ConnectorScope) -> int:
    """Count **every** :class:`EndpointDescriptor` row for *scope*, group or not.

    The review payload's ``total_op_count`` sums only ops in *rendered* groups,
    so ops with a null ``group_id`` (or in an unrendered group) are excluded
    from it. This counts the same universe the ``GET /api/v1/connectors``
    listing does — the listing's
    :func:`~meho_backplane.operations.ingest.list_connectors._operation_count_by_connector`
    counts ``count(EndpointDescriptor.id)`` by the connector triple, no group
    join — so the review can report a ``ungrouped_op_count`` that reconciles
    ``total_op_count + ungrouped_op_count`` to the listing's ``operation_count``
    (#125). Same scope predicate as :func:`load_ops_in_groups` minus the
    ``group_id`` filter, so the two read one consistent universe.
    """
    stmt = select(func.count(EndpointDescriptor.id)).where(
        EndpointDescriptor.product == scope.product,
        EndpointDescriptor.version == scope.version,
        EndpointDescriptor.impl_id == scope.impl_id,
    )
    if scope.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == scope.tenant_id)
    return int(await session.scalar(stmt) or 0)


async def count_needs_reingest_in_scope(session: AsyncSession, scope: ConnectorScope) -> int:
    """Count *scope*'s descriptor rows flagged ``needs_reingest`` (#3102).

    Same full-universe predicate as :func:`count_ops_in_scope` (group or
    not) plus the flag filter, so an undispatchable op whose ``group_id``
    is null — or whose group is unrendered — still surfaces on the
    review payload's ``needs_reingest_op_count``. ``> 0`` tells the
    operator the stored schemas predate an ingest-parser fix and a
    same-spec re-ingest repairs them in place.
    """
    stmt = select(func.count(EndpointDescriptor.id)).where(
        EndpointDescriptor.product == scope.product,
        EndpointDescriptor.version == scope.version,
        EndpointDescriptor.impl_id == scope.impl_id,
        EndpointDescriptor.needs_reingest.is_(True),
    )
    if scope.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == scope.tenant_id)
    return int(await session.scalar(stmt) or 0)


async def load_ingested_writes_in_scope(
    session: AsyncSession, scope: ConnectorScope
) -> list[EndpointDescriptor]:
    """Return *scope*'s ingested write rows that sit below ``destructive`` (#3827).

    The input of the review report for stored deletes. Same full-universe
    predicate as :func:`count_ops_in_scope` (group or not), narrowed to
    ``source_kind='ingested'`` rows with a mutating verb and a
    ``safety_level`` other than ``destructive``. Reads are never
    delete-shaped and a ``destructive`` row is already at the top level,
    so neither can appear on the report. Sorted by ``op_id`` so the report
    is stable across calls.
    """
    stmt = select(EndpointDescriptor).where(
        EndpointDescriptor.product == scope.product,
        EndpointDescriptor.version == scope.version,
        EndpointDescriptor.impl_id == scope.impl_id,
        EndpointDescriptor.source_kind == "ingested",
        EndpointDescriptor.method.in_(("POST", "PUT", "PATCH", "DELETE")),
        EndpointDescriptor.safety_level != "destructive",
    )
    if scope.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == scope.tenant_id)
    stmt = stmt.order_by(EndpointDescriptor.op_id)
    result = await session.execute(stmt)
    return list(result.scalars().all())


async def load_ingested_rows_in_scope(
    session: AsyncSession, scope: ConnectorScope
) -> list[EndpointDescriptor]:
    """Return every ingested descriptor row in *scope*, sorted by ``op_id``.

    Used by the review payload so unknown-version or removed-catalog rows are
    flagged even when they are reads or already marked ``destructive`` (#8129).
    """
    stmt = select(EndpointDescriptor).where(
        EndpointDescriptor.product == scope.product,
        EndpointDescriptor.version == scope.version,
        EndpointDescriptor.impl_id == scope.impl_id,
        EndpointDescriptor.source_kind == "ingested",
    )
    if scope.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == scope.tenant_id)
    stmt = stmt.order_by(EndpointDescriptor.op_id)
    result = await session.execute(stmt)
    return list(result.scalars().all())


# ---------------------------------------------------------------------------
# Audit emission
# ---------------------------------------------------------------------------


async def write_audit_row(
    session: AsyncSession,
    *,
    operator_sub: str,
    operator_tenant_id: UUID,
    op_id: str,
    payload: dict[str, Any],
    event_class: AuditEventClass = AuditEventClass.OPERATION_EXECUTION,
    status_code: int = 200,
) -> uuid.UUID:
    """Append one :class:`AuditLog` row for a service-level action.

    Reuses the open *session* so the audit row commits in the same
    transaction as the state mutation. The caller's outer
    ``await session.commit()`` makes the row durable.

    ``operator_sub`` / ``operator_tenant_id`` are the
    *attribution* values: who performed the action and from which
    tenant. Distinct from the target scope (a ``tenant_admin``
    operator in tenant A reviewing a built-in NULL-scope connector
    writes a row attributed to operator A's tenant but the
    affected rows still carry ``tenant_id=NULL``).

    ``status_code`` is ``200`` on success. Failures raise before
    the audit write and never produce a row, except a refusal that must
    leave a trace: its caller passes the refusal's status code. ``duration_ms`` is
    set to ``Decimal("0")``: the outer HTTP / MCP request already
    times the parent invocation, and a service-level timer would
    be redundant. The ``Decimal(str(...))`` shape mirrors
    :func:`~meho_backplane.audit._write_audit_row` so SQLAlchemy's
    ``Numeric`` adapter sees the same input across every audit
    writer in the codebase.

    ``work_ref`` is read off
    :data:`~meho_backplane.operations._audit.work_ref_var`. The audit
    middleware binds the request's ``Meho-Work-Ref`` header there for
    the whole request (#3804), so a connector action made with
    ``meho --work-ref ...`` is found by ``meho audit query --work-ref``
    together with its HTTP request row. ``None`` when no reference
    was supplied.

    ``agent_session_id`` comes from
    :func:`~meho_backplane.operations._audit.resolve_audit_session_id`:
    the agent run's session when the action runs inside an agent loop,
    else the MCP session the client sent. It is set here, on every
    service-level row, so a session search finds the action whether or
    not ``AUDIT_WRAPPER_ROWS_RETIRED`` is on (the cutover listener only
    fills lineage when that setting is on). ``None`` for a plain REST
    request without a session.

    ``event_class`` is ``operation_execution`` for every action except a
    settings change, which passes ``config_change``: an edit of one
    operation (:data:`OP_EDIT_OP`, #5791) and a tenant's own on or off
    switch (``meho_connector_tenant_setting``, #5864). No operation ran,
    so a filter for operations that ran must not return these rows.
    """
    audit_id = uuid.uuid4()
    row = AuditLog(
        id=audit_id,
        event_class=event_class,
        audit_query=False,
        occurred_at=datetime.now(UTC),
        operator_sub=operator_sub,
        tenant_id=operator_tenant_id,
        method=AUDIT_METHOD,
        path=op_id,
        status_code=status_code,
        request_id=None,
        duration_ms=Decimal("0"),
        agent_session_id=resolve_audit_session_id(),
        work_ref=work_ref_var.get(),
        payload=payload,
    )
    session.add(row)
    return audit_id


async def audit_profile_stamp(
    session: AsyncSession,
    *,
    operator_sub: str,
    operator_tenant_id: UUID,
    connector_id: str,
    scope: ConnectorScope,
    connector_class: type[Connector],
    previous_login_type: LoginType | None = None,
) -> uuid.UUID:
    """Append one :class:`AuditLog` row for the first stamp of an ExecutionProfile.

    G0.28-T5 (#1971). Called once, the first time an
    :class:`ExecutionProfile` is stamped onto an ingested connector
    (i.e. the first time a
    :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`
    becomes the resolved class for the connector's ``(product, version,
    impl_id)``). The stamp transitions the connector from
    non-dispatchable to **dispatchable**, but does NOT touch any op's
    ``is_enabled`` / ``review_status`` — the review gate stays the
    interlock, so a stamp can never auto-enable dispatch.

    Reuses the open *session* so the stamp's audit row commits in the
    same transaction as the registration mutation; the caller's outer
    ``await session.commit()`` makes it durable. The payload records the
    connector triple and the resolved profiled class name so an operator
    (or an audit query) can see *when* and *by whom* the connector
    became dispatchable — distinct from the later per-op
    :data:`OP_EDIT_OP` rows that record the review-gate clearance.

    The payload also names the scope (``tenant_scope``, ``None`` for the
    built-in scope) and the login type: ``auth_scheme`` and the secret
    field **names** (never values). When the stamp replaced the scope's
    earlier login setup, *previous_login_type* is the old login type
    (:func:`login_type_of`, or the scope's saved row before the change):
    ``replaced`` is ``True`` and ``previous_auth_scheme`` /
    ``previous_secret_fields`` show the old login type next to the new one.
    """
    payload: dict[str, Any] = {
        "connector_id": connector_id,
        "tenant_scope": str(scope.tenant_id) if scope.tenant_id is not None else None,
        "product": scope.product,
        "version": scope.version,
        "impl_id": scope.impl_id,
        "connector_class": connector_class.__name__,
        **_login_type_fields(login_type_of(connector_class), prefix=""),
        "replaced": previous_login_type is not None,
    }
    if previous_login_type is not None:
        payload.update(_login_type_fields(previous_login_type, prefix="previous_"))
    return await write_audit_row(
        session,
        operator_sub=operator_sub,
        operator_tenant_id=operator_tenant_id,
        op_id=OP_PROFILE_STAMP,
        payload=payload,
    )


#: A login type: the auth scheme name and the secret field names (never values).
LoginType = tuple[str | None, tuple[str, ...]]


def login_type_of(connector_class: type[Connector]) -> LoginType:
    """Return the login type of a login setup class."""
    profile = getattr(connector_class, "profile", None)
    auth = getattr(profile, "auth", None)
    return getattr(auth, "scheme", None), tuple(getattr(auth, "secret_fields", ()) or ())


def _login_type_fields(login_type: LoginType, *, prefix: str) -> dict[str, Any]:
    """Return *login_type* as audit payload fields."""
    scheme, secret_fields = login_type
    return {f"{prefix}auth_scheme": scheme, f"{prefix}secret_fields": list(secret_fields)}


# ---------------------------------------------------------------------------
# Operator-override walk + cascade
# ---------------------------------------------------------------------------


async def ungrouped_op_ids(
    session: AsyncSession,
    scope: ConnectorScope,
) -> set[str]:
    """Return the ``op_id``s of *scope*'s descriptors with ``group_id IS NULL``.

    The grouping pass leaves some descriptors ungrouped (#3681); the
    enable cascade and its operator-override exclusion both need to see
    them. Same ``(product, version, impl_id, tenant_id)`` scope predicate
    as :func:`load_ops_in_groups`, restricted to the ungrouped remainder.
    """
    stmt = select(EndpointDescriptor.op_id).where(
        EndpointDescriptor.product == scope.product,
        EndpointDescriptor.version == scope.version,
        EndpointDescriptor.impl_id == scope.impl_id,
        EndpointDescriptor.group_id.is_(None),
    )
    if scope.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == scope.tenant_id)
    result = await session.execute(stmt)
    return set(result.scalars().all())


async def operator_disabled_op_ids(
    session: AsyncSession,
    scope: ConnectorScope,
    group_ids: list[UUID],
    *,
    include_ungrouped: bool = False,
) -> list[str]:
    """Return ``op_id``s the operator explicitly disabled via ``edit_op``.

    Walks the :data:`OP_EDIT_OP` audit rows that edited a row of
    *scope*'s copy; the most-recent row per ``op_id`` wins. Returns the
    list of ``op_id``s whose most-recent edit set ``is_enabled=False`` so
    :func:`cascade_is_enabled` can skip them.

    Only edits of this copy count, so one tenant's edit of an ``op_id``
    never cancels another tenant's, or the built-in row's, edit of the
    same ``op_id``. A tenant's row is edited only from inside that tenant,
    so for a tenant copy the query reads only that tenant's audit rows.
    Each row must also name this copy (:func:`_edit_of_copy`). An old
    row that names no copy can keep an op off but never turn it on, and
    on a tie in ``occurred_at`` the switch-off wins (fail closed).

    Implementation notes:

    * The audit table has no index on JSON payload fields. For
      v0.2 the corpus is small (O(thousands) ops, O(tens) of edits
      per connector); a full scan is acceptable. v0.2.next: add a
      covering index or a denormalised
      ``endpoint_descriptor.operator_overridden_at`` column once
      audit growth makes the scan slow.
    * The walk is per-call rather than cached because the override
      set can change between :meth:`ReviewService.enable_connector`
      invocations.
    * Sessions / dialects: ``payload`` is JSONB on PG and
      JSON-stored-as-TEXT on SQLite. Filtering the SQL side would
      need dialect-specific JSON operators; instead we filter
      Python-side after loading the candidate rows (rows with
      ``path = 'meho_connector_edit_op'``).
    """
    if not group_ids and not include_ungrouped:
        return []
    ops = await load_ops_in_groups(session, scope, group_ids)
    valid_op_ids = {op.op_id for op in ops}
    if include_ungrouped:
        # #3681: the enable cascade now also flips ungrouped rows, so an
        # operator's per-op ``is_enabled=False`` override on an ungrouped
        # op must be honoured too — widen the candidate set to include the
        # connector's ``group_id IS NULL`` descriptors.
        valid_op_ids |= await ungrouped_op_ids(session, scope)
    if not valid_op_ids:
        return []
    stmt = (
        select(AuditLog)
        .where(
            AuditLog.method == AUDIT_METHOD,
            AuditLog.path == OP_EDIT_OP,
        )
        .order_by(AuditLog.occurred_at.desc())
    )
    if scope.tenant_id is not None:
        stmt = stmt.where(AuditLog.tenant_id == scope.tenant_id)
    result = await session.execute(stmt)
    rows = list(result.scalars().all())
    latest_decision: dict[str, tuple[datetime, bool]] = {}
    for row in rows:
        payload = row.payload
        if not isinstance(payload, dict) or not _edit_of_copy(payload, scope.tenant_id):
            continue
        audit_op_id = payload.get("op_id")
        if not isinstance(audit_op_id, str) or audit_op_id not in valid_op_ids:
            continue
        if "is_enabled_set_to" not in payload:
            # This edit_op call did not touch is_enabled — the
            # operator override (if any) lives on an older row;
            # continue scanning.
            continue
        decision = payload.get("is_enabled_set_to")
        if not isinstance(decision, bool):
            continue
        if decision and "row_tenant_id" not in payload and "scope" not in payload:
            # An old row that does not say which copy it edited may come
            # from another tenant: it can keep an op off, never turn it on.
            continue
        newer = latest_decision.get(audit_op_id)
        if newer is None:
            latest_decision[audit_op_id] = (row.occurred_at, decision)
        elif newer[0] == row.occurred_at and not decision:
            # Two edits at the same moment: the switch-off wins.
            latest_decision[audit_op_id] = (row.occurred_at, False)
    return [op_id for op_id, (_, enabled) in latest_decision.items() if not enabled]


def _edit_of_copy(payload: dict[str, object], tenant_id: UUID | None) -> bool:
    """Return whether an :data:`OP_EDIT_OP` audit *payload* edited a row of the copy of *tenant_id*.

    ``tenant_id`` ``None`` is the built-in copy. A row names the tenant of the
    edited row in ``row_tenant_id``. Older rows do not: they name only the kind
    of copy in ``scope`` (``"tenant"`` or ``"install"``), and rows older still
    name neither, so they count for every copy (and can only keep an op off,
    see :func:`operator_disabled_op_ids`). Any other value matches no copy.
    """
    if "row_tenant_id" in payload:
        return payload["row_tenant_id"] == (None if tenant_id is None else str(tenant_id))
    if "scope" not in payload:
        return True
    return payload["scope"] == ("install" if tenant_id is None else "tenant")


async def cascade_is_enabled(
    session: AsyncSession,
    scope: ConnectorScope,
    group_ids: list[UUID],
    *,
    target: bool,
    excluded_op_ids: list[str],
    include_ungrouped: bool = False,
) -> int:
    """Bulk-update child ops' ``is_enabled`` to *target*.

    Returns the number of rows actually changed (``UPDATE``
    affects rows where the new value differs from the old; the
    return value drives the audit payload's
    ``ops_cascade_count`` for operator-facing confirmation
    messages).

    ``excluded_op_ids`` is a Python-side list rather than a
    sub-select to keep the SQL dialect-portable across PG +
    SQLite. v0.2 connector sizes (vCenter ~961 ops) fit easily
    in a ``WHERE op_id NOT IN (...)`` clause; v0.2.next can switch
    to a sub-select if the exclusion list grows past SQL parameter
    limits.
    """
    if not group_ids and not include_ungrouped:
        return 0
    # #3681: when ``include_ungrouped`` is set the cascade also reaches
    # rows the grouping pass left with ``group_id IS NULL`` — the same
    # connector scope ``enable-reads`` covers group-agnostically — so a
    # full connector enable/disable no longer strands ungrouped
    # write/typed descriptors at their default-deny state. The
    # ``(product, version, impl_id, tenant_id)`` scope below is the
    # connector-scope predicate; ``group_id IS NULL`` restricts to the
    # ungrouped remainder within it.
    if include_ungrouped and group_ids:
        group_predicate = or_(
            EndpointDescriptor.group_id.in_(group_ids),
            EndpointDescriptor.group_id.is_(None),
        )
    elif include_ungrouped:
        group_predicate = EndpointDescriptor.group_id.is_(None)
    else:
        group_predicate = EndpointDescriptor.group_id.in_(group_ids)
    stmt = (
        update(EndpointDescriptor)
        .where(
            EndpointDescriptor.product == scope.product,
            EndpointDescriptor.version == scope.version,
            EndpointDescriptor.impl_id == scope.impl_id,
            group_predicate,
            EndpointDescriptor.is_enabled != target,
        )
        .values(is_enabled=target)
    )
    if scope.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == scope.tenant_id)
    effective_excluded = list(excluded_op_ids)
    if target:
        effective_excluded.extend(
            await disallowed_ingested_op_ids(
                session,
                tenant_id=scope.tenant_id,
                product=scope.product,
                version=scope.version,
                impl_id=scope.impl_id,
            )
        )
    if effective_excluded:
        stmt = stmt.where(
            EndpointDescriptor.op_id.notin_(effective_excluded),
        )
    # The cast is to CursorResult because AsyncSession.execute is
    # typed to return the generic Result whose rowcount mypy can't
    # see; at runtime an UPDATE produces a CursorResult that does.
    result: CursorResult[Any] = await session.execute(stmt)  # type: ignore[assignment]
    rowcount = result.rowcount if result.rowcount is not None else 0
    return max(rowcount, 0)


# ---------------------------------------------------------------------------
# edit_op phase helpers (split from ReviewService.edit_op for the
# per-function size budget — same rationale as this module's header)
# ---------------------------------------------------------------------------


def validate_edit_op_args(
    *,
    custom_description: str | _UnsetType | None,
    safety_level: str | None,
    requires_approval: bool | None,
    is_enabled: bool | None,
    llm_instructions: dict[str, object] | None,
) -> None:
    """Reject an ``edit_op`` call that edits nothing or names a bad enum.

    Raises :class:`ValueError` when the PATCH would be a silent no-op or
    when ``safety_level`` falls outside :data:`VALID_SAFETY_LEVELS`.
    Mirrors the checks the REST body schema enforces, for callers that
    reach the service directly (MCP tools, tests).

    ``custom_description`` counts as an edit only when it is *supplied* —
    a string or an explicit ``None`` (clear-to-NULL). The :data:`_UNSET`
    sentinel means "not supplied" and does not, on its own, save the call
    from the no-op rejection.
    """
    if (
        custom_description is _UNSET
        and safety_level is None
        and requires_approval is None
        and is_enabled is None
        and llm_instructions is None
    ):
        raise ValueError(
            "edit_op requires at least one of custom_description, "
            "safety_level, requires_approval, is_enabled, llm_instructions",
        )
    if safety_level is not None and safety_level not in VALID_SAFETY_LEVELS:
        raise ValueError(
            f"safety_level {safety_level!r} not in {sorted(VALID_SAFETY_LEVELS)}",
        )


def _mark_admin_edited(op_row: EndpointDescriptor, field: str) -> None:
    """Record that an admin set *field*, so typed registration keeps it (#5321)."""
    marked = list(op_row.admin_edited_fields or [])
    if field not in marked:
        op_row.admin_edited_fields = [*marked, field]


async def refresh_op_embedding(op_row: EndpointDescriptor) -> None:
    """Rebuild the search vector of *op_row* from its current text (#5321).

    An admin edit of ``custom_description`` changes the search text. The
    next start compares the code text with the saved text, finds them equal
    and keeps the vector, so the vector must match the new text right away.
    """
    text = build_embedding_text(
        summary=op_row.summary or "",
        description=op_row.description or "",
        custom_description=op_row.custom_description,
        tags=op_row.tags,
    )
    op_row.embedding = await encode_endpoint_text(text)


def apply_op_overrides(
    op_row: EndpointDescriptor,
    *,
    custom_description: str | _UnsetType | None,
    is_enabled: bool | None,
    llm_instructions: dict[str, object] | None,
) -> list[str]:
    """Apply every supplied override on *op_row*; return the field names set.

    Risk level and approval are not written here: they are stored apart from
    the row, as an override (#4711, :mod:`meho_backplane.operations.op_policy`),
    so the row keeps the classification.

    Pure PATCH application. For the concrete overrides ``None`` means
    "leave unchanged". ``custom_description`` is the exception: it carries
    the omitted-vs-null distinction the callers resolve before the service
    layer, so :data:`_UNSET` (not supplied) means "leave unchanged" while
    an explicit ``None`` writes SQL NULL — clearing an operator override
    back to the ingested default. The returned list feeds the audit
    payload's ``fields_updated`` key verbatim, so a null-clear is recorded
    there like any other edit.
    """
    fields_updated: list[str] = []
    if custom_description is not _UNSET:
        op_row.custom_description = custom_description
        fields_updated.append("custom_description")
        _mark_admin_edited(op_row, "custom_description")
    if is_enabled is not None:
        if is_enabled and not is_ingested_row_allowed(op_row):
            raise ValueError(
                f"Cannot enable ingested operation {op_row.op_id!r}: it is excluded by "
                "the product's catalog allowlist or has an unknown rules version."
            )
        op_row.is_enabled = is_enabled
        fields_updated.append("is_enabled")
    if llm_instructions is not None:
        op_row.llm_instructions = llm_instructions
        fields_updated.append("llm_instructions")
        _mark_admin_edited(op_row, "llm_instructions")
    return fields_updated


# ---------------------------------------------------------------------------
# Enable-time advisories (G0.23-T4 #1630)
# ---------------------------------------------------------------------------


def enable_time_auto_shim_warnings(
    connector_id: str,
    op_id: str,
    scope: ConnectorScope,
) -> list[EditOpWarning]:
    """Build the enable-time connector-tier advisory for an op enable, if due.

    Called by :meth:`ReviewService.edit_op` after a successful
    ``is_enabled=True`` write. Replays the production resolver for this
    op's ``(product, version)`` line and emits one advisory keyed on the
    resolved connector's
    :data:`~meho_backplane.connectors.base.ShimKind` tier:

    * **bare** (:class:`GenericRestConnector` auto-shim) — the enable is
      a guaranteed dispatch dead end (``connector_unsupported`` /
      ``cause='unreplaced_auto_shim'``, G0.23-T1 #1627); the advisory
      names the missing per-product subclass with the same remediation
      phrasing the dispatch-time error uses, so the proactive and
      reactive surfaces read as one story.
    * **profiled**
      (:class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`)
      — the connector IS dispatchable, so this is not a dead end. But
      stamping its :class:`ExecutionProfile` deliberately did not
      auto-enable dispatch (the review gate is the interlock, G0.28-T5
      #1971); this ``is_enabled=True`` write is the operator clearing
      that gate. The advisory confirms that the enable — not the stamp —
      made the op callable.

    Returns ``[]`` on the clean path (hand-rolled connector, resolver
    miss, resolver tie). Never raises: the probe decorates the write,
    it must not break it. The two tiers are mutually exclusive (the
    resolver lands on exactly one class), so at most one advisory is
    returned. The two branches are built by dedicated helpers
    (:func:`_bare_shim_warning` / :func:`_profiled_unreviewed_warning`)
    to keep this dispatcher under the size budget.
    """
    shim_class = resolved_auto_shim_class(
        product=scope.product, version=scope.version, tenant_id=scope.tenant_id
    )
    if shim_class is not None:
        return [_bare_shim_warning(connector_id, op_id, scope, shim_class)]

    profiled_class = resolved_profiled_connector_class(
        product=scope.product, version=scope.version, tenant_id=scope.tenant_id
    )
    if profiled_class is not None:
        return [_profiled_unreviewed_warning(connector_id, op_id, scope, profiled_class)]

    return []


def _bare_shim_warning(
    connector_id: str,
    op_id: str,
    scope: ConnectorScope,
    shim_class: str,
) -> EditOpWarning:
    """Build the ``unreplaced_auto_shim`` dead-end advisory for a bare-shim enable."""
    _log.info(
        "edit_op_auto_shim_warning",
        connector_id=connector_id,
        op_id=op_id,
        product=scope.product,
        version=scope.version,
        impl_id=scope.impl_id,
        connector_class=shim_class,
    )
    message = (
        f"is_enabled=True was applied to op {op_id!r} on connector "
        f"{connector_id!r}, but its resolved connector ({shim_class}) is the "
        f"auto-registered ingest shim, which cannot authenticate or execute "
        f"against the upstream -- dispatching this op will fail with "
        f"connector_unsupported (cause=unreplaced_auto_shim). Register the "
        f"hand-rolled per-product Connector subclass for "
        f"({scope.product!r}, {scope.version!r}, {scope.impl_id!r}) and "
        f"redeploy before dispatching this connector's ops -- re-ingesting "
        f"the spec will NOT replace the shim. See "
        f"docs/codebase/spec-ingestion.md for the auto-shim lifecycle."
    )
    return EditOpWarning(
        code="unreplaced_auto_shim",
        connector_class=shim_class,
        message=message,
    )


def _profiled_unreviewed_warning(
    connector_id: str,
    op_id: str,
    scope: ConnectorScope,
    profiled_class: str,
) -> EditOpWarning:
    """Build the ``profiled_but_unreviewed`` gate-clearance advisory for a profiled enable."""
    _log.info(
        "edit_op_profiled_but_unreviewed_warning",
        connector_id=connector_id,
        op_id=op_id,
        product=scope.product,
        version=scope.version,
        impl_id=scope.impl_id,
        connector_class=profiled_class,
    )
    message = (
        f"is_enabled=True was applied to op {op_id!r} on connector "
        f"{connector_id!r}, whose resolved connector ({profiled_class}) is a "
        f"profiled REST connector backed by a reviewed ExecutionProfile. "
        f"Stamping that profile made the connector dispatchable but did NOT "
        f"auto-enable this op -- this enable is what cleared the review gate "
        f"and made the op callable by agents. Confirm the op was vetted "
        f"before this enable. See docs/codebase/spec-ingestion.md for the "
        f"profile review-gate lifecycle."
    )
    return EditOpWarning(
        code="profiled_but_unreviewed",
        connector_class=profiled_class,
        message=message,
    )
