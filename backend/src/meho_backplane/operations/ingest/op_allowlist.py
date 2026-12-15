# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative per-product ingest op allowlist enforcement (T3-F01).

Some connectors have a design invariant that their op set is **closed** to a
fixed list of operations — the ``mehoauto`` add-on, for instance, is closed to
exactly launch / validate / gate even though its published ``/openapi.json``
advertises ~30 mutating routes (tenant / site / adoption / run ``DELETE``\\s,
fleet import, blueprint / environment / deployment CRUD). The connector-owned
safety floor (:mod:`meho_backplane.connectors.meho_automation.ingest_safety`)
only pins *tiers* on the three known ops and passes every other op through to
the generic verb heuristic; nothing there stops the other ~27 ops from being
**persisted**, and :func:`enable_connector` then cascades ``is_enabled=True``
onto every ingested row. The invariant was documented but not enforced.

This module enforces it in code, declared in data. A catalog product MAY
declare an :attr:`~meho_backplane.operations.ingest.catalog.ConnectorSpecEntry.op_allowlist`
(a list of ``(method, path)`` pairs). :func:`apply_op_allowlist` is called on
the ingest path **before persistence**, at the same layer the safety floor is
applied (``register_ingested``, which the real register path and the
dry-run preview both run). Operations not on the allowlist
are dropped — they are never persisted and never staged, so the
``enable_connector`` cascade cannot reach them. Absence of an allowlist keeps
the historical behaviour (persist every parsed op). The floor mechanism is
untouched: the kept ops still flow through :func:`apply_safety_floor`.

The dropped ``(method, path)`` list is returned so the caller can surface it
in the ingest result / report and emit one structured log line.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations.ingest.catalog import op_allowlist_for
from meho_backplane.operations.ingest.rules_version import (
    UnknownRulesVersionError,
    stored_rules_version_for,
)
from meho_backplane.operations.ingest.schemas import EndpointDescriptorProto

__all__ = [
    "DroppedOp",
    "OpAllowlistResult",
    "apply_op_allowlist",
    "disallowed_ingested_op_ids",
    "is_ingested_row_allowed",
    "remove_disallowed_ingested_rows",
]


@dataclass(frozen=True, slots=True)
class DroppedOp:
    """One parsed operation dropped by the allowlist before persistence."""

    method: str
    path: str


@dataclass(frozen=True, slots=True)
class OpAllowlistResult:
    """The kept operations plus the ``(method, path)`` pairs that were dropped."""

    kept: tuple[EndpointDescriptorProto, ...]
    dropped: tuple[DroppedOp, ...]


def _proto_key(proto: EndpointDescriptorProto) -> tuple[str, str]:
    """Normalise a proto to the ``(METHOD, path)`` key the allowlist matches.

    Mirrors the connector-owned safety floor's keying
    (:mod:`~meho_backplane.connectors.meho_automation.ingest_safety`) exactly
    — method upper-cased, any query string stripped from the path — so an op
    curated by the floor and admitted by the allowlist agree on the same key.
    """
    return (proto.method.upper(), proto.path.split("?", 1)[0])


def apply_op_allowlist(
    *,
    product: str,
    version: str,
    operations: Sequence[EndpointDescriptorProto],
) -> OpAllowlistResult:
    """Filter parsed operations to a product's declared ingest allowlist.

    When ``(product, version)`` declares no allowlist (the common case),
    every operation is kept and ``dropped`` is empty — the historical
    behaviour. When an allowlist is declared, only operations whose
    ``(method, path)`` matches an allowlist entry are kept; the rest are
    dropped (never persisted, never staged).
    """
    allow = op_allowlist_for(product, version)
    if allow is None:
        return OpAllowlistResult(kept=tuple(operations), dropped=())
    kept: list[EndpointDescriptorProto] = []
    dropped: list[DroppedOp] = []
    for proto in operations:
        method, path = _proto_key(proto)
        if (method, path) in allow:
            kept.append(proto)
        else:
            dropped.append(DroppedOp(method=method, path=path))
    return OpAllowlistResult(kept=tuple(kept), dropped=tuple(dropped))


async def remove_disallowed_ingested_rows(
    session: AsyncSession,
    *,
    tenant_id: UUID | None,
    product: str,
    version: str,
    impl_id: str,
    rules_version: str | None,
) -> tuple[str, ...]:
    """Delete previously stored ingested rows that the resolved allowlist forbids.

    When an earlier import under a patch label skipped the catalog allowlist
    and persisted forbidden operations (either enabled or staged), a re-import
    deletes those stored ingested rows within the same tenant/connector
    transaction so neither live dispatch nor a later ``enable_connector``
    cascade can expose them. Typed rows and other tenants' rows are never
    touched.
    """
    allow = op_allowlist_for(product, rules_version or version)
    if allow is None:
        return ()
    tenant_filter = (
        EndpointDescriptor.tenant_id.is_(None)
        if tenant_id is None
        else EndpointDescriptor.tenant_id == tenant_id
    )
    stmt = select(EndpointDescriptor).where(
        tenant_filter,
        EndpointDescriptor.product == product,
        EndpointDescriptor.version == version,
        EndpointDescriptor.impl_id == impl_id,
        EndpointDescriptor.source_kind == "ingested",
    )
    removed: list[str] = []
    for row in (await session.execute(stmt)).scalars():
        key = ((row.method or "").upper(), (row.path or "").split("?", 1)[0])
        if key not in allow:
            removed.append(row.op_id)
            await session.delete(row)
    return tuple(removed)


def is_ingested_row_allowed(row: EndpointDescriptor) -> bool:
    """Return ``False`` when an ingested row violates the resolved catalog allowlist.

    Typed rows and products without a catalog allowlist always return ``True``.
    If the row's product is in the catalog but its version label resolves to no
    catalog version, fails closed and returns ``False``.
    """
    if row.source_kind != "ingested":
        return True
    try:
        rules = stored_rules_version_for(
            product=row.product,
            version=row.version,
            impl_id=row.impl_id,
            stored=row.rules_version,
        )
    except UnknownRulesVersionError:
        return False
    allow = op_allowlist_for(row.product, rules or row.version)
    if allow is None:
        return True
    key = ((row.method or "").upper(), (row.path or "").split("?", 1)[0])
    return key in allow


async def disallowed_ingested_op_ids(
    session: AsyncSession,
    *,
    tenant_id: UUID | None,
    product: str,
    version: str,
    impl_id: str,
) -> list[str]:
    """Return ingested ``op_id`` values in scope that must never be enabled."""
    tenant_filter = (
        EndpointDescriptor.tenant_id.is_(None)
        if tenant_id is None
        else EndpointDescriptor.tenant_id == tenant_id
    )
    stmt = select(EndpointDescriptor).where(
        tenant_filter,
        EndpointDescriptor.product == product,
        EndpointDescriptor.version == version,
        EndpointDescriptor.impl_id == impl_id,
        EndpointDescriptor.source_kind == "ingested",
    )
    rows = (await session.execute(stmt)).scalars()
    return [row.op_id for row in rows if not is_ingested_row_allowed(row)]
