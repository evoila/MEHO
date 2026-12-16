# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The checks of the ``topology.*`` writes before their call waits for approval.

A topology write waits for a person's approval. Its handler checks the
params against the stored graph only when it runs, and that is after the
approval. So a call that can never succeed (a malformed id, a node or
edge that does not exist in the caller's tenant, a bad bulk row) would
still wait, and a person would spend an approval on it.

Each check here runs the same read-only guard the handler runs, through
:func:`~meho_backplane.operations._park_check.register_park_check`. A
guard that raises gives its error back, and the call is refused before it
waits with the same ``connector_error`` the approved run would give. Every
check reads MEHO's own database only, in the caller's tenant, and changes
nothing; none sends anything to a target system. A check that the
database cannot answer refuses the call (the park check is fail-closed).

``topology.create_node`` has no check: it takes no id and makes the node
when it is missing, so a call with valid params can succeed.
"""

from __future__ import annotations

import uuid
from typing import Any

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations._preview import PreviewContext
from meho_backplane.topology.annotate import (
    NodeRef,
    find_curated_edge,
    resolve_annotate_endpoints,
)
from meho_backplane.topology.bulk_import import build_bulk_import_rows, validate_bulk_import_rows
from meho_backplane.topology.node_delete import find_deletable_node

__all__ = [
    "check_annotate",
    "check_bulk_import",
    "check_delete_node",
    "check_unannotate",
    "node_ref",
    "uuid_param",
]


def uuid_param(op_id: str, name: str, value: Any) -> uuid.UUID:
    """The UUID in the param *name*, or the :class:`ValueError` the handler raises."""
    try:
        return uuid.UUID(str(value))
    except ValueError as exc:
        raise ValueError(f"{op_id}: {name} is not a valid UUID: {value!r}") from exc


def node_ref(params: dict[str, Any], side: str) -> NodeRef | None:
    """The ``from`` or ``to`` node of *params*, or ``None`` when its name is not given."""
    name = params.get(f"{side}_name")
    return NodeRef(str(name), params.get(f"{side}_node_kind")) if name else None


async def check_delete_node(ctx: PreviewContext) -> ValueError | None:
    """The error ``topology.delete_node`` would raise, or ``None``."""
    try:
        node_id = uuid_param(ctx.descriptor.op_id, "node_id", ctx.params["node_id"])
        async with get_sessionmaker()() as session:
            await find_deletable_node(session, ctx.operator, node_id)
    except ValueError as exc:
        return exc
    return None


async def check_unannotate(ctx: PreviewContext) -> ValueError | None:
    """The error ``topology.unannotate`` would raise, or ``None``."""
    params = ctx.params
    try:
        edge_id = params.get("edge_id")
        if edge_id is not None:
            edge_id = uuid_param(ctx.descriptor.op_id, "edge_id", edge_id)
        async with get_sessionmaker()() as session:
            await find_curated_edge(
                session,
                ctx.operator,
                edge_id=edge_id,
                from_ref=node_ref(params, "from"),
                kind=params.get("kind"),
                to_ref=node_ref(params, "to"),
            )
    except ValueError as exc:
        return exc
    return None


async def check_annotate(ctx: PreviewContext) -> ValueError | None:
    """The error ``topology.annotate`` would raise, or ``None``."""
    params = ctx.params
    try:
        async with get_sessionmaker()() as session:
            await resolve_annotate_endpoints(
                session,
                ctx.operator.tenant_id,
                NodeRef(str(params["from_name"]), params.get("from_node_kind")),
                str(params["kind"]),
                NodeRef(str(params["to_name"]), params.get("to_node_kind")),
            )
    except ValueError as exc:
        return exc
    return None


async def check_bulk_import(ctx: PreviewContext) -> ValueError | None:
    """The error ``topology.bulk_import`` would raise, or ``None``.

    Checks the kind and both endpoints of every row, as the validation
    pass of the import does. It reads no edge and writes nothing.
    """
    try:
        rows = build_bulk_import_rows(ctx.params["rows"])
        async with get_sessionmaker()() as session:
            await validate_bulk_import_rows(session, ctx.operator.tenant_id, rows)
    except ValueError as exc:
        return exc
    return None
