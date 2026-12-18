# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``GET /api/v1/connectors/{connector_id}``: one connector, as the list shows it.

The answer is the row of ``GET /api/v1/connectors`` for that id, built by
the same function (:func:`list_ingested_connectors`). So it holds the same
fields and the same counts, and it sees what the list sees: the install's
connectors and the connectors of the caller's own tenant. A connector of
another tenant, or an id with no connector, is a 404 with the same text.

One id can have more than one copy: a tenant's own copy next to the
built-in one, or a tenant's old copy under a former product name. The
answer is the copy a call reaches (:func:`_the_copy_calls_reach`). The
list shows every copy.

The role is the one of the list (Operator). This router is mounted after
every other ``/api/v1/connectors/...`` router, so its path parameter never
takes a fixed path such as ``/operation-overrides`` or ``/catalog``.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi import status as http_status

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import require_role
from meho_backplane.operations._lookup import parse_connector_id
from meho_backplane.operations.ingest.api_schemas import ConnectorListItem
from meho_backplane.operations.ingest.list_connectors import list_ingested_connectors

__all__ = ["get_connector_endpoint", "router"]

router = APIRouter(prefix="/api/v1/connectors", tags=["connectors"])

_require_operator = Depends(require_role(TenantRole.OPERATOR))


def _the_copy_calls_reach(connector_id: str, copies: list[ConnectorListItem]) -> ConnectorListItem:
    """The copy a call reaches.

    First a copy the tenant's own copy does not shadow, then one stored under
    the product the id names (a call reads the product from the id), then
    one that can be called.
    """
    product = parse_connector_id(connector_id)[0]
    return min(
        copies,
        key=lambda item: (
            item.shadowed_by_tenant_scope,
            item.product != product,
            not item.dispatchable,
        ),
    )


@router.get("/{connector_id}", response_model=ConnectorListItem)
async def get_connector_endpoint(
    connector_id: str,
    operator: Operator = _require_operator,
) -> ConnectorListItem:
    """Return one connector of the caller's tenant or of the install.

    404 when the caller's list has no connector with this id.
    """
    copies = [
        item
        for item in await list_ingested_connectors(operator=operator)
        if item.connector_id == connector_id
    ]
    if not copies:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=f"connector {connector_id!r} not found",
        )
    return _the_copy_calls_reach(connector_id, copies)
