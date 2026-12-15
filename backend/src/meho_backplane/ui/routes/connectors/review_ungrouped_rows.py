# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The rows of the list "Operations in no group" in the review drawer.

The list (:func:`render_ungrouped_list`) and one row of it after a tenant
setting (:func:`render_ungrouped_row`) come from a read of the copy the
drawer loaded. Each row shows whether the operation is switched on and,
for a person who may write, its switch
(:mod:`~meho_backplane.ui.routes.connectors.review_switches`). On an
install-wide import, an Admin of the tenant also sees the tenant's own
setting of the operation and its three switches, unless the tenant holds
its own copy of the connector: a tenant setting is refused then.
"""

from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations.ingest import AmbiguousConnectorScopeError
from meho_backplane.operations.ingest._internals import ConnectorScope
from meho_backplane.operations.ingest.connector_copies import CopyName
from meho_backplane.operations.ingest.exceptions import (
    ConnectorNotFoundError,
    LegacyTenantConnectorCopyError,
)
from meho_backplane.operations.ingest.service import ReviewService
from meho_backplane.operations.ingest.ungrouped_confirm import UngroupedOperation
from meho_backplane.operations.tenant_operation_settings import (
    load_tenant_settings,
    tenant_setting_reaches,
)
from meho_backplane.ui.auth.middleware import UISessionContext
from meho_backplane.ui.csrf import mint_csrf_token
from meho_backplane.ui.routes.connectors.review_copy import (
    copy_query,
    op_policy_shared,
    picked_copy,
)
from meho_backplane.ui.routes.connectors.review_drawer import (
    _render_error_panel,
    _set_csrf_cookie,
)
from meho_backplane.ui.templating import get_templates

__all__ = [
    "READ_REFUSALS",
    "render_ungrouped_list",
    "render_ungrouped_row",
    "ungrouped_rows_context",
]

#: The refusals of the read that resolves the picked copy.
READ_REFUSALS = (
    AmbiguousConnectorScopeError,
    ConnectorNotFoundError,
    LegacyTenantConnectorCopyError,
)


async def _row_rights(
    connector_id: str, operator: Operator, scope: ConnectorScope, loaded: CopyName | None
) -> tuple[bool, bool]:
    """Who may use which switch of a row in no group: ``(install switch, tenant setting)``.

    Both need the Admin role of the tenant, and neither shows for a copy
    under a former product name. The install switch of an install-wide
    import also needs a platform admin, because the edit of an install-wide
    operation does. The tenant setting is for an install-wide import only,
    not while the tenant holds its own copy of the connector, and only when
    a tenant setting under this id is one for the loaded connector
    (:func:`~meho_backplane.operations.tenant_operation_settings.tenant_setting_reaches`).
    """
    if operator.effective_tenant_role is not TenantRole.TENANT_ADMIN or loaded == "legacy":
        return False, False
    if scope.tenant_id is not None:
        return True, False
    tenant_settable = not await op_policy_shared(
        connector_id, operator
    ) and await tenant_setting_reaches(
        tenant_id=operator.tenant_id,
        connector_id=connector_id,
        connector=(scope.product, scope.version, scope.impl_id),
    )
    return operator.platform_admin, tenant_settable


async def ungrouped_rows_context(
    connector_id: str,
    scope: ConnectorScope,
    operator: Operator,
    prefer: CopyName | None,
    csrf_token: str,
) -> dict[str, Any]:
    """The template context the rows in no group share: the switches and the tenant's settings.

    An empty *csrf_token* (no console session) shows no switch.
    """
    loaded = picked_copy(prefer, connector_id, scope.tenant_id, scope.product)
    can_switch, tenant_settable = await _row_rights(connector_id, operator, scope, loaded)
    settings: dict[str, bool] = {}
    if scope.tenant_id is None:
        async with get_sessionmaker()() as session:
            settings = await load_tenant_settings(
                session,
                tenant_id=operator.tenant_id,
                product=scope.product,
                version=scope.version,
                impl_id=scope.impl_id,
            )
    return {
        "connector_id": connector_id,
        "copy_query": copy_query(loaded),
        "can_switch": can_switch and bool(csrf_token),
        "tenant_settable": tenant_settable and bool(csrf_token),
        "tenant_settings": settings,
        "csrf_token": csrf_token,
    }


async def render_ungrouped_list(
    request: Request,
    *,
    connector_id: str,
    scope: ConnectorScope,
    operations: list[UngroupedOperation],
    operator: Operator,
    prefer: CopyName | None,
) -> HTMLResponse:
    """Render the list "Operations in no group", with the switches a writer may use.

    *scope* and *operations* come from the read of the picked copy. The
    CSRF token of the switches is minted for the console session the
    middleware bound to the request; without one no switch renders.
    """
    session_ctx = getattr(request.state, "ui_session", None)
    if not isinstance(session_ctx, UISessionContext):
        session_ctx = None
    csrf_token = mint_csrf_token(str(session_ctx.session_id)) if session_ctx else ""
    context = await ungrouped_rows_context(connector_id, scope, operator, prefer, csrf_token)
    response = get_templates().TemplateResponse(
        request,
        "connectors/_review_ungrouped_ops.html",
        {**context, "operations": operations},
    )
    if session_ctx is not None:
        _set_csrf_cookie(response, csrf_token)
    return response


async def render_ungrouped_row(
    request: Request,
    *,
    connector_id: str,
    op_id: str,
    operator: Operator,
    session_ctx: UISessionContext,
    prefer: CopyName | None,
    state_changed: str | None = None,
) -> HTMLResponse:
    """Render the row of one operation in no group again, from a new read of the picked copy.

    *state_changed* is the line of a tenant switch that stored nothing
    because the stored state is not the one the page showed. When the
    setting is stored and the list no longer has the row, a panel says
    that the setting is stored.
    """
    try:
        scope, operations = await ReviewService(operator).ungrouped_operations(
            connector_id, operator.tenant_id, prefer=prefer
        )
    except READ_REFUSALS:
        operations = []
    row = next((op for op in operations if op.op_id == op_id), None)
    if row is None and state_changed:
        return _render_error_panel(
            request,
            title="Operation not found",
            message=(
                "Nothing was stored, but the operation is not in the list of operations "
                f"in no group of {connector_id!r} now. Open the drawer again."
            ),
            status_code=404,
        )
    if row is None:
        return _render_error_panel(
            request,
            title="Switched",
            message=(
                f"The setting of {op_id!r} is stored, but the review drawer cannot show "
                f"its row in the operations in no group of {connector_id!r} now. "
                "Open the drawer again."
            ),
            status_code=200,
        )
    csrf_token = mint_csrf_token(str(session_ctx.session_id))
    context = await ungrouped_rows_context(connector_id, scope, operator, prefer, csrf_token)
    response = get_templates().TemplateResponse(
        request,
        "connectors/_review_ungrouped_switch.html",
        {**context, "op": row, "state_changed": state_changed},
    )
    _set_csrf_cookie(response, csrf_token)
    return response
