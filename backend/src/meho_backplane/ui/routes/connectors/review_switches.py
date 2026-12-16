# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The on and off switches of the review drawer next to the per-op edit.

With these routes a person does every switch step for a connector's
operations in the web console:

* **A tenant's own setting for one operation** of an install-wide
  connector: on for this tenant, off for this tenant, or back to the
  install default. The row of the operation renders again: its row in a
  group, or its row in the list "Operations in no group".
* **The same for a group**; the group body renders again.
* **One imported operation in no group**, switched on or off with the
  existing edit of an operation
  (:func:`~meho_backplane.api.v1.connectors_ingest.apply_op_edit`).

Route inventory::

    PUT   /ui/connectors/registry/{connector_id}/review/tenant-setting/operation
    PUT   /ui/connectors/registry/{connector_id}/review/tenant-setting/groups/{group_key}
    PATCH /ui/connectors/registry/{connector_id}/review/ungrouped/operation

The routes are console routes: they stay out of the generated API schema.
The two routes of one operation read the op id from the required form
field ``op_id`` of the row, never from the path: a browser and a proxy
change signs like ``./``, ``//`` and ``%2F`` in a path. The audit row of
each of these two requests names the connector and the op id
(:func:`~meho_backplane.ui.routes.connectors.review_drawer.name_op_in_audit_row`).

Each route asks for what the "enabled / disabled" button of an operation
row asks for: a console session, the CSRF token, and the Admin role of the
tenant (:func:`~meho_backplane.ui.routes.connectors.operator.resolve_operator_or_403`).
The write it calls checks the rest and writes its own audit row: a tenant
setting only for an install-wide connector the tenant has no copy of, and
an edit of an install-wide operation only by a platform admin. The console
builds no second write.

**Each write is one step.** One transaction takes the lock of an import of
the connector, and then:

* finds the connector of a tenant setting with the function the REST
  routes of the tenant settings use
  (:func:`~meho_backplane.operations.tenant_operation_settings.connector_of_a_call`):
  the connector that a call of the id runs. An id that no call reaches
  finds no connector, and an id that two stored connectors have is
  refused with a line that names each of them. An id that the drawer
  reads as another connector than a call does, or cannot read, is refused
  too: the drawer cannot show that connector.
* finds the copy: the one the ``prefer`` value of the drawer names
  (:mod:`~meho_backplane.ui.routes.connectors.review_copy`), else the only
  copy of the id. A request that names no copy of an id stored in more than
  one copy answers with the dialog "Pick a copy".
* checks that the row is as the page showed it
  (:func:`~meho_backplane.operations.ingest.shown_rows.require_row_as_shown`).
  A row of the list "Operations in no group" must be an operation that list
  shows; a row of a group must be in that group. The form of a tenant
  setting says where the row was: ``row=ungrouped`` or ``group=<group key>``.
* for a switch of one operation, checks that the stored install default and
  tenant setting are the ones the page showed. The form sends them as
  ``shown_default`` (``on`` / ``off``) and ``shown_setting`` (``on`` /
  ``off`` / ``default``).
* stores the setting and its audit row.

A click that fails one of these steps gets a panel that says why, and
nothing is stored: no setting and no audit row. A click on a row whose
stored state is not the shown one gets the row again, with the stored state
and one line that says the setting changed. The switches of that new row
ask first where a click turns the operation on.

**After a switch in no group** the answer is the whole "not confirmed"
table again
(:func:`~meho_backplane.ui.routes.connectors.review_bulk.render_waiting_groups`),
with the list "Operations in no group" open. The list and the check value
of the line come from one read, the tick box of the line is not ticked, and
the row of the operation shows the warnings of the edit. So a person ticks
the line after they saw the list it covers, and a confirm with an old
check value is refused.

A tenant setting form sends ``enabled`` as ``on``, ``off`` or ``default``;
the switch in no group sends ``is_enabled`` as ``true`` or ``false``. Any
other value is a hand-made request and gets ``422``, and so does a switch
of one operation without its op id or without the two shown values.
"""

from __future__ import annotations

from typing import Final

import structlog
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse

from meho_backplane.api.v1.connectors_ingest import apply_op_edit
from meho_backplane.auth.operator import Operator
from meho_backplane.operations.ingest import AmbiguousConnectorScopeError
from meho_backplane.operations.ingest.api_schemas import EditOpBody
from meho_backplane.operations.ingest.connector_copies import CopyName
from meho_backplane.operations.ingest.exceptions import (
    ConnectorNotFoundError,
    LegacyTenantConnectorCopyError,
)
from meho_backplane.operations.ingest.service import ReviewService
from meho_backplane.operations.ingest.shown_rows import RowNotAsShownError
from meho_backplane.operations.tenant_operation_settings import (
    ConnectorIdAmbiguousError,
    DrawerCannotShowConnectorError,
    OperationDisallowedByAllowlistError,
    ShownSetting,
    TenantOperationSettingNotFoundError,
    TenantOwnsConnectorError,
    TenantSettingChangedError,
)
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_operator
from meho_backplane.ui.routes.connectors.operator import resolve_operator_or_403
from meho_backplane.ui.routes.connectors.review_attributes import confirm_panel
from meho_backplane.ui.routes.connectors.review_bulk import (
    SwitchedInNoGroup,
    render_waiting_groups,
)
from meho_backplane.ui.routes.connectors.review_copy import (
    names_several_copies,
    render_pick_copy,
)
from meho_backplane.ui.routes.connectors.review_drawer import (
    _render_edit_rejected,
    _render_edited_row,
    _render_error_panel,
    _validate_connector_id,
    _validate_group_key,
    _validate_op_id,
    name_op_in_audit_row,
    render_group_body,
)
from meho_backplane.ui.routes.connectors.review_ungrouped_rows import render_ungrouped_row

__all__ = ["build_review_switch_router"]

_log = structlog.get_logger(__name__)

#: The ``enabled`` value of a tenant setting form, and what it writes.
_TENANT_SETTING_VALUES: Final[dict[str, bool | None]] = {
    "on": True,
    "off": False,
    "default": None,
}

#: Where the panel of a group setting that stored nothing goes.
_GROUP_RESULT_SLOT: Final[str] = "next [data-group-tenant-setting-result]"

#: Where the panel of a switch in no group that stored nothing goes.
_UNGROUPED_RESULT_SLOT: Final[str] = "next [data-ungrouped-op-result]"

#: The refusals of a tenant setting; nothing is stored.
_SETTING_REFUSALS: Final = (
    TenantOwnsConnectorError,
    ConnectorIdAmbiguousError,
    DrawerCannotShowConnectorError,
    OperationDisallowedByAllowlistError,
    TenantOperationSettingNotFoundError,
    RowNotAsShownError,
    AmbiguousConnectorScopeError,
    ConnectorNotFoundError,
    LegacyTenantConnectorCopyError,
)

_require_operator_dep = Depends(require_ui_operator)
_require_admin_dep = Depends(resolve_operator_or_403)
_prefer_query = Query(default=None)


def _parse_tenant_setting(value: str | None) -> bool | None:
    """Turn the submitted ``enabled`` text into the value to write; refuse any other text."""
    if value not in _TENANT_SETTING_VALUES:
        raise HTTPException(
            status_code=422,
            detail=f"enabled must be 'on', 'off' or 'default', got {value or ''!r}",
        )
    return _TENANT_SETTING_VALUES[value]


def _parse_shown(shown_default: str | None, shown_setting: str | None) -> ShownSetting:
    """Turn the two submitted shown values into what the page showed; refuse any other text."""
    if shown_default not in ("on", "off") or shown_setting not in _TENANT_SETTING_VALUES:
        raise HTTPException(
            status_code=422,
            detail=(
                "send shown_default ('on' or 'off') and shown_setting ('on', 'off' or "
                "'default'): the values the row showed"
            ),
        )
    return ShownSetting(
        default_enabled=shown_default == "on",
        tenant_enabled=_TENANT_SETTING_VALUES[shown_setting],
    )


def _parse_is_enabled(value: str | None) -> bool:
    """Turn the submitted ``is_enabled`` text into a flag; refuse any other text."""
    if value == "true":
        return True
    if value == "false":
        return False
    raise HTTPException(
        status_code=422,
        detail=f"is_enabled must be 'true' or 'false', got {value or ''!r}",
    )


def _parse_shown_group(row: str | None, group: str | None) -> str | None:
    """Where the page showed the row of a tenant setting: its group key, or ``None`` for no group.

    The form sends ``row=ungrouped`` or ``group=<group key>``; anything
    else is a hand-made request.
    """
    if row == "ungrouped" and group is None:
        return None
    if row is None and group:
        _validate_group_key(group)
        return group
    raise HTTPException(
        status_code=422, detail="send row='ungrouped' or group='<group key>', and only one of them"
    )


def _message(exc: Exception) -> str:
    """The text of a refusal: its ``message`` when it has one."""
    message = getattr(exc, "message", None)
    return message if isinstance(message, str) else str(exc)


async def _setting_refused(
    request: Request, exc: Exception, *, connector_id: str, operator: Operator
) -> HTMLResponse | str:
    """The dialog "Pick a copy" for a write that named no copy of several; else the text."""
    if not isinstance(exc, AmbiguousConnectorScopeError):
        return _message(exc)
    pick = await render_pick_copy(
        request, connector_id=connector_id, operator=operator, refused=True
    )
    if pick is not None:
        return pick
    return "This connector id is stored in more than one copy. Open the drawer again."


async def submit_op_tenant_setting(
    request: Request,
    *,
    connector_id: str,
    op_id: str,
    enabled: bool | None,
    shown_group: str | None,
    shown: ShownSetting,
    session_ctx: UISessionContext,
    operator: Operator,
    prefer: CopyName | None,
) -> HTMLResponse:
    """Write the tenant's own setting for one operation, then render its row again.

    ``enabled=None`` removes the setting, so the tenant uses the install
    default. *shown_group* is the group the page showed the row in;
    ``None`` is a row of the list "Operations in no group". *shown* is the
    install default and the tenant setting the row showed. The write is
    one step
    (:meth:`~meho_backplane.operations.ingest.service.ReviewService.set_shown_tenant_setting`).
    A refusal (a tenant with its own copy of the connector, a connector id
    that no call reaches or that two stored connectors have, an operation
    that is not where the page showed it, an unknown operation) is a panel
    in the row, and nothing is stored. When the stored state is not the
    shown one, nothing is stored either, and the answer is the row again
    with the stored state and one line that says so. When the setting is
    stored and the drawer cannot show the row again, a panel says that the
    setting is stored.
    """
    _validate_connector_id(connector_id)
    _validate_op_id(op_id)
    state_changed: str | None = None
    try:
        await ReviewService(operator).set_shown_tenant_setting(
            connector_id,
            op_id=op_id,
            group_key=shown_group,
            enabled=enabled,
            prefer=prefer,
            shown=shown,
        )
    except TenantSettingChangedError as exc:
        state_changed = exc.message
    except _SETTING_REFUSALS as exc:
        refused = await _setting_refused(request, exc, connector_id=connector_id, operator=operator)
        if isinstance(refused, HTMLResponse):
            return refused
        if shown_group is None:
            return confirm_panel(
                request, title="Not switched", message=refused, target=_UNGROUPED_RESULT_SLOT
            )
        return _render_edit_rejected(request, message=refused, status_code=400)
    _log.info(
        "ui_connector_review_tenant_setting_not_as_shown"
        if state_changed
        else "ui_connector_review_tenant_setting_set",
        connector_id=connector_id,
        op_id=op_id,
        tenant_enabled=enabled,
        tenant_id=str(operator.tenant_id),
        operator_sub=operator.sub,
    )
    if shown_group is None:
        return await render_ungrouped_row(
            request,
            connector_id=connector_id,
            op_id=op_id,
            operator=operator,
            session_ctx=session_ctx,
            prefer=prefer,
            state_changed=state_changed,
        )
    try:
        row: HTMLResponse | None = await _render_edited_row(
            request,
            connector_id=connector_id,
            op_id=op_id,
            warnings=[],
            session_ctx=session_ctx,
            operator=operator,
            prefer=prefer,
            state_changed=state_changed,
        )
    except HTTPException:
        if state_changed:
            raise
        row = None
    if row is not None and (state_changed or row.status_code == 200):
        return row
    return _render_error_panel(
        request,
        title="Switched",
        message=(
            f"The setting of {op_id!r} is stored, but the review drawer cannot show "
            f"its row in {connector_id!r} now. Open the drawer again."
        ),
        status_code=200,
    )


async def submit_group_tenant_setting(
    request: Request,
    *,
    connector_id: str,
    group_key: str,
    enabled: bool | None,
    session_ctx: UISessionContext,
    operator: Operator,
    prefer: CopyName | None,
) -> HTMLResponse:
    """Write the tenant's own setting for every operation of a group, then render the body again.

    The write is one step
    (:meth:`~meho_backplane.operations.ingest.service.ReviewService.set_shown_tenant_setting`).
    A refusal is a panel next to the group's switches, and nothing is stored.
    When the setting is stored and the drawer cannot show the group again,
    a panel says that the setting is stored.
    """
    _validate_connector_id(connector_id)
    _validate_group_key(group_key)
    try:
        await ReviewService(operator).set_shown_tenant_setting(
            connector_id, group_key=group_key, enabled=enabled, prefer=prefer
        )
    except _SETTING_REFUSALS as exc:
        refused = await _setting_refused(request, exc, connector_id=connector_id, operator=operator)
        if isinstance(refused, HTMLResponse):
            return refused
        return confirm_panel(
            request, title="Not switched", message=refused, target=_GROUP_RESULT_SLOT
        )
    _log.info(
        "ui_connector_review_group_tenant_setting_set",
        connector_id=connector_id,
        group_key=group_key,
        tenant_enabled=enabled,
        tenant_id=str(operator.tenant_id),
        operator_sub=operator.sub,
    )
    body = await render_group_body(
        request,
        connector_id=connector_id,
        group_key=group_key,
        session_ctx=session_ctx,
        operator=operator,
        is_tenant_admin=True,
        prefer=prefer,
    )
    if body.status_code == 200:
        return body
    return confirm_panel(
        request,
        title="Switched",
        message=(
            f"The setting of the group {group_key!r} is stored, but the review drawer "
            f"cannot show the group of {connector_id!r} now. Open the drawer again."
        ),
        target=_GROUP_RESULT_SLOT,
    )


async def submit_ungrouped_switch(
    request: Request,
    *,
    connector_id: str,
    op_id: str,
    is_enabled: bool,
    session_ctx: UISessionContext,
    operator: Operator,
    prefer: CopyName | None,
) -> HTMLResponse:
    """Switch one imported operation in no group on or off, then render the table again.

    The write is the edit of an operation (:func:`apply_op_edit`) on the
    picked copy, with its checks and its audit row; it refuses an
    operation that is not a row of the list "Operations in no group" at
    the moment of the write. A write that names no copy of an id stored in
    more than one copy gets the dialog "Pick a copy". Any other refusal
    but a missing role is a panel next to the switch, and nothing is
    stored; a missing role (an install-wide import without a platform
    admin) answers ``403``. The answer of a stored switch is the "not
    confirmed" table with the list open and no box ticked.
    """
    _validate_connector_id(connector_id)
    _validate_op_id(op_id)
    try:
        result = await apply_op_edit(
            connector_id,
            op_id,
            EditOpBody(is_enabled=is_enabled),
            operator,
            prefer=prefer,
            one_copy_only=True,
            in_no_group_only=True,
        )
    except HTTPException as exc:
        if names_several_copies(exc):
            pick = await render_pick_copy(
                request, connector_id=connector_id, operator=operator, refused=True
            )
            if pick is not None:
                return pick
        if exc.status_code == 403:
            raise
        return confirm_panel(
            request,
            title="Not switched",
            message=_refusal_text(exc),
            target=_UNGROUPED_RESULT_SLOT,
        )
    _log.info(
        "ui_connector_review_ungrouped_switched",
        connector_id=connector_id,
        op_id=op_id,
        is_enabled=is_enabled,
        tenant_id=str(operator.tenant_id),
        operator_sub=operator.sub,
        warning_count=len(result.warnings),
    )
    return await render_waiting_groups(
        request,
        connector_id=connector_id,
        session_ctx=session_ctx,
        operator=operator,
        can_confirm=True,
        prefer=prefer,
        switched=SwitchedInNoGroup(
            op_id=op_id, warnings=[warning.model_dump() for warning in result.warnings]
        ),
    )


def _refusal_text(exc: HTTPException) -> str:
    """The text of a refused edit: the message of a structured refusal, or the plain text."""
    detail = exc.detail
    if isinstance(detail, dict):
        message = detail.get("message")
        if isinstance(message, str):
            return message
    return f"{detail}. Nothing was stored."


async def _op_tenant_setting_handler(
    request: Request,
    connector_id: str,
    op_id: str = Form(min_length=1),
    enabled: str | None = Form(default=None),
    row: str | None = Form(default=None),
    group: str | None = Form(default=None),
    shown_default: str | None = Form(default=None),
    shown_setting: str | None = Form(default=None),
    prefer: CopyName | None = _prefer_query,
    session_ctx: UISessionContext = _require_operator_dep,
    operator: Operator = _require_admin_dep,
) -> HTMLResponse:
    """``PUT .../review/tenant-setting/operation`` -- one operation, named in the form."""
    return await submit_op_tenant_setting(
        request,
        connector_id=connector_id,
        op_id=op_id,
        enabled=_parse_tenant_setting(enabled),
        shown_group=_parse_shown_group(row, group),
        shown=_parse_shown(shown_default, shown_setting),
        session_ctx=session_ctx,
        operator=operator,
        prefer=prefer,
    )


async def _group_tenant_setting_handler(
    request: Request,
    connector_id: str,
    group_key: str,
    enabled: str | None = Form(default=None),
    prefer: CopyName | None = _prefer_query,
    session_ctx: UISessionContext = _require_operator_dep,
    operator: Operator = _require_admin_dep,
) -> HTMLResponse:
    """``PUT .../review/tenant-setting/groups/{group_key}`` -- every operation of a group."""
    return await submit_group_tenant_setting(
        request,
        connector_id=connector_id,
        group_key=group_key,
        enabled=_parse_tenant_setting(enabled),
        session_ctx=session_ctx,
        operator=operator,
        prefer=prefer,
    )


async def _ungrouped_switch_handler(
    request: Request,
    connector_id: str,
    op_id: str = Form(min_length=1),
    is_enabled: str | None = Form(default=None),
    prefer: CopyName | None = _prefer_query,
    session_ctx: UISessionContext = _require_operator_dep,
    operator: Operator = _require_admin_dep,
) -> HTMLResponse:
    """``PATCH .../review/ungrouped/operation`` -- one operation in no group, named in the form."""
    return await submit_ungrouped_switch(
        request,
        connector_id=connector_id,
        op_id=op_id,
        is_enabled=_parse_is_enabled(is_enabled),
        session_ctx=session_ctx,
        operator=operator,
        prefer=prefer,
    )


def build_review_switch_router() -> APIRouter:
    """Construct the router of the drawer's switches.

    The umbrella router includes it before the ``GET /ui/connectors/{name}``
    detail route. No path holds an op id: the two routes of one operation
    read it from the form. The routes are console routes and stay out of
    the generated API schema.
    """
    router = APIRouter(tags=["ui-connectors"])
    router.add_api_route(
        "/ui/connectors/registry/{connector_id}/review/tenant-setting/operation",
        _op_tenant_setting_handler,
        methods=["PUT"],
        name="ui_connectors_registry_review_op_tenant_setting",
        response_class=HTMLResponse,
        include_in_schema=False,
        dependencies=[Depends(name_op_in_audit_row)],
    )
    router.add_api_route(
        "/ui/connectors/registry/{connector_id}/review/tenant-setting/groups/{group_key}",
        _group_tenant_setting_handler,
        methods=["PUT"],
        name="ui_connectors_registry_review_group_tenant_setting",
        response_class=HTMLResponse,
        include_in_schema=False,
    )
    router.add_api_route(
        "/ui/connectors/registry/{connector_id}/review/ungrouped/operation",
        _ungrouped_switch_handler,
        methods=["PATCH"],
        name="ui_connectors_registry_review_ungrouped_switch",
        response_class=HTMLResponse,
        include_in_schema=False,
        dependencies=[Depends(name_op_in_audit_row)],
    )
    return router
