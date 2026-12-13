# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The "not confirmed" table of the connector review drawer.

The drawer loads this table after it opens. It lists the groups of the
connector that still wait
(:meth:`~meho_backplane.operations.ingest.service.ReviewService.waiting_groups`):
per group the number of imported operations, how many are switched on, and
what "as suggested" stores, in counts. An Admin ticks groups and confirms
them in one step. A group with an operation whose suggestion has no delete
answer, or with an imported operation of a connector package that is not
installed, has no tick box.

Both routes check the read role of the drawer first
(:func:`~meho_backplane.ui.routes.connectors.review_drawer._require_review_role`).
A refusal that tells about the connector (not found, a former product name,
no Admin role) is shown only to a person who may open the drawer; anyone
else gets the drawer's ``403``. For a tenant's old copy under a former
product name, the table answers as the drawer's review read does: ``409``
``connector_legacy_tenant_copy``, with the way out.

The click needs a fresh sign-in, the same check as the single "Confirm as
suggested" button
(:func:`~meho_backplane.ui.routes.approvals.sign_in.console_run_auth`).
The write is
:meth:`~meho_backplane.operations.ingest.service.ReviewService.confirm_groups_as_suggested`:
one transaction, and a refusal of one group stores nothing. This step has no
REST route, no CLI command and no MCP tool.

Each tick box sends ``<check value>:<group key>``. The check value is what
the page showed; the service refuses the step when one group changed since.
A stored step fires the ``meho:review-groups-confirmed`` event
(``HX-Trigger``), so the group details that are open in the drawer load again.

The table has one more line for the imported operations of the connector
that are in no group, while one of them waits
(:mod:`~meho_backplane.operations.ingest.ungrouped_confirm`). Its tick box
sends its check value as ``ungrouped``. Opening the line loads its
operations (:func:`render_ungrouped_operations`). When none of them waits,
the section still has a link that opens that list.

A stored switch of an operation in no group answers with this table again
(:func:`render_waiting_groups` with *switched*): the list is open and comes
from the same read as the check value of the line, and no box is ticked.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse

from meho_backplane.api.v1.connectors_ingest import _legacy_tenant_copy_409
from meho_backplane.auth.operator import Operator
from meho_backplane.operations.ingest import (
    AmbiguousConnectorScopeError,
    build_connector_scope_ambiguous_detail,
)
from meho_backplane.operations.ingest.connector_copies import CopyName
from meho_backplane.operations.ingest.exceptions import (
    BuiltinConnectorWriteForbiddenError,
    ConnectorNotFoundError,
    LegacyTenantConnectorCopyError,
)
from meho_backplane.operations.ingest.group_attributes import (
    AttributesNotConfirmableError,
    ConfirmNeedsPersonError,
    ConfirmNeedsTenantAdminError,
)
from meho_backplane.operations.ingest.service import ReviewService
from meho_backplane.operations.ingest.ungrouped_confirm import BulkConfirmed
from meho_backplane.ui.auth.middleware import UISessionContext
from meho_backplane.ui.csrf import mint_csrf_token
from meho_backplane.ui.routes.approvals.sign_in import console_run_auth, fresh_sign_in_url
from meho_backplane.ui.routes.connectors.review_attributes import confirm_panel
from meho_backplane.ui.routes.connectors.review_copy import (
    copy_query,
    picked_copy,
    render_pick_copy,
)
from meho_backplane.ui.routes.connectors.review_drawer import (
    _panel_from_http_exception,
    _require_operator_role,
    _require_review_role,
    _set_csrf_cookie,
    _validate_connector_id,
)
from meho_backplane.ui.routes.connectors.review_ungrouped_rows import (
    render_ungrouped_list,
    ungrouped_rows_context,
)
from meho_backplane.ui.templating import get_templates

__all__ = [
    "GROUPS_CONFIRMED_EVENT",
    "GROUP_CONFIRMED_EVENT",
    "SwitchedInNoGroup",
    "render_ungrouped_operations",
    "render_waiting_groups",
    "submit_bulk_confirm",
]


#: The event a stored single-group confirmation fires; the table loads again.
GROUP_CONFIRMED_EVENT = "meho:review-group-confirmed"

#: The event a stored bulk confirmation fires; open group details load again.
GROUPS_CONFIRMED_EVENT = "meho:review-groups-confirmed"

#: Where a person goes back to after signing in again.
_RETURN_TO = "/ui/connectors/registry"

#: Where a panel of a bulk confirmation that stored nothing goes.
_RESULT_SLOT = "find [data-bulk-confirm-result]"

#: Refusals about the groups; the person may open the drawer, so each is shown as it is.
_GROUP_REFUSALS = (AttributesNotConfirmableError, ConfirmNeedsPersonError)

#: Refusals that tell about the connector; shown only to a person who may open the drawer.
_CONNECTOR_REFUSALS = (
    ConfirmNeedsTenantAdminError,
    BuiltinConnectorWriteForbiddenError,
    LegacyTenantConnectorCopyError,
    ConnectorNotFoundError,
)


@dataclass(frozen=True)
class SwitchedInNoGroup:
    """A stored switch of one operation in no group: the operation and the warnings of the edit."""

    op_id: str
    warnings: list[dict[str, Any]] = field(default_factory=list)


async def _read_or_panel[T](
    request: Request,
    *,
    connector_id: str,
    operator: Operator,
    read: Callable[[], Awaitable[T]],
) -> T | HTMLResponse:
    """Run *read* after the read role of the drawer; a refusal about the connector is a panel.

    The panel (ambiguous, a former product name, not found) is shown only
    to an Operator or an Admin of the tenant; anyone else gets the
    drawer's ``403``.
    """
    _validate_connector_id(connector_id)
    _require_review_role(operator, None)
    try:
        return await read()
    except AmbiguousConnectorScopeError as exc:
        _require_operator_role(operator)
        return _panel_from_http_exception(
            request,
            HTTPException(status_code=409, detail=build_connector_scope_ambiguous_detail(exc)),
            connector_id=connector_id,
        )
    except LegacyTenantConnectorCopyError as exc:
        _require_operator_role(operator)
        return _panel_from_http_exception(
            request, _legacy_tenant_copy_409(exc), connector_id=connector_id
        )
    except ConnectorNotFoundError as exc:
        _require_operator_role(operator)
        return _panel_from_http_exception(
            request, HTTPException(status_code=404, detail=str(exc)), connector_id=connector_id
        )


async def render_waiting_groups(
    request: Request,
    *,
    connector_id: str,
    session_ctx: UISessionContext,
    operator: Operator,
    can_confirm: bool,
    confirmed: BulkConfirmed | None = None,
    prefer: CopyName | None = None,
    switched: SwitchedInNoGroup | None = None,
) -> HTMLResponse:
    """Render the table of the groups of *connector_id* that still wait.

    The read role is checked as the drawer checks it. The scope, the groups,
    the line of the operations in no group and these operations come from
    one session
    (:meth:`~meho_backplane.operations.ingest.service.ReviewService.waiting_table`).
    *switched* is a switch of an operation in no group that just stored:
    the list "Operations in no group" is then open, with the operations the
    check value of the line covers, and the row of the operation shows the
    warnings of the edit.

    *confirmed* is the result of a bulk confirmation that just stored; the
    table then says what it stored. When no operation in no group waits,
    the table still opens the list "Operations in no group" while the copy
    has one, so a person can switch such an operation. *prefer* is the copy the person picked
    in the drawer; the tick boxes and URLs come from the copy the read
    loaded, and a copy under a former product name has no tick boxes,
    because MEHO never calls it. A request that names no copy of an id
    stored in more than one copy gets the ``409`` dialog that lists the copies.
    """
    if prefer is None:
        pick = await render_pick_copy(request, connector_id=connector_id, operator=operator)
        if pick is not None:
            return pick
    found = await _read_or_panel(
        request,
        connector_id=connector_id,
        operator=operator,
        read=lambda: ReviewService(operator).waiting_table(
            connector_id, operator.tenant_id, prefer=prefer
        ),
    )
    if isinstance(found, HTMLResponse):
        return found
    scope, waiting, ungrouped, operations = found
    if scope.tenant_id is not None or not operator.platform_admin:
        _require_operator_role(operator)
    stored = confirmed or BulkConfirmed(groups={})
    loaded = picked_copy(prefer, connector_id, scope.tenant_id, scope.product)
    csrf_token = mint_csrf_token(str(session_ctx.session_id))
    context: dict[str, Any] = {
        "connector_id": connector_id,
        "waiting": waiting,
        "ungrouped": ungrouped,
        "in_no_group": len(operations),
        "list_open": False,
        "unconfirmable": sum(1 for group in waiting if not group.confirmable),
        "can_confirm": can_confirm and loaded != "legacy",
        "copy_query": copy_query(loaded),
        "confirmed_groups": len(stored.groups),
        "confirmed_ops": sum(stored.groups.values()),
        "confirmed_ungrouped": stored.ungrouped,
        "csrf_token": csrf_token,
    }
    if switched is not None:
        context.update(
            await ungrouped_rows_context(connector_id, scope, operator, prefer, csrf_token),
            list_open=True,
            operations=operations,
            switched_op_id=switched.op_id,
            warnings=switched.warnings,
        )
    response = get_templates().TemplateResponse(
        request, "connectors/_review_bulk_confirm.html", context
    )
    _set_csrf_cookie(response, csrf_token)
    return response


async def render_ungrouped_operations(
    request: Request,
    *,
    connector_id: str,
    operator: Operator,
    prefer: CopyName | None = None,
) -> HTMLResponse:
    """Render the imported operations of *connector_id* in no group: the opened line.

    The read role is checked as for :func:`render_waiting_groups`. Each
    operation shows whether it is switched on, and either its stored facts
    or, when a fact is empty, what "as suggested" stores for it. *prefer*
    is the copy the person picked in the drawer. A request that names no
    copy of an id stored in more than one copy gets the ``409`` dialog that
    lists the copies.
    """
    if prefer is None:
        pick = await render_pick_copy(request, connector_id=connector_id, operator=operator)
        if pick is not None:
            return pick
    found = await _read_or_panel(
        request,
        connector_id=connector_id,
        operator=operator,
        read=lambda: ReviewService(operator).ungrouped_operations(
            connector_id, operator.tenant_id, prefer=prefer
        ),
    )
    if isinstance(found, HTMLResponse):
        return found
    scope, operations = found
    if scope.tenant_id is not None or not operator.platform_admin:
        _require_operator_role(operator)
    return await render_ungrouped_list(
        request,
        connector_id=connector_id,
        scope=scope,
        operations=operations,
        operator=operator,
        prefer=prefer,
    )


def _sign_in_message(ticked: list[str], ungrouped: list[str]) -> str:
    """The text of the panel that asks for a new sign-in; it names the ticked lines."""
    if not ungrouped:
        return (
            "Confirming groups needs a recent sign-in. Sign in again, then "
            "confirm the groups. Nothing was stored."
        )
    what = "the groups and " if ticked else ""
    return (
        f"Confirming {what}the operations in no group needs a recent sign-in. "
        f"Sign in again, then confirm {what}the operations in no group. Nothing was stored."
    )


def _parse_ticked(values: list[str]) -> dict[str, str] | None:
    """Turn the ticked ``<check value>:<group key>`` values into ``{group key: check value}``.

    ``None`` when a value has no check value or no group key, or a group
    is ticked twice with two check values: a hand-made request.
    """
    checks: dict[str, str] = {}
    for value in values:
        check, sep, group_key = value.partition(":")
        if not sep or not check or not group_key or checks.get(group_key, check) != check:
            return None
        checks[group_key] = check
    return checks


async def submit_bulk_confirm(
    request: Request,
    *,
    connector_id: str,
    ticked: list[str],
    ungrouped: list[str],
    session_ctx: UISessionContext,
    operator: Operator,
    can_confirm: bool,
    prefer: CopyName | None = None,
) -> HTMLResponse:
    """Confirm the ticked groups and the ticked line in no group, then render the table again.

    *ungrouped* holds the check value of the line of the operations in no
    group when it is ticked. The read role of the drawer is checked first. Without a fresh sign-in,
    or when MEHO refuses the step, a panel says why, and nothing is stored
    for any group. A refusal that tells about the connector is shown only
    to a person who may open the drawer. *prefer* is the copy the person
    picked in the drawer; the step stores for that copy only. A step that
    names no copy of an id stored in more than one copy is refused before
    anything is stored; the answer is the ``409`` dialog that lists the
    copies the person may act on (a platform admin with another role in the
    tenant gets the install-wide copy).
    """
    _validate_connector_id(connector_id)
    _require_review_role(operator, None)
    if await console_run_auth(operator) is None:
        return confirm_panel(
            request,
            title="Sign in again",
            message=_sign_in_message(ticked, ungrouped),
            link=fresh_sign_in_url(_RETURN_TO),
            target=_RESULT_SLOT,
        )
    checks = _parse_ticked(ticked)
    if checks is None or len(ungrouped) > 1 or "" in ungrouped:
        return confirm_panel(
            request,
            title="Not confirmed",
            message="The list of ticked lines is not valid. Open the drawer again.",
            target=_RESULT_SLOT,
        )
    try:
        confirmed = await ReviewService(operator).confirm_groups_as_suggested(
            connector_id,
            checks,
            tenant_id=operator.tenant_id,
            ungrouped_check=ungrouped[0] if ungrouped else None,
            prefer=prefer,
            one_copy_only=True,
        )
    except AmbiguousConnectorScopeError:
        pick = await render_pick_copy(
            request, connector_id=connector_id, operator=operator, refused=True
        )
        if pick is not None:
            return pick
        _require_operator_role(operator)
        return confirm_panel(
            request,
            title="Not confirmed",
            message="This connector id is stored in more than one copy. Open the drawer again.",
            target=_RESULT_SLOT,
        )
    except _CONNECTOR_REFUSALS as exc:
        _require_operator_role(operator)
        return confirm_panel(request, title="Not confirmed", message=str(exc), target=_RESULT_SLOT)
    except _GROUP_REFUSALS as exc:
        return confirm_panel(request, title="Not confirmed", message=str(exc), target=_RESULT_SLOT)
    response = await render_waiting_groups(
        request,
        connector_id=connector_id,
        session_ctx=session_ctx,
        operator=operator,
        can_confirm=can_confirm,
        confirmed=confirmed,
        prefer=prefer,
    )
    response.headers["HX-Trigger"] = GROUPS_CONFIRMED_EVENT
    return response
