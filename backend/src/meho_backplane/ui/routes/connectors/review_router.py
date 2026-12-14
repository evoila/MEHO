# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Route registration for the connector **review drawer** (Task #1887).

Thin wrappers that parse FastAPI params + resolve the role dependency,
then hand off to the render / submit helpers in
:mod:`~meho_backplane.ui.routes.connectors.review_drawer`. Split from the
render logic (the ``forms.py`` / ``forms_router.py`` precedent) so neither
module exceeds the chassis ~600-line cap and the helpers stay
unit-testable without a FastAPI :class:`Request` fixture.

Route inventory::

    GET   /ui/connectors/registry/{connector_id}/review
    GET   /ui/connectors/registry/{connector_id}/review/groups/{group_key}
    GET   /ui/connectors/registry/{connector_id}/review/waiting-groups
    GET   /ui/connectors/registry/{connector_id}/review/ungrouped
    POST  /ui/connectors/registry/{connector_id}/review/groups/{group_key}/confirm-attributes
    POST  /ui/connectors/registry/{connector_id}/review/confirm-groups
    PATCH /ui/connectors/registry/{connector_id}/review/operation

The two ``GET`` reads are **operator-level** via
:func:`~meho_backplane.ui.routes.connectors.operator.resolve_role_probe`
(soft-hide of the edit controls -- the read drawer renders for any
operator, with the per-op edit affordances hidden from non-admins). The
``PATCH`` per-op edit is **tenant_admin-gated** via
:func:`~meho_backplane.ui.routes.connectors.operator.resolve_operator_or_403`
(403 for an operator), mirroring the REST ``edit_op_endpoint``'s
``_require_admin`` gate.

Route-ordering contract (first-match-wins)
------------------------------------------

``connector_id`` (``<impl_id>-<version>``) and ``group_key`` (snake_case,
max 64) are slash-free, so they use plain string path params. No route
takes an op id in its path: the per-op PATCH reads it from the required
form field ``op_id`` of the row, so an op id with a ``./``, a ``//`` or a
``%2F`` in it reaches the server as the row has it. The audit row of the
request names the connector and the op id
(:func:`~meho_backplane.ui.routes.connectors.review_drawer.name_op_in_audit_row`).

The umbrella :func:`~meho_backplane.ui.routes.connectors.build_router`
includes this router **before** the ``GET /ui/connectors/{name}`` detail
catch-all (so the literal ``registry`` segment is never captured as a
target ``name``). The ``.../review`` and ``.../review/operation`` routes
carry literal segments after ``{connector_id}``, so they are unambiguous
against the registry-actions router's ``.../{connector_id}/enable`` etc.
siblings -- but ``review`` is registered alongside them under the same
``/ui/connectors/registry/{connector_id}/`` prefix, so the include order
keeps the whole family ahead of the bare detail route.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.operations.ingest.connector_copies import CopyName
from meho_backplane.ui.auth.middleware import (
    UISessionContext,
    require_ui_operator,
    require_ui_session,
)
from meho_backplane.ui.reason import MAX_REASON_CHARS
from meho_backplane.ui.routes.connectors.operator import (
    OperatorRoleProbe,
    resolve_operator_or_403,
    resolve_role_probe,
)
from meho_backplane.ui.routes.connectors.review_attributes import submit_confirm
from meho_backplane.ui.routes.connectors.review_bulk import (
    GROUP_CONFIRMED_EVENT,
    render_ungrouped_operations,
    render_waiting_groups,
    submit_bulk_confirm,
)
from meho_backplane.ui.routes.connectors.review_drawer import (
    CONNECTOR_ID_MAX,
    GROUP_KEY_MAX,
    _require_operator_role,
    name_op_in_audit_row,
    render_group_body,
    render_review_drawer,
    submit_op_edit,
)
from meho_backplane.ui.routes.corpus.routes import _resolve_operator

__all__ = ["build_review_router"]

#: ``custom_description`` max mirrors ``EditOpBody.custom_description``
#: (4096) so an over-long field is rejected at the schema boundary, not a
#: framework 422 on the raw form body.
_CUSTOM_DESCRIPTION_MAX = 4096

#: Module-level :class:`fastapi.Depends` closures -- ruff B008 idiom.
_require_operator_dep = Depends(require_ui_operator)
#: The review routes check the role once the scope of the import is known.
_require_session_dep = Depends(require_ui_session)
_role_probe_dep = Depends(resolve_role_probe)
_require_admin_dep = Depends(resolve_operator_or_403)
#: The copy the person picked in the drawer (``tenant``, ``builtin``,
#: ``legacy``): the ``prefer`` value of the REST review read. Left out, an id
#: stored in more than one copy answers ``409``.
_prefer_query = Query(default=None)


async def _drawer_handler(
    request: Request,
    connector_id: str,
    session_ctx: UISessionContext = _require_session_dep,
    role_probe: OperatorRoleProbe = _role_probe_dep,
    prefer: CopyName | None = _prefer_query,
) -> HTMLResponse:
    """``GET .../{connector_id}/review`` -- the drawer shell (lazy accordion)."""
    operator = await _resolve_operator(session_ctx)
    return await render_review_drawer(
        request,
        connector_id=connector_id,
        session_ctx=session_ctx,
        operator=operator,
        is_tenant_admin=role_probe.is_tenant_admin,
        prefer=prefer,
    )


async def _group_body_handler(
    request: Request,
    connector_id: str,
    group_key: str,
    session_ctx: UISessionContext = _require_session_dep,
    role_probe: OperatorRoleProbe = _role_probe_dep,
    prefer: CopyName | None = _prefer_query,
) -> HTMLResponse:
    """``GET .../{connector_id}/review/groups/{group_key}`` -- one group's ops."""
    operator = await _resolve_operator(session_ctx)
    return await render_group_body(
        request,
        connector_id=connector_id,
        group_key=group_key,
        session_ctx=session_ctx,
        operator=operator,
        is_tenant_admin=role_probe.is_tenant_admin,
        prefer=prefer,
    )


async def _edit_handler(
    request: Request,
    connector_id: str,
    # The op id of the row, as a form field: never a part of the path. It
    # is required: a request without it names no operation and gets 422.
    op_id: str = Form(min_length=1),
    # ``Form(default=None)`` (not ``Form(...)``) so an omitted field flows
    # to the handler as "no edit to this field" rather than tripping
    # FastAPI's own raw-body 422 -- the review drawer owns the per-field
    # semantics (an empty body is rejected by the REST handler's own "at
    # least one field" rule, surfaced as a panel).
    custom_description: str | None = Form(default=None, max_length=_CUSTOM_DESCRIPTION_MAX),
    safety_level: str | None = Form(default=None),
    # The two toggles are read as TEXT, not ``bool``: FastAPI 0.147+ turns
    # an omitted ``bool`` form field into ``False`` (unchecked-checkbox
    # semantics), which would make a risk-level-only edit also clear the
    # approval flag and disable the op. Each micro-form sends only its own
    # field, so "omitted" must stay "no edit" (``None``).
    requires_approval: str | None = Form(default=None),
    is_enabled: str | None = Form(default=None),
    # #4711: the reason a platform admin gives for turning approval off.
    reason: str | None = Form(default=None, max_length=MAX_REASON_CHARS),
    session_ctx: UISessionContext = _require_operator_dep,
    operator: Operator = _require_admin_dep,
    prefer: CopyName | None = _prefer_query,
) -> HTMLResponse:
    """``PATCH .../{connector_id}/review/operation`` -- one per-op edit."""
    # FastAPI hands an EMPTY form value (``requires_approval=``) to the
    # handler as ``None``, the same as an omitted field. The raw form
    # (already parsed and cached by Starlette) tells the two apart, so an
    # empty toggle is refused instead of being read as "no edit".
    form = await request.form()
    return await submit_op_edit(
        request,
        connector_id=connector_id,
        op_id=op_id,
        custom_description=custom_description,
        safety_level=safety_level,
        requires_approval=_parse_flag(
            requires_approval,
            submitted="requires_approval" in form,
            field="requires_approval",
        ),
        is_enabled=_parse_flag(is_enabled, submitted="is_enabled" in form, field="is_enabled"),
        session_ctx=session_ctx,
        operator=operator,
        reason=reason,
        prefer=prefer,
    )


async def _confirm_handler(
    request: Request,
    connector_id: str,
    group_key: str,
    session_ctx: UISessionContext = _require_session_dep,
    role_probe: OperatorRoleProbe = _role_probe_dep,
    prefer: CopyName | None = _prefer_query,
) -> HTMLResponse:
    """``POST .../{connector_id}/review/groups/{group_key}/confirm-attributes``.

    "Confirm as suggested": on success the group body renders again with
    the new mark, and the ``meho:review-group-confirmed`` event loads the
    "not confirmed" table again; otherwise a panel says why nothing was
    stored. The read role of the drawer is checked first, and a refusal
    that tells about the connector is shown only to a person who may open
    the drawer. The REST handler checks the role against the group's scope.
    """
    operator = await _resolve_operator(session_ctx)
    if not 0 < len(connector_id) <= CONNECTOR_ID_MAX or not 0 < len(group_key) <= GROUP_KEY_MAX:
        raise HTTPException(status_code=404, detail="group not found")
    _require_operator_role(operator)
    panel = await submit_confirm(
        request,
        connector_id=connector_id,
        group_key=group_key,
        operator=operator,
        prefer=prefer,
    )
    if panel is not None:
        return panel
    response = await render_group_body(
        request,
        connector_id=connector_id,
        group_key=group_key,
        session_ctx=session_ctx,
        operator=operator,
        is_tenant_admin=role_probe.is_tenant_admin,
        prefer=prefer,
    )
    response.headers["HX-Trigger"] = GROUP_CONFIRMED_EVENT
    return response


def _can_confirm(operator: Operator) -> bool:
    """Show the tick boxes to an Admin of the tenant; a platform admin counts as one.

    The service checks the role against the group's scope on the click.
    """
    return operator.effective_tenant_role is TenantRole.TENANT_ADMIN


async def _waiting_groups_handler(
    request: Request,
    connector_id: str,
    session_ctx: UISessionContext = _require_session_dep,
    prefer: CopyName | None = _prefer_query,
) -> HTMLResponse:
    """``GET .../{connector_id}/review/waiting-groups`` -- the "not confirmed" table."""
    operator = await _resolve_operator(session_ctx)
    return await render_waiting_groups(
        request,
        connector_id=connector_id,
        session_ctx=session_ctx,
        operator=operator,
        can_confirm=_can_confirm(operator),
        prefer=prefer,
    )


async def _ungrouped_handler(
    request: Request,
    connector_id: str,
    session_ctx: UISessionContext = _require_session_dep,
    prefer: CopyName | None = _prefer_query,
) -> HTMLResponse:
    """``GET .../{connector_id}/review/ungrouped`` -- the imported operations in no group."""
    operator = await _resolve_operator(session_ctx)
    return await render_ungrouped_operations(
        request, connector_id=connector_id, operator=operator, prefer=prefer
    )


async def _bulk_confirm_handler(
    request: Request,
    connector_id: str,
    session_ctx: UISessionContext = _require_session_dep,
    prefer: CopyName | None = _prefer_query,
) -> HTMLResponse:
    """``POST .../{connector_id}/review/confirm-groups`` -- confirm the ticked lines.

    The route checks the read role of the drawer first. The service checks
    the person, the role and every ticked group before it stores anything.
    The ticked groups and the ticked line of the operations in no group
    are read from the form, so this route takes no dependency that FastAPI
    could read as the body. The picked copy comes in the query string.
    """
    operator = await _resolve_operator(session_ctx)
    form = await request.form()
    return await submit_bulk_confirm(
        request,
        connector_id=connector_id,
        ticked=[value for value in form.getlist("group") if isinstance(value, str)],
        ungrouped=[value for value in form.getlist("ungrouped") if isinstance(value, str)],
        session_ctx=session_ctx,
        operator=operator,
        can_confirm=_can_confirm(operator),
        prefer=prefer,
    )


def _parse_flag(value: str | None, *, submitted: bool, field: str) -> bool | None:
    """Turn a toggle's submitted text into a flag; an omitted field is ``None``.

    ``None`` means "do not change this field" all the way down to
    :func:`~meho_backplane.operations.ingest._internals.apply_op_overrides`.
    The row template submits exactly ``"true"`` / ``"false"``; anything
    else -- including an empty value, which FastAPI delivers as ``None``
    while *submitted* is true -- is a hand-crafted request and is refused
    with 422.
    """
    if not submitted:
        return None
    if value == "true":
        return True
    if value == "false":
        return False
    raise HTTPException(
        status_code=422,
        detail=f"{field} must be 'true' or 'false', got {value or ''!r}",
    )


def build_review_router() -> APIRouter:
    """Construct the review-drawer :class:`APIRouter`.

    Factory function (not a module-level constant) so a test app can build
    parallel routers without shared route state -- the list / detail /
    corpus / registry router convention. The two reads gate on
    ``operator`` (soft-hide); the PATCH gates on ``tenant_admin`` and
    reads the op id from the form. The include order in
    :func:`~meho_backplane.ui.routes.connectors.build_router` registers
    this router before the ``GET /ui/connectors/{name}`` detail catch-all
    (first-match-wins) so the literal ``registry`` segment is never
    captured as a target ``name``.
    """
    router = APIRouter(tags=["ui-connectors"])
    router.add_api_route(
        "/ui/connectors/registry/{connector_id}/review",
        _drawer_handler,
        methods=["GET"],
        name="ui_connectors_registry_review",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/connectors/registry/{connector_id}/review/groups/{group_key}",
        _group_body_handler,
        methods=["GET"],
        name="ui_connectors_registry_review_group",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/connectors/registry/{connector_id}/review/groups/{group_key}/confirm-attributes",
        _confirm_handler,
        methods=["POST"],
        name="ui_connectors_registry_review_group_confirm",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/connectors/registry/{connector_id}/review/waiting-groups",
        _waiting_groups_handler,
        methods=["GET"],
        name="ui_connectors_registry_review_waiting_groups",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/connectors/registry/{connector_id}/review/ungrouped",
        _ungrouped_handler,
        methods=["GET"],
        name="ui_connectors_registry_review_ungrouped",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/connectors/registry/{connector_id}/review/confirm-groups",
        _bulk_confirm_handler,
        methods=["POST"],
        name="ui_connectors_registry_review_confirm_groups",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/connectors/registry/{connector_id}/review/operation",
        _edit_handler,
        methods=["PATCH"],
        name="ui_connectors_registry_op_edit",
        response_class=HTMLResponse,
        dependencies=[Depends(name_op_in_audit_row)],
    )
    return router
