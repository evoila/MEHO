# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The two "high risk" buttons of the target edit window.

``POST /ui/connectors/{name}/high-risk/mark`` asks to set the mark, and
``POST /ui/connectors/{name}/high-risk/unmark`` asks to take it off, with a
written reason. Each makes the same operation call as the command line and
MCP: a preview first, then ``targets.mark_high_risk`` or
``targets.unmark_high_risk`` with the hash of that preview
(:mod:`meho_backplane.connectors.targets.high_risk_ops`). Nothing runs at
once: the call waits for approval like every other call of these
operations, and the answer links to the approval request.

The policy gate decides who may ask. The route of the set is open to a
tenant admin who is a person, like the edit window the buttons are in. The
route of the take-off is also open to a Platform Admin with a lower role in
the tenant: that role does not limit a take-off. A refusal of the gate (for
example a take-off asked by a person who is not a Platform Admin) comes
back as one sentence.

The target is found by its name in the tenant of the session (404 for an
unknown name or one of another tenant). The form also sends the id of the
target the window shows. When the name now belongs to another target (the
shown one was deleted or renamed, and another one took the name), nothing
is asked and the answer says to open the target again. The call names the
target by its id.
"""

from __future__ import annotations

from typing import Any, Final

import structlog
from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.targets.high_risk_ops import (
    TARGETS_MARK_HIGH_RISK_OP_ID,
    TARGETS_UNMARK_HIGH_RISK_OP_ID,
)
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.db.engine import get_session
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.targets.resolver import resolve_target
from meho_backplane.ui.auth.human import ensure_ui_human
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_session
from meho_backplane.ui.roles import lift_ui_operator
from meho_backplane.ui.routes.connectors.operator import resolve_human_admin_or_403
from meho_backplane.ui.templating import get_templates

__all__ = ["build_high_risk_router"]

_log = structlog.get_logger(__name__)


async def _admin_or_platform_admin(request: Request) -> Operator:
    """FastAPI dependency: a person who is a tenant admin or a Platform Admin.

    The take-off needs a Platform Admin, and the role a Platform Admin has
    in the tenant does not limit it. A tenant admin who is no Platform
    Admin gets through here too: the policy gate refuses the call, and the
    answer says in one sentence who may ask.
    """
    operator = await lift_ui_operator(await require_ui_session(request))
    if operator.effective_tenant_role != TenantRole.TENANT_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="this needs a tenant admin or a Platform Admin",
        )
    ensure_ui_human(operator)
    return operator


_require_session_dep = Depends(require_ui_session)
_require_admin_dep = Depends(resolve_human_admin_or_403)
_require_admin_or_platform_admin_dep = Depends(_admin_or_platform_admin)
_get_session_dep = Depends(get_session)

_REASON_MAX: Final[int] = 500
_ID_MAX: Final[int] = 64
_NO_PREVIEW: Final[str] = "MEHO could not build the preview of this change, so nothing was asked."
_NOT_THE_SHOWN_TARGET: Final[str] = (
    "The target this window shows is no longer the target with this name. "
    "Nothing was asked. Close the window and open the target again."
)


async def _ask(
    request: Request,
    session_ctx: UISessionContext,
    operator: Operator,
    db_session: AsyncSession,
    *,
    name: str,
    shown_target_id: str,
    op_id: str,
    extra_params: dict[str, Any],
) -> HTMLResponse:
    """Preview the call, then make it with the preview hash; render what MEHO answered.

    *shown_target_id* is the id of the target the window shows. Nothing is
    asked when the target that has *name* now is another one.
    """
    target = await resolve_target(db_session, session_ctx.tenant_id, name)
    arguments: dict[str, Any] = {
        "connector_id": TARGETS_REGISTRY_CONNECTOR_ID,
        "op_id": op_id,
        "params": {"target_id": str(target.id), **extra_params},
    }
    result: dict[str, Any]
    if shown_target_id != str(target.id):
        result = {"status": "error", "error": _NOT_THE_SHOWN_TARGET}
    else:
        preview = await preview_operation(operator, arguments)
        preview_hash = preview.get("preview_hash")
        if preview.get("status") == "ok" and preview_hash:
            result = await call_operation(operator, {**arguments, "preview_hash": preview_hash})
        else:
            # A failed preview is never a call: say why, and ask for nothing.
            result = {"status": "error", "error": preview.get("error") or _NO_PREVIEW}
    extras = result.get("extras") or {}
    _log.info(
        "ui_target_high_risk_ask",
        tenant_id=str(session_ctx.tenant_id),
        operator_sub=session_ctx.operator_sub,
        target=target.name,
        op_id=op_id,
        status=result.get("status"),
        approval_request_id=extras.get("approval_request_id"),
    )
    return get_templates().TemplateResponse(
        request,
        "connectors/_high_risk_result.html",
        {
            "status": result.get("status"),
            "approval_id": extras.get("approval_request_id"),
            "error": result.get("error"),
        },
    )


async def _mark_handler(
    request: Request,
    name: str,
    target_id: str = Form(default="", max_length=_ID_MAX),
    session_ctx: UISessionContext = _require_session_dep,
    operator: Operator = _require_admin_dep,
    db_session: AsyncSession = _get_session_dep,
) -> HTMLResponse:
    """``POST /ui/connectors/{name}/high-risk/mark`` -- ask to set the mark."""
    return await _ask(
        request,
        session_ctx,
        operator,
        db_session,
        name=name,
        shown_target_id=target_id,
        op_id=TARGETS_MARK_HIGH_RISK_OP_ID,
        extra_params={},
    )


async def _unmark_handler(
    request: Request,
    name: str,
    target_id: str = Form(default="", max_length=_ID_MAX),
    reason: str = Form(default="", max_length=_REASON_MAX),
    session_ctx: UISessionContext = _require_session_dep,
    operator: Operator = _require_admin_or_platform_admin_dep,
    db_session: AsyncSession = _get_session_dep,
) -> HTMLResponse:
    """``POST /ui/connectors/{name}/high-risk/unmark`` -- ask to take the mark off."""
    return await _ask(
        request,
        session_ctx,
        operator,
        db_session,
        name=name,
        shown_target_id=target_id,
        op_id=TARGETS_UNMARK_HIGH_RISK_OP_ID,
        extra_params={"reason": reason.strip()},
    )


def build_high_risk_router() -> APIRouter:
    """The router of the two buttons. Three path parts, so no target page path matches them."""
    router = APIRouter(tags=["ui-connectors"])
    router.add_api_route(
        "/ui/connectors/{name}/high-risk/mark",
        _mark_handler,
        methods=["POST"],
        name="ui_connectors_high_risk_mark",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/connectors/{name}/high-risk/unmark",
        _unmark_handler,
        methods=["POST"],
        name="ui_connectors_high_risk_unmark",
        response_class=HTMLResponse,
    )
    return router
