# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``GET /ui/policy`` -- the tenant's policy, and the forms that change it.

The page shows:

* the agent grid: for personal agents and service agents, whether a
  ``caution`` and a ``dangerous`` call runs or waits, the outer limit of the
  install, and the stricter approvals by risk level
  (:func:`~meho_backplane.policy.model.cells_of`);
* the agent rules of the tenant's file, with their roles and connectors
  (:func:`~meho_backplane.policy.agent_rules.rules_from_document`);
* the imported files of the tenant, newest first
  (:func:`~meho_backplane.policy.service.list_history`);
* the file form (preview, then ask to import) and the explain form
  (:mod:`meho_backplane.ui.routes.policy.edit`);
* the fixed rules (:data:`~meho_backplane.policy.fixed_rules.FIXED_RULES`),
  each with its id ``floor:<id>`` and its sentence. They hold whatever the
  policy says;
* the risk-level edits: the same rows as the override report
  (:func:`~meho_backplane.api.v1.operation_overrides.load_override_rows`,
  which calls :func:`~meho_backplane.operations.op_policy.list_overrides`).

The page itself changes nothing: an import waits for approval. When a
stored part of the policy cannot be read, the page says so first: every
call waits, only a Platform Admin may approve, and a Platform Admin must
store the policy again.

The checks, in this order:

1. the read floor of every console page
   (:func:`~meho_backplane.ui.auth.middleware.require_ui_operator`): a
   ``read_only`` session gets ``403 operator_required``;
2. the check of the override report
   (:func:`~meho_backplane.ui.routes.connectors.operator.resolve_operator_or_403`,
   ``tenant_admin``, a Platform Admin counts as one): anyone else gets
   ``403``. The forms ask the same two checks.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from meho_backplane.api.v1.operation_overrides import load_override_rows
from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations.approval_queue import load_approve_policy
from meho_backplane.policy import fixed_rules
from meho_backplane.policy.agent_rules import read_rules_from_document
from meho_backplane.policy.model import AGENT_COLUMNS, CELL_LEVELS, cells_of
from meho_backplane.policy.service import KEEP_REVISIONS, builtin_install_document, list_history
from meho_backplane.policy.store import _documents
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_operator
from meho_backplane.ui.csrf import mint_csrf_token
from meho_backplane.ui.routes.approvals.render import set_csrf_cookie
from meho_backplane.ui.routes.policy.edit import (
    POLICY_NEEDS_ADMIN,
    explain_form,
    import_file,
    preview_file,
    resolve_policy_admin,
)
from meho_backplane.ui.templating import get_templates

__all__ = ["POLICY_NEEDS_ADMIN", "build_policy_router"]

_require_operator_dep = Depends(require_ui_operator)


async def _policy_page(
    request: Request,
    session_ctx: UISessionContext = _require_operator_dep,
) -> HTMLResponse:
    """Render the page, after the checks of the module docstring."""
    operator = await resolve_policy_admin(request, session_ctx)
    rows = await load_override_rows(operator, reduced_approval=False)
    # A stored part that cannot be read: the place in words, else "".
    not_readable = (await load_approve_policy(operator.tenant_id)).not_readable_in()
    csrf_token = mint_csrf_token(str(session_ctx.session_id))
    response = get_templates().TemplateResponse(
        request,
        "policy/index.html",
        {
            **await _stored_policy(operator),
            "csrf_token": csrf_token,
            "active_surface": "policy",
            "fixed_rules": [
                (f"floor:{rule_id}", sentence)
                for rule_id, sentence in fixed_rules.FIXED_RULES.items()
            ],
            "rows": [row.model_dump() for row in rows],
            "policy_not_readable": not_readable,
        },
    )
    set_csrf_cookie(response, csrf_token)
    return response


async def _stored_policy(operator: Operator) -> dict[str, Any]:
    """The agent grid, the agent rules and the imported files of the tenant."""
    async with get_sessionmaker()() as session:
        install, tenant = await _documents(session, operator.tenant_id)
        history = await list_history(
            session, scope="tenant", tenant_id=operator.tenant_id, limit=KEEP_REVISIONS
        )
    install_document = install.document if install is not None else builtin_install_document()
    tenant_document = tenant.document if tenant is not None else None
    cells, limits, stricter = cells_of(install_document, tenant_document)
    agent_rules, agent_rules_mistakes = read_rules_from_document(tenant_document)
    if stricter.not_readable:
        cells, _, _ = cells_of(builtin_install_document(), None)
    return {
        "grid": [
            (column, [cells.cell(column, level) for level in CELL_LEVELS], getattr(limits, column))
            for column in AGENT_COLUMNS
        ],
        "grid_levels": CELL_LEVELS,
        "stricter_levels": dict(stricter.levels),
        "agent_rules": agent_rules,
        "agent_rules_error": (
            "The stored rules for agents cannot be read, so no agent rule applies. "
            "Import a readable tenant policy file again."
            if agent_rules_mistakes
            else ""
        ),
        "history": history,
    }


def build_policy_router() -> APIRouter:
    """Construct the policy page router (a factory, like its siblings)."""
    router = APIRouter(tags=["ui-policy"])
    routes: list[tuple[str, Any, str]] = [
        ("/ui/policy", _policy_page, "GET"),
        ("/ui/policy/file/preview", preview_file, "POST"),
        ("/ui/policy/file/import", import_file, "POST"),
        ("/ui/policy/explain", explain_form, "POST"),
    ]
    for path, endpoint, method in routes:
        router.add_api_route(
            path,
            endpoint,
            methods=[method],
            response_class=HTMLResponse,
            # HTML for the browser; it stays out of the API file and the Go client.
            include_in_schema=False,
        )
    return router
