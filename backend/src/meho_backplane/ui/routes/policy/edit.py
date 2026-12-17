# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The forms of the policy page: preview and import a file, and explain one call.

* ``POST /ui/policy/file/preview`` -- the mistakes and the diff of an
  uploaded tenant policy file. Writes nothing.
* ``POST /ui/policy/file/import`` -- asks to import the same file. The
  request waits for approval in the approvals window
  (the ``policy.apply`` operation), as ``POST /api/v1/policy/import``
  does. A file can loosen the policy, so the request needs a fresh sign-in
  (:func:`~meho_backplane.ui.routes.approvals.sign_in.console_run_auth`);
  without one the answer links to a new sign-in and nothing is asked.
* ``POST /ui/policy/explain`` -- why one call runs, waits or is denied,
  with the stored policy (:func:`~meho_backplane.policy.explain.explain_call`).
  Runs nothing.

Each form needs a tenant admin (or a Platform Admin, who counts as one).
Preview and import also need a person, like the REST import route. The
console middleware checks the CSRF token of every POST. The forms answer
200 with the result or the reason, so htmx shows it.
"""

from __future__ import annotations

import base64
from typing import Any, Final

import structlog
from fastapi import Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from starlette.datastructures import UploadFile

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.policy.apply import POLICY_APPLY_OP_ID
from meho_backplane.connectors.policy.classify import POLICY_REGISTRY_CONNECTOR_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.policy.document import MAX_POLICY_BYTES
from meho_backplane.policy.explain import CallQuestion, explain_call
from meho_backplane.policy.explain_asker import ExplainInputError, Principal, what_if_operator
from meho_backplane.policy.service import NO_CHANGE, PolicyPlan, build_plan
from meho_backplane.policy.store import InvalidStoredPolicyError
from meho_backplane.ui.auth.human import ensure_ui_human
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_operator
from meho_backplane.ui.routes.approvals.sign_in import console_run_auth, fresh_sign_in_url
from meho_backplane.ui.routes.connectors.operator import resolve_operator_or_403
from meho_backplane.ui.templating import get_templates

__all__ = [
    "POLICY_NEEDS_ADMIN",
    "explain_form",
    "import_file",
    "preview_file",
    "resolve_policy_admin",
]

#: The 403 text of the policy page and its forms for a person who is not a tenant admin.
POLICY_NEEDS_ADMIN = "The policy page needs the tenant_admin role."

_require_operator_dep = Depends(require_ui_operator)
_MAX_FORM_PART_BYTES: Final[int] = MAX_POLICY_BYTES * 4 // 3 + 1024
_NO_FILE: Final[str] = "Choose a policy file first."
_TOO_LARGE: Final[str] = f"The file is larger than {MAX_POLICY_BYTES // 1024} KiB."


async def resolve_policy_admin(request: Request, session_ctx: UISessionContext) -> Operator:
    """The person of the session when a tenant admin, else 403 :data:`POLICY_NEEDS_ADMIN`.

    The check of the override report
    (:func:`~meho_backplane.ui.routes.connectors.operator.resolve_operator_or_403`).
    """
    try:
        return await resolve_operator_or_403(request, session_ctx)
    except HTTPException as exc:
        if exc.status_code != 403:
            raise
        raise HTTPException(status_code=403, detail=POLICY_NEEDS_ADMIN) from exc


def _bind(op_id: str, op_class: str) -> None:
    structlog.contextvars.bind_contextvars(
        audit_op_id=op_id, audit_op_class=op_class, row_is_audit_query=False
    )


async def _read_file(request: Request) -> bytes | str:
    """The bytes of the upload field or of the import form's base64 field, or a refusal."""
    form = await request.form(max_files=1, max_fields=4, max_part_size=_MAX_FORM_PART_BYTES)
    upload = form.get("file")
    content: bytes = b""
    if isinstance(upload, UploadFile) and upload.filename:
        content = await upload.read(MAX_POLICY_BYTES + 1)
    elif isinstance(encoded := form.get("file_b64"), str) and encoded:
        try:
            content = base64.b64decode(encoded, validate=True)
        except ValueError:
            return _NO_FILE
    if not content:
        return _NO_FILE
    return _TOO_LARGE if len(content) > MAX_POLICY_BYTES else content


async def _plan(operator: Operator, content: bytes) -> PolicyPlan:
    async with get_sessionmaker()() as session:
        return await build_plan(
            session,
            scope="tenant",
            tenant_id=operator.tenant_id,
            content=content,
            custom_policy=True,
        )


def _result(request: Request, context: dict[str, Any]) -> HTMLResponse:
    empty = dict.fromkeys(("error", "requested", "plan", "file_b64", "message", "sign_in_url"))
    return get_templates().TemplateResponse(
        request, "policy/_file_result.html", {**empty, **context}
    )


async def preview_file(
    request: Request, session_ctx: UISessionContext = _require_operator_dep
) -> HTMLResponse:
    """The mistakes, warnings and diff of the uploaded file. Writes nothing."""
    operator = await resolve_policy_admin(request, session_ctx)
    ensure_ui_human(operator)
    _bind("policy.file.preview", "read")
    content = await _read_file(request)
    if isinstance(content, str):
        return _result(request, {"error": content})
    plan = await _plan(operator, content)
    return _result(
        request,
        {"plan": plan, "file_b64": base64.b64encode(content).decode("ascii")},
    )


async def import_file(
    request: Request, session_ctx: UISessionContext = _require_operator_dep
) -> HTMLResponse:
    """Ask to import the file; the request waits for approval."""
    operator = await resolve_policy_admin(request, session_ctx)
    ensure_ui_human(operator)
    _bind("policy.file.import", "write")
    content = await _read_file(request)
    if isinstance(content, str):
        return _result(request, {"error": content})
    if await console_run_auth(operator) is None:
        structlog.contextvars.bind_contextvars(audit_outcome="refused")
        return _result(
            request,
            {
                "error": "Asking for an import needs a fresh sign-in.",
                "sign_in_url": fresh_sign_in_url("/ui/policy"),
            },
        )
    plan = await _plan(operator, content)
    if plan.mistakes or plan.no_change:
        if plan.mistakes:
            structlog.contextvars.bind_contextvars(audit_outcome="refused")
        return _result(request, {"plan": plan, "message": NO_CHANGE if plan.no_change else None})
    result = await dispatch(
        operator=operator,
        connector_id=POLICY_REGISTRY_CONNECTOR_ID,
        op_id=POLICY_APPLY_OP_ID,
        target=None,
        params={
            "scope": "tenant",
            "file": content.decode("utf-8"),
            "file_sha256": plan.file_sha256,
            "based_on": plan.based_on,
        },
    )
    if result.status != "awaiting_approval":
        structlog.contextvars.bind_contextvars(audit_outcome="refused")
        return _result(
            request, {"error": result.error or f"MEHO refused the import ({result.status})."}
        )
    return _result(request, {"requested": result.extras.get("approval_request_id")})


async def explain_form(
    request: Request,
    connector_id: str = Form(min_length=1, max_length=256),
    op_id: str = Form(min_length=1, max_length=512),
    target: str = Form(default="", max_length=256),
    groups: str = Form(default="", max_length=512),
    principal: Principal = Form(default="person"),
    session_ctx: UISessionContext = _require_operator_dep,
) -> HTMLResponse:
    """Why one call runs, waits or is denied: for yourself, or for login groups."""
    operator = await resolve_policy_admin(request, session_ctx)
    _bind("policy.explain", "read")
    group_list = [g.strip() for g in groups.split(",") if g.strip()]
    context: dict[str, Any] = {"error": None, "answer": None}
    try:
        asker = operator
        if not group_list and principal != "person":
            raise ExplainInputError("An agent or a service needs login groups.")
        if group_list:
            asker = what_if_operator(operator, groups=group_list, principal=principal, via=None)
        context["answer"] = await explain_call(
            CallQuestion(
                asker=asker,
                me=not group_list,
                connector_id=connector_id.strip(),
                op_id=op_id.strip(),
                groups=tuple(group_list),
                target=target.strip() or None,
            )
        )
    except (ExplainInputError, InvalidStoredPolicyError) as exc:
        context["error"] = str(exc)
    return get_templates().TemplateResponse(request, "policy/_explain_result.html", context)
