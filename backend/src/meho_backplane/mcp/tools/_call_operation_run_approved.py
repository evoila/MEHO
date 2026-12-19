# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The one who asked runs an approved request once on MCP (``MCP_RUN_APPROVED_REQUEST``).

An operation whose answer has a field that only the caller gets (for
example the handoff of ``secret.handoff.export``) waits for a second
person's approval, and the approval runs nothing. The one who asked then
runs it once. On the command line and over REST that is always possible.
This module gives the same way on MCP:

``call_operation(connector_id, op_id, run_approved_request)``

* Only with the switch ``MCP_RUN_APPROVED_REQUEST`` on (off by default).
  With it off, :func:`run_approved_for_settings` leaves the input and its
  text out of ``call_operation``, so the input check refuses it.
* Only ``connector_id``, ``op_id`` and ``run_approved_request`` may be
  sent. What runs is the stored request, never new params.
* A request asked under another MCP tool profile with a connector list
  (:func:`~meho_backplane.mcp.tools._call_operation_status.request_visible_to_profile`)
  gets ``approval_request_not_found``, the answer for an unknown id. It
  writes one audit row of the caller's own, linked to no request, and
  runs nothing.
* The rest is
  :func:`~meho_backplane.operations.approved_reveal.run_approved_call_for_requester`:
  same login and tenant, the same operation, once, within the time after
  the approval. Each try writes one ``approval.requester_run`` audit row.
  A request stored with ``reveal_secret`` is refused there
  (``is_a_reveal``); it goes the reveal way.

A refused call answers ``status="denied"`` with ``extras.error_code``.
Nothing ran.
"""

from __future__ import annotations

import uuid
from typing import Any, Final

from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass
from meho_backplane.mcp.audit import write_mcp_audit_row
from meho_backplane.mcp.registry import ToolDefinition
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.mcp.tools._call_operation_status import request_visible_to_profile
from meho_backplane.operations.approval_queue import (
    ApprovalNotFoundError,
    ResultAccessForbiddenError,
    get_request,
)
from meho_backplane.operations.approved_reveal import (
    RevealFetchRefusedError,
    refused_approved_call,
    run_approved_call_for_requester,
)
from meho_backplane.operations.requester_run_text import RUN_APPROVED_REQUEST
from meho_backplane.settings import get_settings
from meho_backplane.untrusted_text import with_data_notice

__all__ = ["run_approved_for_settings", "run_approved_over_mcp"]

#: The only inputs a run of an approved request may send.
_INPUTS: Final[frozenset[str]] = frozenset({"connector_id", "op_id", RUN_APPROVED_REQUEST})

_PROPERTY: Final[dict[str, Any]] = {
    "type": "string",
    "format": "uuid",
    "description": (
        "Only when the answer of your call had `extras.requester_runs_once: "
        "true`: after the approval, send the same `connector_id` "
        "and `op_id` with this set to its `extras.approval_request_id`. MEHO "
        "runs your request once, as it was stored, and only you get the "
        "answer. A second call is refused."
    ),
}

_TOOL_TEXT: Final[str] = (
    "\n\nSome operations give a field of their answer only to the caller; "
    "their answer while they wait for approval has "
    "`extras.requester_runs_once: true`. The approval runs nothing. After it, "
    "call again with the same `connector_id` and `op_id` and "
    "`run_approved_request`: the request runs once and only you get the answer."
)


async def _outside_profile(operator: Operator, request_id: uuid.UUID) -> bool:
    """True when *request_id* is in the caller's tenant but kept for another profile.

    A refused try writes one ``approval.requester_run`` audit row of the
    caller's own, linked to no request, so the request's history shows
    nothing of it. An id that is not in the tenant is not refused here: the
    run answers it as not found.
    """
    try:
        async with get_sessionmaker()() as session:
            row = await get_request(session, tenant_id=operator.tenant_id, request_id=request_id)
    except ApprovalNotFoundError:
        return False
    if request_visible_to_profile(operator, row):
        return False
    await write_mcp_audit_row(
        event_class=AuditEventClass.APPROVAL_DECISION,
        operator=operator,
        method="APPROVAL",
        path="approval.requester_run",
        status_code=404,
        duration_ms=0.0,
        payload={"outcome": "approval_request_not_found", "asked_request_id": str(request_id)},
        audit_query=False,
    )
    return True


def run_approved_for_settings(definition: ToolDefinition) -> ToolDefinition:
    """Return ``call_operation`` with the input and its text while the switch is on.

    With ``MCP_RUN_APPROVED_REQUEST`` off, *definition* comes back unchanged.
    """
    if not get_settings().mcp_run_approved_request:
        return definition
    schema = definition.inputSchema
    properties = {**schema.get("properties", {}), RUN_APPROVED_REQUEST: _PROPERTY}
    return definition.model_copy(
        update={
            "description": definition.description + _TOOL_TEXT,
            "inputSchema": {**schema, "properties": properties},
        }
    )


async def run_approved_over_mcp(operator: Operator, arguments: dict[str, Any]) -> dict[str, Any]:
    """Run the caller's approved request named by ``run_approved_request`` once."""
    if not get_settings().mcp_run_approved_request:
        raise McpInvalidParamsError(
            f"`{RUN_APPROVED_REQUEST}` is not an input of call_operation here",
            data={"reason": "run_approved_request_off"},
        )
    extra = sorted(set(arguments) - _INPUTS)
    if extra:
        raise McpInvalidParamsError(
            f"with `{RUN_APPROVED_REQUEST}` send only `connector_id` and `op_id`; "
            f"remove: {', '.join(extra)}",
            data={"reason": "run_approved_request_extra_inputs", "inputs": extra},
        )
    try:
        request_id = uuid.UUID(str(arguments[RUN_APPROVED_REQUEST]))
    except ValueError as exc:
        raise McpInvalidParamsError(
            f"`{RUN_APPROVED_REQUEST}` must be a UUID",
            data={"reason": "run_approved_request_not_uuid"},
        ) from exc
    op_id = str(arguments.get("op_id", ""))
    if await _outside_profile(operator, request_id):
        return refused_approved_call(op_id, request_id, "approval_request_not_found")
    try:
        result = await run_approved_call_for_requester(
            operator,
            request_id,
            connector_id=str(arguments.get("connector_id", "")),
            op_id=op_id,
        )
    except ApprovalNotFoundError:
        return refused_approved_call(op_id, request_id, "approval_request_not_found")
    except ResultAccessForbiddenError:
        return refused_approved_call(op_id, request_id, "not_request_owner")
    except RevealFetchRefusedError as exc:
        return refused_approved_call(op_id, request_id, exc.code, exc.message)
    return with_data_notice(result.model_dump(mode="json"))
