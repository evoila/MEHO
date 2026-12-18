# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Wrapping a connector's success and mapping a result to an HTTP status.

Part of :mod:`meho_backplane.operations._errors`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal
from uuid import UUID

from meho_backplane.connectors import OperationResult, ResultHandle


def wrap_ok_result(
    op_id: str,
    payload: Any,
    duration_ms: float,
    handle: ResultHandle | None,
    extras: Mapping[str, Any] | None = None,
    audit_id: UUID | None = None,
    delivery: Literal["complete", "partial", "unavailable"] | None = "complete",
) -> OperationResult:
    """Build a successful :class:`OperationResult` from a reducer's output.

    :class:`OperationResult.result` is typed ``dict[str, Any] |
    list[Any] | None``; scalars are wrapped in a single-key
    ``{"value": ...}`` dict so the contract stays honest. The
    :class:`ResultHandle` (when non-None) lands on the dedicated
    :attr:`OperationResult.handle` field — T6 (#397) promoted it from
    the ``extras`` stash T5 used to surface it.

    *extras* carries envelope-extension fields the dispatcher computes on
    the success path -- currently the dispatch-time target-activity
    advisory (#2550) and the checks-alert advisory (#2718). ``None``
    leaves the frozen model's ``{}`` default intact.
    """
    if payload is None or isinstance(payload, (dict, list)):
        result_value: dict[str, Any] | list[Any] | None = payload
    else:
        result_value = {"value": payload}
    return OperationResult(
        status="ok",
        op_id=op_id,
        result=result_value,
        duration_ms=duration_ms,
        handle=handle,
        audit_id=audit_id,
        delivery=delivery,
        extras=extras if extras is not None else {},
    )


def status_code_for_result(result_status: str) -> int:
    """Map a dispatcher ``result_status`` to a synthetic HTTP-shaped status code.

    The ``audit_log.status_code`` column is NOT NULL :class:`int` --
    optimised for the HTTP middleware path. The dispatcher contract is
    not HTTP, so the dispatcher synthesises one: ``200`` for ok (and for
    ``already_resumed`` -- the exactly-one-resumer no-op #2293, a benign
    "executed elsewhere", not a failure), ``202`` for awaiting approval /
    pending (accepted but not yet executed — the agent needs-approval
    path), ``403`` for denied, ``429`` for rate_limited (over a
    per-principal dispatch limit, #3500), ``500`` for error. The synthetic values
    are not surfaced to operators; the canonical signal lives in
    ``payload["result_status"]`` on the audit row.
    """
    if result_status == "ok":
        return 200
    if result_status == "already_resumed":
        return 200
    if result_status == "awaiting_approval":
        return 202
    if result_status == "denied":
        return 403
    if result_status == "rate_limited":
        return 429
    if result_status == "pending":
        return 202
    if result_status == "not_found":
        return 404
    return 500
