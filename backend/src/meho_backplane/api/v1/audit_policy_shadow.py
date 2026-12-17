# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``GET /api/v1/audit/policy-shadow`` -- the result of a shadow run of the policy evaluator.

An earlier release could compare the old policy evaluator's
answer with the answer in force and keep the result
(:mod:`meho_backplane.policy.shadow_results`). This route answers, for a
time range, the three counts per kind (compared, differed, failed) and one
page of the stored differences, newest first. ``next_cursor`` reads the
next page.

Same rights as the audit routes in :mod:`meho_backplane.api.v1.audit`:
``operator`` role minimum, tenant from the JWT, and a machine login reads
only the counts and differences of its own calls
(:func:`~meho_backplane.audit_query.own_rows_sub`). The request is
audited as an aggregate-only audit query.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict

from meho_backplane.audit_query import (
    DurationParseError,
    InvalidCursorError,
    decode_cursor,
    encode_cursor,
    own_rows_sub,
    parse_duration,
)
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import require_role
from meho_backplane.policy.shadow_results import ShadowCounts, read_results

__all__ = ["PolicyShadowCounts", "PolicyShadowDifferenceView", "PolicyShadowResult", "router"]

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])

_require_operator = Depends(require_role(TenantRole.OPERATOR, reads_only=True))


class PolicyShadowCounts(BaseModel):
    """The three counts of one kind.

    ``compared`` is the number of answers the evaluator compared with the
    answer in force. Read it first: ``differed`` = 0 means "no difference"
    only when ``compared`` is above 0. ``failed`` is the number of compares
    that broke before an answer.
    """

    model_config = ConfigDict(frozen=True)

    compared: int = 0
    differed: int = 0
    failed: int = 0


class PolicyShadowDifferenceView(BaseModel):
    """One stored difference. It holds no parameter value and no secret.

    ``kind`` is ``call`` or ``approval``. For a call the answers are
    ``run``, ``wait`` or ``deny``; for an approval ``may_approve`` or
    ``may_not_approve``. ``today_answer`` is the answer in force.
    ``shadow_rule`` is the evaluator's rule as ``<source>:<rule id>``.
    ``caller_kind`` is ``user``, ``agent``, ``service`` or ``runner``.
    """

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    occurred_at: datetime
    kind: str
    caller_kind: str
    connector_id: str | None
    op_id: str
    today_answer: str
    shadow_answer: str
    shadow_rule: str


class PolicyShadowResult(BaseModel):
    """200 body for ``GET /api/v1/audit/policy-shadow``.

    ``since`` and ``until`` are the counted range, in whole hours: the
    request's ``since`` moved back and ``until`` moved forward to the start
    of an hour. ``calls`` and ``approvals`` hold the counts of each kind,
    for the whole range. ``differences`` lists one page of up to ``limit``
    differences of the range, newest first; ``calls.differed +
    approvals.differed`` is how many there are in all. ``next_cursor`` is
    ``null`` on the last page; else send it back as ``cursor`` to read the
    next page. Every time carries its UTC offset.
    """

    model_config = ConfigDict(frozen=True)

    since: datetime
    until: datetime
    calls: PolicyShadowCounts
    approvals: PolicyShadowCounts
    differences: list[PolicyShadowDifferenceView]
    next_cursor: str | None = None


def _utc(moment: datetime) -> datetime:
    """*moment* with its UTC offset; a time read back with no zone is UTC."""
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def _counts(counts: ShadowCounts | None) -> PolicyShadowCounts:
    if counts is None:
        return PolicyShadowCounts()
    return PolicyShadowCounts(
        compared=counts.compared, differed=counts.differed, failed=counts.failed
    )


@router.get("/policy-shadow", response_model=PolicyShadowResult)
async def policy_shadow(
    since: str = Query(default="24h", max_length=32),
    until: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=100, ge=1, le=1000),
    cursor: str | None = Query(default=None, max_length=256),
    operator: Operator = _require_operator,
) -> PolicyShadowResult:
    """The counts and differences of a shadow run in a time range, tenant-scoped.

    *since* and *until* take ``24h`` / ``7d`` or an ISO-8601 time; *until*
    is now when not set. *cursor* is the ``next_cursor`` of the page before.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id="meho.audit.query",
        audit_op_class="audit_query",
        row_is_audit_query=True,
    )
    now = datetime.now(UTC)
    try:
        since_at = parse_duration(since, now=now)
        until_at = parse_duration(until, now=now) if until is not None else now
    except DurationParseError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if until_at < since_at:
        raise HTTPException(status_code=400, detail="until is before since")
    try:
        after = decode_cursor(cursor) if cursor is not None else None
    except InvalidCursorError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    result = await read_results(
        tenant_id=operator.tenant_id,
        since=since_at,
        until=until_at,
        owner_sub=own_rows_sub(operator),
        limit=limit,
        after=after,
    )
    structlog.contextvars.bind_contextvars(audit_row_count=len(result.differences))
    return PolicyShadowResult(
        since=_utc(result.since),
        until=_utc(result.until),
        calls=_counts(result.counts.get("call")),
        approvals=_counts(result.counts.get("approval")),
        differences=[
            PolicyShadowDifferenceView(
                id=row.id,
                occurred_at=_utc(row.occurred_at),
                kind=row.kind,
                caller_kind=row.caller_kind,
                connector_id=row.connector_id,
                op_id=row.op_id,
                today_answer=row.today_answer,
                shadow_answer=row.shadow_answer,
                shadow_rule=row.shadow_rule,
            )
            for row in result.differences
        ],
        next_cursor=encode_cursor(result.next_page) if result.next_page is not None else None,
    )
