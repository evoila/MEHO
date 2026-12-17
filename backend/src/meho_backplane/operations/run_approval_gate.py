# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The call-time check of run approvals (#4126).

The policy gate calls :func:`consult_and_record_run_approval` for a service
principal whose call would wait for approval and that no standing grant
covers. The rules are in :mod:`meho_backplane.operations.run_approvals`.
A run approval whose approver is blocked in its tenant covers no call
(:func:`~meho_backplane.auth.principal_block.is_principal_blocked`, read
from the database with no copy); this holds also for a block that did not
revoke it.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Any

import structlog
from sqlalchemy import Select, select

from meho_backplane.auth.caller_record import caller_columns
from meho_backplane.auth.current_tenant import tenant_role_source_payload
from meho_backplane.auth.operator import Operator
from meho_backplane.auth.principal_block import is_principal_blocked
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass, AuditLog, EndpointDescriptor, RunApproval
from meho_backplane.op_classes import needs_per_call_approval
from meho_backplane.operations.approver_role_now import RoleAtCall, approver_role_now
from meho_backplane.operations.attribute_rules import leaves_out_a_fact
from meho_backplane.operations.card_reads import card_reads_open, remembered
from meho_backplane.operations.run_approval_schemas import RunApprovalEntry
from meho_backplane.operations.run_approvals import as_utc, target_kinds_enabled
from meho_backplane.operations.service_grants import never_covered_reason
from meho_backplane.policy.fixed_rules import root_shell_rule

if TYPE_CHECKING:
    from meho_backplane.operations.approval_queue import ApprovePolicy

__all__ = ["approver_wait_note", "consult_and_record_run_approval", "no_cover_wait_note"]

_log = structlog.get_logger(__name__)


def _match(
    entries: list[dict[str, Any]],
    *,
    connector_id: str,
    op_id: str,
    target_id: uuid.UUID | None,
    target_product: str | None,
) -> str | None:
    """How the list covers the call: ``target``, ``no_target``, ``kind`` or ``None``.

    An exact target (or no target) wins over a target kind.
    """
    kind_match = False
    for raw in entries:
        entry = RunApprovalEntry.model_validate(raw)
        if entry.connector_id != connector_id or entry.op_id != op_id:
            continue
        if target_id is None:
            if entry.target_id is None and entry.target_product is None:
                return "no_target"
            continue
        if entry.target_id == target_id:
            return "target"
        if entry.target_product is not None and entry.target_product == target_product:
            kind_match = True
    return "kind" if kind_match else None


def _target_fields(target: Any) -> tuple[uuid.UUID | None, str | None]:
    raw_id = getattr(target, "id", None) if target is not None else None
    product = getattr(target, "product", None) if target is not None else None
    return (
        raw_id if isinstance(raw_id, uuid.UUID) else None,
        product if isinstance(product, str) else None,
    )


def _never_covered(descriptor: EndpointDescriptor) -> bool:
    """True when no run approval covers *descriptor*.

    An operation that declares all nine facts is covered by level only: the
    policy gate asks for a cover only below ``destructive``. Only the mark
    "a person approves each call"
    (:func:`~meho_backplane.op_classes.declare_per_call_approval`) refuses
    it here. For an operation that leaves out a fact
    (:func:`~meho_backplane.operations.attribute_rules.leaves_out_a_fact`)
    the rules from before the policy model hold: the rule of a standing
    grant (:func:`never_covered_reason`), plus an operation that runs a
    command as root on the host (:func:`root_shell_rule`).
    """
    if not leaves_out_a_fact(descriptor):
        return needs_per_call_approval(descriptor.op_id, descriptor.product, descriptor.impl_id)
    never = never_covered_reason(descriptor)
    if never is not None and never[0] == "credential":
        _log.info("run_approval_refused_credential", op_id=descriptor.op_id, reason=never[1])
    if never is not None:
        return True
    rule = root_shell_rule(descriptor.op_id)
    if rule is not None:
        _log.info("run_approval_refused_fixed_rule", op_id=descriptor.op_id, fixed_rule=rule)
    return rule is not None


def _approver_may_approve(
    row: RunApproval, role: str, level: str, op_id: str, policy: ApprovePolicy
) -> bool:
    """True when the person who approved *row* may approve a call of *op_id* at *level*.

    The one approve rule
    (:func:`~meho_backplane.operations.approved_run_rights.approve_rule_answer`),
    with *role*, the person's role at the call (:func:`approver_role_now`), and
    the relation the approve stored on the row. *level* is the level in force
    the policy gate decided with, and *policy* the policy files it decided with.
    """
    from meho_backplane.operations.approved_run_rights import approve_rule_answer

    answer = approve_rule_answer(role, row.approver_relation, level, op_id, policy)
    return answer is not None and answer[0]


def _live_rows_of_run(
    tenant_id: uuid.UUID, principal_sub: str, work_ref: str
) -> Select[tuple[RunApproval]]:
    """The approved run approvals of the run that did not end, newest approve first."""
    return (
        select(RunApproval)
        .where(
            RunApproval.tenant_id == tenant_id,
            RunApproval.principal_sub == principal_sub,
            RunApproval.work_ref == work_ref,
            RunApproval.approved_at.is_not(None),
            RunApproval.ended_at.is_(None),
        )
        .order_by(RunApproval.approved_at.desc())
    )


async def _has_run_approval_rows(tenant_id: uuid.UUID, principal_sub: str, work_ref: str) -> bool:
    """True when the login has an approved run approval of the run that did not end."""
    async with get_sessionmaker()() as session:
        found = await session.execute(
            _live_rows_of_run(tenant_id, principal_sub, work_ref)
            .with_only_columns(RunApproval.id)
            .limit(1)
        )
        return found.first() is not None


async def _matching_rows(
    operator: Operator,
    *,
    work_ref: str,
    connector_id: str,
    op_id: str,
    target: Any,
) -> list[tuple[RunApproval, str]]:
    """The approved run approvals of this run whose list names the call, and how each list matched.

    Rows that ended or are past their end time are left out. A revoked row
    is in the list: it never covers the call (:func:`_find_covering`), but
    the wait reason names it. The newest approve first. One database
    session reads the rows and the tenant setting for target kinds.

    The import card asks for each operation: while it is open
    (:func:`~meho_backplane.operations.card_reads.card_reads_open`), one
    read per login and run says whether there is any row to look at.
    """
    if card_reads_open() and not await remembered(
        ("run_approval_rows", operator.tenant_id, operator.sub, work_ref),
        lambda: _has_run_approval_rows(operator.tenant_id, operator.sub, work_ref),
    ):
        return []
    target_id, target_product = _target_fields(target)
    now = datetime.now(UTC)
    found: list[tuple[RunApproval, str]] = []
    async with get_sessionmaker()() as session:
        rows = (
            await session.scalars(_live_rows_of_run(operator.tenant_id, operator.sub, work_ref))
        ).all()
        for row in rows:
            if as_utc(row.expires_at) <= now:
                continue
            matched_by = _match(
                row.entries,
                connector_id=connector_id,
                op_id=op_id,
                target_id=target_id,
                target_product=target_product,
            )
            if matched_by == "kind" and not await target_kinds_enabled(session, operator.tenant_id):
                matched_by = None
            if matched_by is not None:
                found.append((row, matched_by))
    return found


async def _find_covering(
    operator: Operator,
    *,
    work_ref: str,
    connector_id: str,
    op_id: str,
    target: Any,
    level: str,
    policy: ApprovePolicy,
    refused: list[str],
) -> tuple[RunApproval, str, RoleAtCall] | None:
    """The covering live run approval, how its list matched the call, and the role that counted.

    A run approval covers the call only while the person who approved it
    is not blocked in its tenant, and may approve the call: at *level*, the
    level in force the policy gate decided with, under *policy*, the policy
    files it decided with (:func:`_approver_may_approve`). The other rows
    are still looked at. The block list is read from the database with no
    copy, so a block that another process stored counts at once. A block
    list that cannot be read raises
    :class:`~meho_backplane.auth.principal_block.PrincipalBlockUnavailableError`.
    A revoked row never covers: it is skipped before any other check.
    The role of the person who approved is read (:func:`approver_role_now`)
    only for a row that is not revoked and whose approver is not blocked,
    so a call that waits anyway makes no read of the sign-in realm.
    For each run approval that lists the call but does not cover it, the
    words of the wait reason go into *refused*: :func:`approver_wait_note`
    when the approver has a role that may not approve the call,
    :func:`no_cover_wait_note` when the run approval was revoked, the
    approver is blocked, or the approver has no role at the call (gone,
    turned off, two role groups, no tenant value). The second one does not
    say why: only admins see blocks and the state of a login.
    """
    for row, matched_by in await _matching_rows(
        operator, work_ref=work_ref, connector_id=connector_id, op_id=op_id, target=target
    ):
        if row.revoked_at is not None:
            refused.append(no_cover_wait_note(row.id))
            _log.info("run_approval_revoked_lists_call", run_approval_id=str(row.id), op_id=op_id)
            continue
        if row.approved_by_sub is not None and await is_principal_blocked(
            row.approved_by_sub, row.tenant_id, max_age=0.0
        ):
            refused.append(no_cover_wait_note(row.id))
            _log.info("run_approval_approver_blocked", run_approval_id=str(row.id), op_id=op_id)
            continue
        at_call = await approver_role_now(row.approved_by_sub, row.tenant_id, row.approver_role)
        if at_call.role is None:
            refused.append(no_cover_wait_note(row.id))
            _log.info("run_approval_approver_has_no_role", run_approval_id=str(row.id), op_id=op_id)
            continue
        if _approver_may_approve(row, at_call.role, level, op_id, policy):
            return row, matched_by, at_call
        refused.append(approver_wait_note(row.id, level))
        _log.info(
            "run_approval_approver_may_not_approve",
            run_approval_id=str(row.id),
            op_id=op_id,
            level_in_force=level,
        )
    return None


def approver_wait_note(run_approval_id: uuid.UUID, level: str) -> str:
    """The wait reason's words for a run approval that lists the call but does not cover it.

    *run_approval_id* is the run approval that the cover lookup refused
    (:func:`_find_covering`): the person who approved it may not approve
    the call at *level*.
    """
    return (
        f"run approval {run_approval_id} lists this call, but the person who approved it "
        f"may not approve it at the level {level}"
    )


def no_cover_wait_note(run_approval_id: uuid.UUID) -> str:
    """The wait reason's words for a run approval that lists the call but covers no call.

    The cover lookup (:func:`_find_covering`) gives it when *run_approval_id*
    was revoked, when the person who approved it is blocked, or when that
    person has no role at the call. It does not say which.
    """
    return f"run approval {run_approval_id} lists this call, but it covers no call at this time"


async def consult_and_record_run_approval(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    connector_id: str,
    level: str,
    policy: ApprovePolicy,
    refused: list[str] | None = None,
    record: bool = True,
) -> uuid.UUID | None:
    """Return the id of the live run approval that covers this call, or ``None``.

    Called by the policy gate for a service principal whose call would wait
    for approval and that no standing grant covers. The run reference is
    the request's ``Meho-Work-Ref``; a call without one is never covered.
    An operation that declares all nine facts is covered by its level; only
    the mark "a person approves each call" keeps a run approval from it. An
    operation that leaves out a fact is never covered when it has a delete
    sign, connects to an address the caller gives, runs a command as root on
    the host, has a connector's per-call mark, or reads, writes, makes or
    uses a credential (:func:`_never_covered`).

    On a hit with ``record=True`` it writes one ``approval.decision`` audit
    row (same shape as a standing grant use) in its own committed
    transaction before the call runs, and binds ``audit_run_approval_id``
    so the call's own audit row names the approval too. ``record=False``
    (the preview) only looks and writes nothing.
    """
    from meho_backplane.operations._audit import work_ref_var

    work_ref = work_ref_var.get()
    if not work_ref or _never_covered(descriptor):
        return None
    found = await _find_covering(
        operator,
        work_ref=work_ref,
        connector_id=connector_id,
        op_id=descriptor.op_id,
        target=target,
        level=level,
        policy=policy,
        refused=refused if refused is not None else [],
    )
    if found is None:
        return None
    row, matched_by, at_call = found
    if not record:
        return row.id
    target_id, _ = _target_fields(target)
    await _record_use(
        operator=operator,
        row=row,
        connector_id=connector_id,
        op_id=descriptor.op_id,
        target_id=target_id,
        matched_by=matched_by,
        at_call=at_call,
    )
    structlog.contextvars.bind_contextvars(audit_run_approval_id=str(row.id))
    _log.info(
        "run_approval_auto_approved",
        run_approval_id=str(row.id),
        op_id=descriptor.op_id,
        connector_id=connector_id,
        principal_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
        matched_by=matched_by,
    )
    return row.id


async def _record_use(
    *,
    operator: Operator,
    row: RunApproval,
    connector_id: str,
    op_id: str,
    target_id: uuid.UUID | None,
    matched_by: str,
    at_call: RoleAtCall,
) -> None:
    """Write the ``approval.decision`` audit row of one covered call.

    The same shape as a standing grant use
    (:func:`meho_backplane.operations.service_grants._record_grant_use`):
    ``method='APPROVAL'``, ``path='approval.decision'``, status ``200``,
    ``decision='auto-approved'``. ``reviewed_by`` reads
    ``run_approval:<id>`` and the payload names the run approval, the
    person who approved it and how the list matched the call. It also names
    the role of that person that counted at the call
    (``approver_role_at_call``) and where it came from
    (``approver_role_source``: ``realm``, ``last_read`` or ``stored``).
    """
    from meho_backplane.operations._audit import (
        parent_audit_id_var,
        resolve_audit_session_id,
    )
    from meho_backplane.request_usage.collector import current_request_id

    payload: dict[str, Any] = {
        "decision": "auto-approved",
        "reviewed_by": f"run_approval:{row.id}",
        "run_approval_id": str(row.id),
        "approved_by_sub": row.approved_by_sub,
        "op_id": op_id,
        "connector_id": connector_id,
        "principal_sub": operator.sub,
        "reason": f"auto-approved by run approval {row.id}",
        "result_status": "decision",
        "matched_by": matched_by,
        "approver_role_at_call": at_call.role,
        "approver_role_source": at_call.source,
    }
    payload.update(tenant_role_source_payload(operator))
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        session.add(
            AuditLog(
                id=uuid.uuid4(),
                event_class=AuditEventClass.APPROVAL_DECISION,
                audit_query=False,
                occurred_at=datetime.now(UTC),
                operator_sub=operator.sub,
                tenant_id=operator.tenant_id,
                target_id=target_id,
                parent_audit_id=parent_audit_id_var.get(),
                agent_session_id=resolve_audit_session_id(),
                method="APPROVAL",
                path="approval.decision",
                status_code=200,
                request_id=current_request_id(),
                duration_ms=Decimal("0.00"),
                payload=payload,
                work_ref=row.work_ref,
                **caller_columns(operator),
            )
        )
        await session.commit()
