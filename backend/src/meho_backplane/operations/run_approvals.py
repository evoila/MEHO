# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Run approvals: a person approves the operation list of one automation run once (#4126).

The automation add-on runs as a service principal. Without help, every
change it makes waits for approval, one call at a time. A run approval
lets a person approve the whole list of one run once:

1. The add-on asks (:meth:`RunApprovalService.request`): its run reference
   (``work_ref``) and the list of ``(connector_id, op_id, target)`` entries.
   The request is ``pending``.
2. A person approves it in MEHO (:meth:`RunApprovalService.approve`), on
   REST or the CLI. Only a person: the routes refuse a machine token, and
   the approve needs a person's token of the approval client. There is no
   MCP tool.
3. The add-on reads the status (``GET``) and runs. A call of that principal
   with that ``Meho-Work-Ref`` that matches an entry runs without a new
   approval (:func:`~meho_backplane.operations.run_approval_gate.consult_and_record_run_approval`,
   called by the policy gate). The gate writes one ``approval.decision`` audit row that names
   the run approval, and the call's own audit row carries
   ``run_approval_id`` too. Every call still goes through the policy gate
   and the audit log.
4. It ends when the add-on ends the run (:meth:`RunApprovalService.end`),
   when a person revokes it, or at ``expires_at``. A block of the person
   who approved it revokes it too (:func:`end_for_blocked_approver`), and
   a run approval whose approver is blocked covers no call.

Rules that never change:

* The approval is keyed on the token subject (``sub``) of the principal
  that asked, plus the run reference, inside one tenant. Never on a
  client name.
* A call outside the list waits for approval, as before.
* An operation with a delete sign (the ``destructive`` level, the HTTP verb
  ``DELETE``, a delete name; the same rule as the standing grants,
  :func:`~meho_backplane.operations.service_grants.delete_grant_reason`)
  is never covered. A request that lists one is refused, and the gate
  never lets a run approval clear one.
* An operation that connects to an address the caller gives is never
  covered either (a person approves each call).
* An operation that a connector marks as running a command as root on the
  host (:func:`~meho_backplane.op_classes.is_root_shell`) is never covered
  either (a person approves each call).
* An operation that a connector marks for per-call approval
  (:func:`~meho_backplane.op_classes.needs_per_call_approval`) is never
  covered either.
* When the request is made, an entry that its check refuses is refused
  (``_entry_refusal``). For an operation that declares all nine facts, that
  is one that its connector marked "a person approves each call" or
  credential capable, one whose level in force is ``destructive``, or one
  whose every call waits for a person, the check of grant create
  (:func:`~meho_backplane.operations.service_grants.cover_refusal_by_level`).
  For an operation that leaves out one of the nine facts, that is also one
  that reads, writes, makes or uses a credential (the classes
  ``credential_read``, ``credential_write``, ``credential_mint`` and
  ``credential_use``,
  :func:`~meho_backplane.operations.service_grants.credential_grant_reason`).
  A ``dangerous`` operation that declares its facts and reads a credential
  can be listed. A request made before this rule can still list an entry
  that waits: show and approve name such an entry in ``entries_that_wait``
  (:func:`~meho_backplane.operations.run_approval_notes.with_wait_notes`).
* An accepted entry is not a promise that its calls run without a person.
  When the operation is called, the policy gate asks for a cover only for
  a call that may be covered
  (:func:`~meho_backplane.operations.decide_call._coverable`, and the input
  check
  :func:`~meho_backplane.operations.grant_cover_check.grant_cover_refusal`),
  so a call still waits, for example, when the policy file names the
  operation under ``approvals.operations`` or when it is a Keycloak write
  in a protected realm.
* A target kind entry (``target_product``) works only when the tenant
  setting ``run_approval_target_kinds_enabled`` is on.
* One run (tenant, token subject, run reference) has at most one open
  request at a time. The service refuses a second one (HTTP 409), and the
  partial unique index ``run_approval_open_run_idx`` (migration ``0143``)
  refuses the one of two requests that arrive at the same time on two
  workers and both pass that check.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind
from meho_backplane.auth.principal_block import PRINCIPAL_BLOCKED_MESSAGE, is_principal_blocked
from meho_backplane.auth.sign_in_use import SIGN_IN_LOCK_SCOPE
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalPresenceChallenge,
    EndpointDescriptor,
    RunApproval,
    Tenant,
)
from meho_backplane.delete_names import STANDING_GRANT_DELETE_PATTERNS
from meho_backplane.op_classes import is_root_shell, needs_per_call_approval
from meho_backplane.operations._audit import resolve_audit_session_id
from meho_backplane.operations.attribute_rules import leaves_out_a_fact
from meho_backplane.operations.grant_approval import is_rights_change_op
from meho_backplane.operations.people_behind import (
    find_people_behind,
    is_person_behind,
    people_behind_unknown,
)
from meho_backplane.operations.role_floors import role_floor_denial
from meho_backplane.operations.run_approval_notes import with_wait_notes
from meho_backplane.operations.run_approval_schemas import (
    RunApprovalCreate,
    RunApprovalEntry,
    RunApprovalRead,
    RunApprovalStatus,
)
from meho_backplane.operations.service_grants import (
    always_wait_grant_reason,
    caller_address_grant_reason,
    cover_refusal_by_level,
    credential_refusal,
    delete_grant_reason,
)
from meho_backplane.policy.approve_rule import Relation, may_approve
from meho_backplane.session_store.audit import add_audit_row

__all__ = [
    "DEFAULT_RUN_APPROVAL_HOURS",
    "MAX_RUN_APPROVAL_DAYS",
    "ROOT_SHELL_REFUSAL",
    "RunApprovalApproverBlockedError",
    "RunApprovalConflictError",
    "RunApprovalError",
    "RunApprovalGroupError",
    "RunApprovalNotFoundError",
    "RunApprovalRoleFloorError",
    "RunApprovalService",
    "RunApprovalTouchRequiredError",
    "RunApprovalValidationError",
    "RunTouchProof",
    "as_utc",
    "end_for_blocked_approver",
    "target_kinds_enabled",
    "touch_needed",
]

_log = structlog.get_logger(__name__)

#: Why a run approval never covers an operation marked with
#: :func:`~meho_backplane.op_classes.declare_root_shell`.
ROOT_SHELL_REFUSAL = "runs a command as root on the host; a person approves each call"

#: Why a run approval list with an operation that MEHO marks as a change of
#: rights (:func:`~meho_backplane.operations.grant_approval.is_rights_change_op`)
#: cannot be approved.
RIGHTS_CHANGE_IN_LIST = (
    "MEHO marks this operation as a change of rights. A run approval list never "
    "covers it: a person approves each call in the web console."
)

#: Why such a run approval list cannot be turned down.
RIGHTS_CHANGE_TURN_DOWN = (
    "MEHO marks this operation as a change of rights. A run approval list never "
    "covers it, so nobody approves or turns down this list. It covers no call, "
    "and it ends when the add-on ends its run or when it expires."
)

#: Why a block revoked a run approval. It names no admin and no block reason.
BLOCKED_APPROVER_REASON = "The person who approved it was blocked."

#: The lock that an approve and a block of the same person take in turn
#: (:func:`_approve_if_still_pending`, :func:`end_for_blocked_approver`).
#: Its key is the person's login id, in every tenant.
# Lock order of every path: sign-in lock, block rows, this lock, run approval rows.
APPROVER_LOCK_SCOPE = "run-approval-approver"

#: How long a run approval lasts when the request names no ``expires_at``.
DEFAULT_RUN_APPROVAL_HOURS = 24
#: The longest a run approval may last, counted from the request.
MAX_RUN_APPROVAL_DAYS = 7


class RunApprovalError(Exception):
    """Base error; ``message`` is the plain text for the caller."""

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


class RunApprovalValidationError(RunApprovalError):
    """The request is well-formed but not allowed (HTTP 422)."""


class RunApprovalNotFoundError(RunApprovalError):
    """No such run approval in the caller's tenant (HTTP 404)."""


class RunApprovalConflictError(RunApprovalError):
    """The run approval is not in a state that allows the change (HTTP 409)."""


class RunApprovalRoleFloorError(RunApprovalError):
    """The approver's role is below the role an entry needs (HTTP 403)."""


class RunApprovalGroupError(RunApprovalError):
    """The approve rule does not let the person approve an entry of the list (HTTP 403)."""


class RunApprovalApproverBlockedError(RunApprovalError):
    """The person who approves is blocked in the tenant of the run approval (HTTP 403)."""


class RunApprovalTouchRequiredError(RunApprovalError):
    """The list needs a passkey touch made for it (HTTP 401 ``touch_required``, #6220).

    With ``APPROVAL_PRESENCE_TOUCH=required``, a list that holds a
    ``dangerous`` entry is approved only in the web console, with a passkey
    touch whose binding names this list. ``touch_url`` is the console page
    of the run approval. *message* says why a touch that was made does not
    count (it ended, was used, or the list changed after it started).
    """

    def __init__(self, run_approval_id: uuid.UUID, message: str | None = None) -> None:
        from meho_backplane.operations.run_approval_touch import run_touch_page

        self.run_approval_id = run_approval_id
        self.touch_url = run_touch_page(run_approval_id)
        super().__init__(
            message
            or (
                "This run approval lists a dangerous operation, so it needs a passkey touch. "
                f"Approve it in the web console with your passkey: {self.touch_url}"
            )
        )


@dataclass(frozen=True)
class RunTouchProof:
    """A checked passkey touch the console brings to an approve (#6220).

    ``challenge_id`` is the challenge row of the touch, ``nonce`` the
    ``nonce`` of the touch's ID token. The approve checks the row and marks
    it used in its own transaction
    (:func:`~meho_backplane.operations.run_approval_touch.use_run_touch`).
    """

    challenge_id: uuid.UUID
    nonce: str


def touch_needed(levels: frozenset[str]) -> bool:
    """Whether a list with entries at *levels* needs a passkey touch now (#6220).

    Only with ``APPROVAL_PRESENCE_TOUCH=required``, and only when a level is
    ``dangerous`` or ``destructive`` (a list never covers ``destructive``,
    but an entry whose level cannot be read counts as it). ``off`` and
    ``observe`` never ask.
    """
    from meho_backplane.operations.approval_queue import TOUCH_RISK_LEVELS
    from meho_backplane.settings import get_settings

    return get_settings().approval_presence_touch == "required" and bool(levels & TOUCH_RISK_LEVELS)


def as_utc(value: datetime) -> datetime:
    """Treat a naive time (SQLite gives those back) as UTC."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _status(row: RunApproval, now: datetime) -> RunApprovalStatus:
    if row.revoked_at is not None:
        return "revoked"
    if row.ended_at is not None:
        return "ended"
    if row.expired_at is not None or as_utc(row.expires_at) <= now:
        return "expired"
    return "approved" if row.approved_at is not None else "pending"


def _read(row: RunApproval, now: datetime) -> RunApprovalRead:
    return RunApprovalRead(
        id=row.id,
        tenant_id=row.tenant_id,
        principal_sub=row.principal_sub,
        work_ref=row.work_ref,
        entries=[RunApprovalEntry.model_validate(entry) for entry in row.entries],
        reason=row.reason,
        status=_status(row, now),
        requested_at=row.requested_at,
        expires_at=row.expires_at,
        approved_at=row.approved_at,
        approved_by_sub=row.approved_by_sub,
        revoked_at=row.revoked_at,
        revoked_by_sub=row.revoked_by_sub,
        revoked_reason=row.revoked_reason,
        ended_at=row.ended_at,
    )


def _expires_at(requested: datetime, expires_at: datetime | None) -> datetime:
    if expires_at is None:
        return requested + timedelta(hours=DEFAULT_RUN_APPROVAL_HOURS)
    if expires_at.tzinfo is None:
        raise RunApprovalValidationError("expires_at must carry a time zone (UTC preferred)")
    if expires_at <= requested:
        raise RunApprovalValidationError("expires_at must be in the future")
    if expires_at > requested + timedelta(days=MAX_RUN_APPROVAL_DAYS):
        raise RunApprovalValidationError(
            f"a run approval lasts at most {MAX_RUN_APPROVAL_DAYS} days; set an earlier expires_at"
        )
    return expires_at


async def target_kinds_enabled(session: AsyncSession, tenant_id: uuid.UUID) -> bool:
    value = await session.scalar(
        select(Tenant.run_approval_target_kinds_enabled).where(Tenant.id == tenant_id)
    )
    return bool(value)


async def _entry_refusal(tenant_id: uuid.UUID, entry: RunApprovalEntry) -> str | None:
    """Why *entry* can never be covered by a run approval, or ``None``.

    An operation that declares all nine facts is checked by the function
    that checks the making of a standing grant
    (:func:`~meho_backplane.operations.service_grants.cover_refusal_by_level`):
    by its level in force. So a ``dangerous`` operation that reads or uses a
    credential can be asked for. An operation that leaves out a fact keeps
    the class and mark checks below.
    """
    from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id

    for field, value in (
        ("op_id", entry.op_id),
        ("connector_id", entry.connector_id),
        ("target_product", entry.target_product or ""),
    ):
        if "*" in value:
            return f"{field} must be an exact value, not a pattern (got {value!r})"
    if is_root_shell(entry.op_id):
        return (
            f"op {entry.op_id!r} {ROOT_SHELL_REFUSAL}. A run approval never covers it: "
            "leave it out of the list"
        )
    product, version, impl_id = parse_connector_id(entry.connector_id)
    descriptor = await lookup_descriptor(
        tenant_id=tenant_id, product=product, version=version, impl_id=impl_id, op_id=entry.op_id
    )
    target = None
    if entry.target_id is not None:
        async with get_sessionmaker()() as session:
            try:
                target = await _entry_target(session, tenant_id, 0, entry)
            except RunApprovalValidationError:
                return f"target {entry.target_id} was not found in this tenant"
    if descriptor is not None and not leaves_out_a_fact(descriptor):
        # An operation that declares all nine facts: the check of grant create.
        refusal = await cover_refusal_by_level(
            tenant_id, entry.op_id, descriptor, target, cover="run approval"
        )
        if refusal is None:
            return None
        return f"{refusal}. Leave it out of the list, and a person approves each call"
    if descriptor is not None and await _destructive_on(tenant_id, descriptor, target):
        on = " on this target" if target is not None else ""
        return (
            f"op {entry.op_id!r} is destructive{on}; a run approval never covers a "
            "destructive call. Leave it out of the list, and a person approves each call"
        )
    if needs_per_call_approval(
        entry.op_id, getattr(descriptor, "product", None), getattr(descriptor, "impl_id", None)
    ):
        return (
            f"op {entry.op_id!r}: a person approves each call. A run approval never "
            "covers it: leave it out of the list"
        )
    credential = credential_refusal(entry.op_id)
    if credential is not None:
        return credential
    credential = credential_refusal(entry.op_id, getattr(descriptor, "op_class", None))
    if credential is not None:
        return credential
    reason = (
        caller_address_grant_reason(descriptor)
        or always_wait_grant_reason(descriptor)
        or delete_grant_reason(entry.op_id, STANDING_GRANT_DELETE_PATTERNS, descriptor)
    )
    if reason is None:
        return None
    return (
        f"{reason}. A run approval never covers it: leave it out of the list, "
        "and a person approves each call"
    )


async def _destructive_on(
    tenant_id: uuid.UUID, descriptor: EndpointDescriptor, target: Any
) -> bool:
    """True when the level in force of a call of *descriptor* on *target* is ``destructive``."""
    from meho_backplane.operations.call_level import call_level

    return (await call_level(tenant_id, descriptor, target)).level == "destructive"


async def _relation(session: AsyncSession, operator: Operator, row: RunApproval) -> Relation:
    """The relation of *operator* to the service login that asked for *row*.

    MEHO looks up the people behind it now
    (:mod:`~meho_backplane.operations.people_behind`): who paired or owns
    its add-on, and who gave one of its standing grants in force. The
    pairing is found by the login id and by the client id stored on the
    list when the add-on asked. ``own_agent`` for one of them,
    ``unknown_requester`` when MEHO knows nobody behind the login, else
    ``any_agent``.
    """
    people = await find_people_behind(
        session,
        tenant_id=operator.tenant_id,
        sub=row.principal_sub,
        client_id=row.principal_client_id,
        kind=PrincipalKind.SERVICE.value,
    )
    if people_behind_unknown(PrincipalKind.SERVICE.value, people):
        return "unknown_requester"
    if is_person_behind(operator.sub, people):
        return "own_agent"
    return "any_agent"


async def _entry_level(
    session: AsyncSession, tenant_id: uuid.UUID, index: int, entry: RunApprovalEntry
) -> str:
    """The level in force of the calls of *entry* in *tenant_id*.

    An entry that names a target is checked with that target, resolved in
    *tenant_id*, so its high-risk mark counts. An entry with no target, or
    with a target kind, is checked with no target, as
    :func:`~meho_backplane.operations.service_grants.cover_refusal_by_level`
    does. An entry whose operation or target MEHO cannot find cannot be
    approved.
    """
    from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id
    from meho_backplane.operations.call_level import call_level

    product, version, impl_id = parse_connector_id(entry.connector_id)
    descriptor = await lookup_descriptor(
        tenant_id=tenant_id, product=product, version=version, impl_id=impl_id, op_id=entry.op_id
    )
    if descriptor is None:
        raise RunApprovalValidationError(
            f"entries[{index}]: operation {entry.op_id!r} of connector "
            f"{entry.connector_id!r} is not found in this tenant, so its risk level is "
            "not known; revoke this request and ask again without it"
        )
    target = await _entry_target(session, tenant_id, index, entry)
    level = await call_level(tenant_id, descriptor, target, session=session)
    return level.level


async def _entry_target(
    session: AsyncSession, tenant_id: uuid.UUID, index: int, entry: RunApprovalEntry
) -> Any:
    """The live target *entry* names in *tenant_id*, or ``None`` when it names none."""
    if entry.target_id is None:
        return None
    from meho_backplane.targets.resolver import resolve_target_by_id

    target = await resolve_target_by_id(session, tenant_id, entry.target_id)
    if target is None:
        raise RunApprovalValidationError(
            f"entries[{index}]: target {entry.target_id} was not found in this tenant"
        )
    return target


async def _check_may_decide(
    session: AsyncSession, operator: Operator, row: RunApproval, *, decision: str
) -> tuple[str, Relation, frozenset[str]]:
    """Refuse unless *operator* may decide every entry of the pending list *row*.

    The one function for the approve of a pending list and for its
    turn-down (*decision* is ``approve`` or ``turn down``): a person who
    may not approve the list may not turn it down. For every entry it
    asks, in this order:

    1. The role floor of the operation (:func:`_check_role_floors`).
    2. The rule for a change of rights (:func:`_check_rights_changes`).
    3. The one approve rule (:func:`_check_approve_rule`): the person's
       role, the entry's level in force (:func:`_entry_level`), the
       person's relation to the login that asked (:func:`_relation`) and
       the stricter entries of the stored policy files. So the person
       needs the role for the highest level in force of the list.

    Nobody can approve a list with an operation that MEHO marks as a change
    of rights (:func:`_check_rights_changes`), so nobody can turn it down.
    It stays pending and covers no call, until the add-on ends its
    run or the list expires. Nobody can approve a list with an entry whose
    operation or target MEHO cannot find either. That entry counts as
    ``destructive`` in a turn-down, so only a person with the role for the
    strictest level ends such a list.

    Returns the role and the relation the approve rule read; the approve
    stores them on the row, so a call asks the rule again with them. The
    third value is the set of the entries' levels in force: the approve
    reads it to see if the list needs a passkey touch.
    """
    _check_role_floors(operator, row)
    _check_rights_changes(row, decision=decision)
    return await _check_approve_rule(session, operator, row, decision=decision)


def _check_rights_changes(row: RunApproval, *, decision: str) -> None:
    """Refuse the list when an entry is an operation that MEHO marks as a change of rights.

    A run approval list never covers such an operation
    (:func:`~meho_backplane.operations.grant_approval.is_rights_change_op`): a
    person approves each call in the web console. So nobody approves such a
    list. An imported operation that declares "changes rights" is
    ``destructive`` (:func:`_entry_level`), so no list covers it either. The
    turn-down gets the same answer, for every role: a person who may not
    approve the list may not turn it down. *decision* sets only the words
    of the refusal.
    """
    reason = RIGHTS_CHANGE_IN_LIST if decision == "approve" else RIGHTS_CHANGE_TURN_DOWN
    for index, raw in enumerate(row.entries):
        entry = RunApprovalEntry.model_validate(raw)
        if is_rights_change_op(entry.op_id):
            raise RunApprovalGroupError(
                f"rights_change_required: entries[{index}] ({entry.op_id!r}): {reason}"
            )


async def _check_approve_rule(
    session: AsyncSession, operator: Operator, row: RunApproval, *, decision: str
) -> tuple[str, Relation, frozenset[str]]:
    """Refuse unless the one approve rule lets *operator* decide every entry of *row*.

    The last part of :func:`_check_may_decide`. *decision* is ``approve``,
    or ``turn down`` for the turning down of a
    pending list: a person who may not approve the list may not end it
    either. When a list is turned down, an entry whose operation or target
    MEHO cannot find counts as ``destructive``, the strictest level, so a
    person with the role for that level can still turn the list down.
    """
    from meho_backplane.operations.approval_queue import (
        approve_rule_refusal,
        approver_role,
        load_approve_policy,
    )

    relation = await _relation(session, operator, row)
    policy = await load_approve_policy(operator.tenant_id, session)
    role = approver_role(operator)
    levels: set[str] = set()
    for index, raw in enumerate(row.entries):
        entry = RunApprovalEntry.model_validate(raw)
        try:
            level = await _entry_level(session, operator.tenant_id, index, entry)
        except RunApprovalValidationError:
            if decision == "approve":
                raise
            level = "destructive"
        levels.add(level)
        stricter = policy.stricter(entry.op_id)
        answer = may_approve(role, level, relation=relation, stricter=stricter)
        if not answer.yes:
            text = approve_rule_refusal(level, relation, stricter, answer.rule, decision=decision)
            # The audit row of the refused decision names the rule.
            structlog.contextvars.bind_contextvars(audit_approval_rule=answer.rule)
            raise RunApprovalGroupError(
                f"approval_group_required: entries[{index}] ({entry.op_id!r}): {text}"
            )
    return role, relation, frozenset(levels)


async def _check_touch(
    session: AsyncSession,
    operator: Operator,
    row: RunApproval,
    *,
    levels: frozenset[str],
    touch: RunTouchProof | None,
) -> None:
    """Refuse the approve of *row* without the passkey touch it needs (#6220).

    A given *touch* is checked and its challenge marked used in *session*,
    so the mark commits with the approve and a rollback leaves it unused.
    The check reads the entry list again: when it changed after the touch
    started, the touch does not count (fail closed).
    """
    from meho_backplane.operations.approval_presence import TouchChallengeError
    from meho_backplane.operations.run_approval_touch import use_run_touch

    if touch is None:
        if touch_needed(levels):
            _log.warning(
                "run_approval_touch_required",
                run_approval_id=str(row.id),
                operator_sub=operator.sub,
            )
            raise RunApprovalTouchRequiredError(row.id)
        return
    try:
        await use_run_touch(
            session, touch.challenge_id, operator=operator, nonce=touch.nonce, row=row
        )
    except TouchChallengeError as exc:
        raise RunApprovalTouchRequiredError(row.id, message=str(exc)) from exc


def _check_role_floors(operator: Operator, row: RunApproval) -> None:
    """Refuse the list when *operator* is below the role floor of one of its entries.

    The first part of :func:`_check_may_decide`.
    """
    for entry in row.entries:
        denial = role_floor_denial(str(entry["op_id"]), operator.effective_tenant_role)
        if denial is not None:
            raise RunApprovalRoleFloorError(f"role_floor_required: {denial}")


async def _load(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    run_approval_id: uuid.UUID,
    *,
    lock: bool = False,
) -> RunApproval:
    """The run approval in *tenant_id*; :exc:`RunApprovalNotFoundError` else.

    With *lock*, the row is locked (``FOR UPDATE``) until the transaction
    ends and read again from the database, so a change that another
    transaction commits while it waits is seen.
    """
    stmt = select(RunApproval).where(
        RunApproval.id == run_approval_id, RunApproval.tenant_id == tenant_id
    )
    if lock:
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    row = await session.scalar(stmt)
    if row is None:
        raise RunApprovalNotFoundError("run_approval_not_found")
    return row


async def _approve_if_still_pending(
    session: AsyncSession,
    row: RunApproval,
    approver_sub: str,
    *,
    approver_role: str,
    approver_relation: Relation,
) -> None:
    """Store the approve of *row* only while it is still pending.

    It stores the person's role and relation that the approve rule read
    (*approver_role*, *approver_relation*), so a call asks the rule again.

    Two people can read the same pending row at the same moment. The update
    asks for the pending state again, so the database stores the approve of
    one of them only. The update of the other one matches no row: that
    person gets :exc:`RunApprovalConflictError` (HTTP 409), and the row keeps
    the name of the one person who approved it.

    The update also asks that ``expires_at`` lies after the time of the
    write. An approve that waited, for example for the lock of its sign-in,
    until the run passed its deadline matches no row either: it gets the
    same 409, and nothing is stored.

    The row is locked first, and the time of the write is read after the
    lock. So an approve that waited for the row, while another write held
    it and rolled back, compares the deadline with the time after the wait.

    Before the row, the approve takes the lock of the person
    (:data:`APPROVER_LOCK_SCOPE`), which a block of that person takes too
    (:func:`end_for_blocked_approver`). Then it reads the block list from
    the database, with no copy. So an approve and a block of the same
    person take turns: a block that comes first is seen here, and the
    person gets :exc:`RunApprovalApproverBlockedError` with nothing stored;
    an approve that comes first is committed when the block looks for the
    run approvals to revoke. A block list that cannot be read raises
    :class:`~meho_backplane.auth.principal_block.PrincipalBlockUnavailableError`.
    The turn-taking uses a PostgreSQL lock. An install runs on PostgreSQL;
    SQLite is the database of development and tests, and takes no such lock.
    """
    from meho_backplane.operations.approval_queue import take_approval_lock

    await take_approval_lock(session, APPROVER_LOCK_SCOPE, approver_sub)
    if await is_principal_blocked(approver_sub, row.tenant_id, max_age=0.0):
        raise RunApprovalApproverBlockedError(f"principal_blocked: {PRINCIPAL_BLOCKED_MESSAGE}")
    await session.execute(select(RunApproval.id).where(RunApproval.id == row.id).with_for_update())
    written_at = datetime.now(UTC)
    stored = await session.execute(
        update(RunApproval)
        .where(
            RunApproval.id == row.id,
            RunApproval.approved_at.is_(None),
            RunApproval.revoked_at.is_(None),
            RunApproval.ended_at.is_(None),
            RunApproval.expired_at.is_(None),
            RunApproval.expires_at > written_at,
        )
        .values(
            approved_at=written_at,
            approved_by_sub=approver_sub,
            approver_role=approver_role,
            approver_relation=approver_relation,
        )
        .returning(RunApproval.id)
        # The database decides the match; the row is read again below.
        .execution_options(synchronize_session=False)
    )
    approved = stored.scalar_one_or_none() is not None
    await session.refresh(row)
    if not approved:
        raise RunApprovalConflictError(
            f"run approval {row.id} is {_status(row, written_at)}; "
            "only a pending one can be approved"
        )


async def _open_rows(
    session: AsyncSession, tenant_id: uuid.UUID, principal_sub: str, work_ref: str
) -> Sequence[RunApproval]:
    """The rows of this run that hold its slot in ``run_approval_open_run_idx``.

    ``populate_existing`` reads the row again when the session already
    holds it, so the second read after a lost insert sees what the other
    worker stored.
    """
    return (
        await session.scalars(
            select(RunApproval)
            .where(
                RunApproval.tenant_id == tenant_id,
                RunApproval.principal_sub == principal_sub,
                RunApproval.work_ref == work_ref,
                RunApproval.revoked_at.is_(None),
                RunApproval.ended_at.is_(None),
                RunApproval.expired_at.is_(None),
            )
            .execution_options(populate_existing=True)
        )
    ).all()


def _still_open(row: RunApproval, now: datetime) -> RunApprovalConflictError:
    return RunApprovalConflictError(
        f"run approval {row.id} for this run is still {_status(row, now)}; "
        "end it or wait until a person revokes it before you ask again"
    )


async def _refuse_live_or_record_expired(
    session: AsyncSession, operator: Operator, work_ref: str, now: datetime
) -> None:
    """Refuse when a live row holds the run; record the expiry of a dead one.

    A row past ``expires_at`` covers nothing, but it holds the run's slot in
    the unique index until ``expired_at`` is written. This writes it, in the
    same transaction as the insert, so the new request can take the slot.
    """
    for row in await _open_rows(session, operator.tenant_id, operator.sub, work_ref):
        if as_utc(row.expires_at) > now:
            raise _still_open(row, now)
        row.expired_at = now


async def _insert_one_open(session: AsyncSession, row: RunApproval, now: datetime) -> None:
    """Insert *row* in a savepoint; the loser of two racing requests gets 409.

    Two requests for the same run on two workers can both pass
    :func:`_refuse_live_or_record_expired`. The partial unique index
    ``run_approval_open_run_idx`` (migration ``0143``) lets only one insert.
    The other insert fails, its savepoint rolls back, the transaction stays
    usable, and the error names the row the winner stored.
    """
    try:
        async with session.begin_nested():
            session.add(row)
            await session.flush()
    except IntegrityError as exc:
        winners = [
            other
            for other in await _open_rows(session, row.tenant_id, row.principal_sub, row.work_ref)
            if as_utc(other.expires_at) > now
        ]
        if not winners:
            raise
        raise _still_open(winners[0], now) from exc


async def end_for_blocked_approver(
    session: AsyncSession,
    operator: Operator,
    sub: str,
    tenant_id: uuid.UUID | None,
    route: tuple[str, str],
) -> int:
    """Revoke every live run approval that *sub* approved, and return how many.

    The block (:func:`~meho_backplane.auth.principal_block.block_principal`)
    calls it in the transaction that writes the block, so the block and
    these revokes commit together. *tenant_id* is the tenant of the block,
    ``None`` for a block in every tenant. A run approval that is pending,
    revoked, ended or expired is left alone. *operator* (the admin) is the
    one who revoked, and each revoke gets one ``run_approval.revoke`` audit
    row in the tenant of the run approval, with the method and path of
    *route*, and the session id of the request
    (:func:`~meho_backplane.operations._audit.resolve_audit_session_id`). A
    run approval that a revoke or an end changes at the same moment is
    counted only by the step that changed it.

    It first takes the lock of the person (:data:`APPROVER_LOCK_SCOPE`),
    which an approve of that person takes too
    (:func:`_approve_if_still_pending`). So an approve that has not committed
    is waited for, and its run approval is revoked here.
    """
    from meho_backplane.operations.approval_queue import take_approval_lock

    await take_approval_lock(session, APPROVER_LOCK_SCOPE, sub)
    now = datetime.now(UTC)
    query = select(RunApproval).where(
        RunApproval.approved_by_sub == sub,
        RunApproval.approved_at.is_not(None),
        RunApproval.revoked_at.is_(None),
        RunApproval.ended_at.is_(None),
    )
    if tenant_id is not None:
        query = query.where(RunApproval.tenant_id == tenant_id)
    rows = [row for row in (await session.scalars(query)).all() if _status(row, now) == "approved"]
    if not rows:
        return 0
    revoked = set(
        (
            await session.scalars(
                update(RunApproval)
                .where(
                    RunApproval.id.in_([row.id for row in rows]),
                    RunApproval.revoked_at.is_(None),
                    RunApproval.ended_at.is_(None),
                )
                .values(
                    revoked_at=now,
                    revoked_by_sub=operator.sub,
                    revoked_reason=BLOCKED_APPROVER_REASON,
                )
                .returning(RunApproval.id)
                .execution_options(synchronize_session=False)
            )
        ).all()
    )
    for row in rows:
        if row.id not in revoked:
            continue
        add_audit_row(
            session,
            # The row goes into the run approval's tenant; the admin who blocked acted.
            operator.model_copy(update={"tenant_id": row.tenant_id}),
            op_id="run_approval.revoke",
            method=route[0],
            path=route[1],
            agent_session_id=resolve_audit_session_id(),
            payload={
                "run_approval_id": str(row.id),
                "principal_sub": row.principal_sub,
                "work_ref": row.work_ref,
                "approved_by_sub": sub,
                "reason": BLOCKED_APPROVER_REASON,
            },
        )
        _log.info(
            "run_approval_revoked",
            tenant_id=str(row.tenant_id),
            run_approval_id=str(row.id),
            revoked_by_sub=operator.sub,
            approver_blocked=True,
        )
    return len(revoked)


class RunApprovalService:
    """Tenant-scoped request / read / approve / revoke / end of run approvals.

    Stateless and async; each method opens its own session. The REST routes
    own the role, person and approval sign-in checks.
    """

    async def request(self, operator: Operator, payload: RunApprovalCreate) -> RunApprovalRead:
        """Store a ``pending`` request of *operator* (a service principal)."""
        now = datetime.now(UTC)
        expires_at = _expires_at(now, payload.expires_at)
        for index, entry in enumerate(payload.entries):
            refusal = await _entry_refusal(operator.tenant_id, entry)
            if refusal is not None:
                raise RunApprovalValidationError(f"entries[{index}]: {refusal}")
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            if any(entry.target_product for entry in payload.entries) and not (
                await target_kinds_enabled(session, operator.tenant_id)
            ):
                raise RunApprovalValidationError(
                    "an entry names a target kind (target_product), but this tenant does not "
                    "allow target kinds in run approvals; name each target"
                )
            await _refuse_live_or_record_expired(session, operator, payload.work_ref, now)
            row = RunApproval(
                tenant_id=operator.tenant_id,
                principal_sub=operator.sub,
                principal_client_id=operator.client_id,
                work_ref=payload.work_ref,
                entries=[e.model_dump(mode="json", exclude_none=True) for e in payload.entries],
                reason=payload.reason,
                requested_at=now,
                expires_at=expires_at,
            )
            await _insert_one_open(session, row, now)
            await session.commit()
            await session.refresh(row)
            read = _read(row, now)
        read = await with_wait_notes(read)
        _log.info(
            "run_approval_requested",
            tenant_id=str(operator.tenant_id),
            run_approval_id=str(read.id),
            principal_sub=operator.sub,
            work_ref=payload.work_ref,
            entry_count=len(payload.entries),
            entries_that_wait=len(read.entries_that_wait or []),
        )
        return read

    async def list_(
        self,
        tenant_id: uuid.UUID,
        *,
        principal_sub: str | None = None,
        status: RunApprovalStatus | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[RunApprovalRead]:
        """List the tenant's run approvals, newest first."""
        now = datetime.now(UTC)
        stmt = select(RunApproval).where(RunApproval.tenant_id == tenant_id)
        if principal_sub is not None:
            stmt = stmt.where(RunApproval.principal_sub == principal_sub)
        stmt = stmt.order_by(RunApproval.requested_at.desc(), RunApproval.id)
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            rows: Sequence[RunApproval] = (await session.scalars(stmt)).all()
        reads = [_read(row, now) for row in rows]
        if status is not None:
            reads = [read for read in reads if read.status == status]
        return reads[offset : offset + limit]

    async def get(self, tenant_id: uuid.UUID, run_approval_id: uuid.UUID) -> RunApprovalRead:
        """Return one run approval; :exc:`RunApprovalNotFoundError` across tenants."""
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = await _load(session, tenant_id, run_approval_id)
            read = _read(row, datetime.now(UTC))
        return await with_wait_notes(read)

    async def approve(
        self,
        operator: Operator,
        run_approval_id: uuid.UUID,
        *,
        sign_in_key: str | None = None,
        commit: Callable[[AsyncSession], Awaitable[None]] | None = None,
        touch: RunTouchProof | None = None,
    ) -> RunApprovalRead:
        """A person approves a ``pending`` request; the whole list at once.

        With ``APPROVAL_PRESENCE_TOUCH=required``, a list that holds a
        ``dangerous`` entry needs *touch*, the proof of a passkey touch made
        for this list (:func:`_check_touch`). Without it the approve raises
        :exc:`RunApprovalTouchRequiredError` and stores nothing. A *touch*
        that is given is always checked and used, also when the list needs
        none.

        *sign_in_key* names the sign-in of the approve. The removal of a
        person's own block refuses a sign-in that already approved, and
        takes the lock of the sign-in before it reads the audit rows
        (:mod:`meho_backplane.auth.sign_in_use`). So this approve takes that
        lock too, and *commit* stores the audit row of the request together
        with the approve: an own unblock at the same moment waits, and then
        sees the row.

        Only one person approves a pending request. When two approve it at
        the same moment, one approve is stored and the other gets
        :exc:`RunApprovalConflictError` (:func:`_approve_if_still_pending`).

        The whole answer is built before the commit. Its notes are looked
        up before the approve is written, so a lookup that fails stores
        nothing: the request stays pending and the caller gets the error.

        The row is locked first and read again, before the approve rule and
        the touch check read its entry list, and the lock holds until the
        commit. So an edit of the list that commits during the approve is
        either waited for and checked, or waits for the approve: a list is
        never approved under the entries of an older read.
        """
        from meho_backplane.operations.approval_queue import take_approval_lock

        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = await _load(session, operator.tenant_id, run_approval_id, lock=True)
            now = datetime.now(UTC)
            status = _status(row, now)
            if status != "pending":
                raise RunApprovalConflictError(
                    f"run approval {row.id} is {status}; only a pending one can be approved"
                )
            role, relation, levels = await _check_may_decide(
                session, operator, row, decision="approve"
            )
            await _check_touch(session, operator, row, levels=levels, touch=touch)
            notes = (await with_wait_notes(_read(row, now))).entries_that_wait
            if sign_in_key is not None:
                await take_approval_lock(session, SIGN_IN_LOCK_SCOPE, sign_in_key)
            await _approve_if_still_pending(
                session, row, operator.sub, approver_role=role, approver_relation=relation
            )
            read = _read(row, now).model_copy(update={"entries_that_wait": notes})
            if commit is None:
                await session.commit()
            else:
                await commit(session)
        _log.info(
            "run_approval_approved",
            tenant_id=str(operator.tenant_id),
            run_approval_id=str(run_approval_id),
            approved_by_sub=operator.sub,
        )
        return read

    async def start_touch(
        self,
        operator: Operator,
        run_approval_id: uuid.UUID,
        *,
        channel: str,
        session_kind: str,
        before_start: Callable[[], Awaitable[None]] | None = None,
    ) -> ApprovalPresenceChallenge | None:
        """Make the passkey touch challenge of a pending list that needs one (#6220).

        ``None`` when the list needs no touch (:func:`touch_needed`): approve
        it as before. The same checks as :meth:`approve` run first, so only a
        person who may approve the list gets a challenge:
        :exc:`RunApprovalNotFoundError` across tenants,
        :exc:`RunApprovalConflictError` when it is not pending, and the
        refusals of the approve rule. *before_start* runs after these
        checks and before the challenge is made: the touch link counts the
        start there, and a refusal it raises makes no challenge. The
        challenge is committed.
        """
        from meho_backplane.operations.run_approval_touch import start_run_touch

        now = datetime.now(UTC)
        async with get_sessionmaker()() as session:
            row = await _load(session, operator.tenant_id, run_approval_id)
            status = _status(row, now)
            if status != "pending":
                raise RunApprovalConflictError(
                    f"run approval {row.id} is {status}; only a pending one can be approved"
                )
            _role, _relation, levels = await _check_may_decide(
                session, operator, row, decision="approve"
            )
            if not touch_needed(levels):
                return None
            if before_start is not None:
                await before_start()
            challenge = await start_run_touch(
                session, operator=operator, row=row, channel=channel, session_kind=session_kind
            )
            await session.commit()
        return challenge

    async def revoke(
        self, operator: Operator, run_approval_id: uuid.UUID, reason: str | None
    ) -> RunApprovalRead:
        """A person revokes (or turns down) a ``pending`` or ``approved`` run approval.

        Turning down a ``pending`` list asks the function that its approve
        asks, for every entry, before the state changes
        (:func:`_check_may_decide`): a person who may not approve the list
        may not turn it down, and it stays pending.
        """
        now = datetime.now(UTC)
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = await _load(session, operator.tenant_id, run_approval_id)
            status = _status(row, now)
            if status not in ("pending", "approved"):
                raise RunApprovalConflictError(f"run approval {row.id} is already {status}")
            if status == "pending":
                await _check_may_decide(session, operator, row, decision="turn down")
            # Written only while the row is still open: a block or an end at
            # the same moment keeps its own values, and this revoke gets 409.
            stored = await session.execute(
                update(RunApproval)
                .where(
                    RunApproval.id == row.id,
                    RunApproval.revoked_at.is_(None),
                    RunApproval.ended_at.is_(None),
                )
                .values(revoked_at=now, revoked_by_sub=operator.sub, revoked_reason=reason)
                .returning(RunApproval.id)
                .execution_options(synchronize_session=False)
            )
            revoked = stored.scalar_one_or_none() is not None
            await session.refresh(row)
            if not revoked:
                raise RunApprovalConflictError(
                    f"run approval {row.id} is already {_status(row, now)}"
                )
            await session.commit()
            read = _read(row, now)
        _log.info(
            "run_approval_revoked",
            tenant_id=str(operator.tenant_id),
            run_approval_id=str(run_approval_id),
            revoked_by_sub=operator.sub,
        )
        return read

    async def end(self, operator: Operator, run_approval_id: uuid.UUID) -> RunApprovalRead:
        """The principal that asked ends its run; the approval covers nothing more."""
        now = datetime.now(UTC)
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            row = await _load(session, operator.tenant_id, run_approval_id)
            if row.principal_sub != operator.sub:
                raise RunApprovalNotFoundError("run_approval_not_found")
            status = _status(row, now)
            if status not in ("pending", "approved"):
                raise RunApprovalConflictError(f"run approval {row.id} is already {status}")
            row.ended_at = now
            await session.commit()
            read = _read(row, now)
        _log.info(
            "run_approval_ended",
            tenant_id=str(operator.tenant_id),
            run_approval_id=str(run_approval_id),
            principal_sub=operator.sub,
        )
        return read
