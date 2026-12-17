# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: cohesive CRUD + enforcement unit (create-time review,
# lookup, dispatch-time consult) that predates this change at ~650 lines;
# splitting the grant service from its enforcement path is out of scope for a
# surgical bug fix.

"""Standing scoped auto-approval grants for service principals (#3151 / #3152).

Two layers over the :class:`~meho_backplane.db.models.ServicePrincipalGrant`
table:

* **CRUD service** — :class:`ServicePrincipalGrantService`, the single code
  path the operator-only REST surface
  (:mod:`meho_backplane.api.v1.service_grants`) dispatches through. Create
  IS the review (``reason`` required, deny-by-default absent a match, no
  wildcards, delete-shaped ops refused), list, and revoke (soft-delete).
  Every read flags **orphaned** grants (#3430): a concrete ``target_id``
  that no longer points at a live target (:func:`classify_orphaned_grants`).

* **Enforcement** — :func:`consult_and_record_grant`, called by the
  policy gate's decision
  (:func:`meho_backplane.operations.decide_call.decide_call`) for a
  **service** principal whose op would otherwise park. It looks up a live
  matching grant and, when one exists, records the use in the **approvals
  audit ledger** ("auto-granted by standing grant ``<id>``") with the same
  ``method='APPROVAL'`` / ``path='approval.decision'`` shape a human
  approval decision writes — so a grant use is as visible on the ledger as
  a human clicking Approve — then returns the grant id so the gate can
  clear.

Enforcement is **service-principal-only** (mirroring how
:class:`AgentPermission` is consulted only for ``principal_kind=agent``):
a human ``USER`` operator keeps the default-allow + queue-on-approval
contract, and agents use the agent-permission model.

Delete-shaped guardrail
-----------------------

A grant is the *floor* of what runs unattended, never a bypass of a
modeled destructive gate, so :meth:`ServicePrincipalGrantService.create`
refuses delete-shaped ops. Three signs on the op id or its stored row:

* a name pattern of the built-in list
  (:data:`~meho_backplane.delete_names.STANDING_GRANT_DELETE_PATTERNS`:
  ``DELETE:*`` raw ops plus ``*.delete`` / ``*.destroy`` /
  ``*.remove`` / ``*.purge`` typed ops);
* a vendor action name that means delete (``Destroy``, ``Delete``,
  ``Remove``, ``Unregister`` — the word list the ingest parser uses, in
  :mod:`meho_backplane.delete_names`). VI-JSON exposes a VM destroy as
  ``POST:/VirtualMachine/{moId}/Destroy_Task``, so neither the HTTP method
  nor a pattern sees it (#4632);
* best-effort when a descriptor resolves, the ``destructive`` safety tier,
  ``method='DELETE'`` or a ``destructive`` tag.

The action-name sign and the descriptor signs are checked again when a
grant is consulted at dispatch (:func:`consult_and_record_grant`), so a
grant row that already exists for such an op never lets it run.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from decimal import Decimal
from fnmatch import fnmatchcase
from glob import escape as glob_escape
from typing import TYPE_CHECKING, Any, Final, Literal

import structlog
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.caller_record import caller_columns
from meho_backplane.auth.current_tenant import tenant_role_source_payload
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.broadcast.events import resolve_op_class
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditEventClass,
    AuditLog,
    EndpointDescriptor,
    ServicePrincipalGrant,
    Target,
)
from meho_backplane.delete_names import (
    STANDING_GRANT_DELETE_PATTERNS,
    destructive_action_name_in_op_id,
)
from meho_backplane.op_classes import (
    CREDENTIAL_OP_CLASSES,
    is_credential_capable,
    needs_per_call_approval,
)
from meho_backplane.operations._target_connector_limit import target_picks_other_connector
from meho_backplane.operations.attribute_rules import leaves_out_a_fact
from meho_backplane.operations.caller_address import has_caller_address
from meho_backplane.operations.card_reads import card_reads_open, remembered
from meho_backplane.operations.credential_read import has_credential_read_floor
from meho_backplane.operations.role_floors import role_floor_denial
from meho_backplane.operations.service_grant_schemas import ServiceGrantCreate, ServiceGrantRead
from meho_backplane.policy.approve_rule import may_approve, roles_in_words, roles_that_may_approve
from meho_backplane.policy.explain_asker import WHAT_IF_SUB, WHAT_IF_SUB_REFUSAL

if TYPE_CHECKING:
    from meho_backplane.policy.approvals_part import Role

__all__ = [
    "CREDENTIAL_CARD_LINE",
    "CREDENTIAL_CLASSES",
    "CREDENTIAL_USE_CARD_LINE",
    "GrantApproveRuleError",
    "GrantValidationError",
    "ServicePrincipalGrantService",
    "always_wait_grant_reason",
    "caller_address_grant_reason",
    "classify_orphaned_grants",
    "consult_and_record_grant",
    "count_live_grants_for_principal",
    "cover_refusal_by_level",
    "credential_call_waits",
    "credential_grant_reason",
    "credential_refusal",
    "delete_grant_reason",
    "delete_shaped_refusal_reason",
    "descriptor_credential_card_line",
    "descriptor_credential_reason",
    "descriptor_credential_waits",
    "find_live_grant",
    "never_covered_reason",
    "null_target_only_park_hint",
    "only_uses_credential",
    "per_call_approval_grant_reason",
]

_log = structlog.get_logger(__name__)

#: Default paging cap for :meth:`ServicePrincipalGrantService.list_`.
DEFAULT_LIST_LIMIT: int = 100

#: Synthetic audit fields mirroring an ``approval.decision`` row so a grant
#: use is queryable identically to a human decision (see
#: :func:`~meho_backplane.operations.approval_queue._write_audit_row`).
_GRANT_USE_METHOD: str = "APPROVAL"
_GRANT_USE_PATH: str = "approval.decision"
_GRANT_USE_STATUS_CODE: int = 200


class GrantValidationError(Exception):
    """Raised for semantic validation failures on grant creation.

    Covers: a wildcard in ``op_id`` / ``connector_id`` / ``principal_sub``;
    a delete-shaped op (never grantable); a past / naive ``expires_at``; or
    a duplicate active grant for the same fully-scoped key. The REST route
    maps this to HTTP 422.
    """

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


class GrantRoleFloorError(GrantValidationError):
    """The person who makes the grant is below the op's role floor.

    A standing grant lets a service principal run the op with no person in
    the loop, so the person who makes it must hold the role the op needs
    from a person (:mod:`meho_backplane.operations.role_floors`), the same
    rule as for the person who approves a parked call. ``targets.register``
    and the ``topology.*`` writes need ``tenant_admin``. The REST route
    maps this to HTTP 403 ``role_floor_required``. It subclasses
    :class:`GrantValidationError`, so a caller that catches that one still
    refuses the grant.
    """


class GrantApproveRuleError(GrantValidationError):
    """The person who makes the grant may not approve the calls it covers.

    A standing grant approves the service principal's calls ahead of time,
    so its maker must be a person the one approve rule
    (:func:`~meho_backplane.policy.approve_rule.may_approve`) lets approve
    such a call: the same role table and the same stricter entries of the
    stored policy files (``approvals.levels``, ``approvals.operations``).
    The REST route maps this to HTTP 403 ``approval_group_required``. It
    subclasses :class:`GrantValidationError`, so a caller that catches that
    one still refuses the grant.
    """


# ---------------------------------------------------------------------------
# Create-time validation helpers
# ---------------------------------------------------------------------------


#: A well-formed HTTP-style ``op_id`` ending in a **literal** query string.
#:
#: Some ingested operations carry a ``?action=<verb>`` (or a multi-param)
#: query string as a literal part of their canonical op id. The ingest parser
#: keeps the query of such a path, so the op id looks like
#: ``POST:/items/{id}?action=start``. That ``?`` is part of the exact op id,
#: not a glob — grant matching is exact string equality (see
#: :func:`find_live_grant`), so the literal is safe. This matches exactly one
#: ``?`` (no ``*``), followed by one or more ``key=value`` pairs joined by
#: ``&`` (keys / values are ``[A-Za-z0-9_.-]``, so hyphenated keys fit).
_LITERAL_QUERY_STRING_OP_ID: re.Pattern[str] = re.compile(
    r"^[A-Z]+:/[^?*]+\?[A-Za-z0-9_.-]+=[A-Za-z0-9_.-]+"
    r"(?:&[A-Za-z0-9_.-]+=[A-Za-z0-9_.-]+)*$"
)


def _reject_wildcards(payload: ServiceGrantCreate) -> None:
    """Refuse glob metacharacters in the exact-scope fields (#3151).

    Creating a grant is the operator's explicit per-op review, so
    ``op_id``, ``connector_id``, and ``principal_sub`` must each name one
    exact value — a ``*`` (or a bare ``?``) would silently widen the
    unattended surface past what the operator reviewed. ``*`` is never
    permitted anywhere.

    The one exception is a **literal** query string on an HTTP-style
    ``op_id`` (for example an op id ending in ``?action=start``): some
    ingested ops carry a ``?key=value`` suffix as a literal part of their
    exact op id, and grant matching is exact string equality, so such an op
    id is accepted verbatim (see :data:`_LITERAL_QUERY_STRING_OP_ID`). A
    ``?`` anywhere else — a malformed op id, or a ``connector_id`` /
    ``principal_sub`` — is still a rejected glob.
    """

    def _wildcard_error(field: str, value: str) -> GrantValidationError:
        return GrantValidationError(
            f"{field} must be an exact value; wildcards are not permitted "
            f"(got {value!r}). A standing grant is the operator's explicit "
            "per-op review, not a pattern."
        )

    for field, value in (
        ("op_id", payload.op_id),
        ("connector_id", payload.connector_id),
        ("principal_sub", payload.principal_sub),
    ):
        if "*" in value:
            raise _wildcard_error(field, value)
        if "?" in value:
            if field == "op_id" and _LITERAL_QUERY_STRING_OP_ID.match(value):
                continue
            if field == "op_id":
                raise GrantValidationError(
                    "op_id may contain a literal query string like "
                    f"'?action=start' (got {value!r}); glob wildcards are not "
                    "permitted."
                )
            raise _wildcard_error(field, value)


def _validate_expires_at(expires_at: datetime | None) -> None:
    """Raise :exc:`GrantValidationError` when *expires_at* is naive or past."""
    if expires_at is None:
        return
    if expires_at.tzinfo is None:
        raise GrantValidationError("expires_at must be a timezone-aware datetime (UTC preferred)")
    if expires_at <= datetime.now(UTC):
        raise GrantValidationError(
            f"expires_at {expires_at.isoformat()} is in the past; "
            "a time-bounded grant must expire in the future"
        )


def delete_grant_reason(
    op_id: str,
    patterns: tuple[str, ...],
    descriptor: EndpointDescriptor | None = None,
) -> str | None:
    """Return why *op_id* (and its row, when known) carries a delete sign.

    One rule for every reader: a name pattern of *patterns*, a vendor delete
    action name (#4632), and, when a descriptor is given, the ``destructive``
    safety level, the HTTP verb ``DELETE`` or the ``destructive`` tag.
    ``None`` when the op has no delete sign.
    """
    reason = delete_shaped_refusal_reason(op_id, patterns)
    if reason is None and descriptor is not None:
        reason = _delete_shaped_reason_by_descriptor(descriptor)
    return reason


#: The op classes of an operation that reads, writes, makes or uses a credential.
CREDENTIAL_CLASSES: Final[frozenset[str]] = CREDENTIAL_OP_CLASSES


def credential_grant_reason(op_id: str, stored_op_class: str | None = None) -> str | None:
    """Return why no grant and no run approval covers *op_id*, or ``None`` when one can.

    For an operation that leaves out a fact, a call that reads, writes, makes
    or uses a credential (the classes in :data:`CREDENTIAL_CLASSES`) waits
    for a person on each call: no standing grant, no agent grant and no run
    approval covers it (:func:`never_covered_reason`). Grant create and run
    approval create use this reason for such an operation, and for an
    operation with no stored row. An operation that declares all nine facts
    is covered by its level (:func:`consult_and_record_grant`). The class comes
    from *stored_op_class* (the class a connector's safety floor stored on
    the row of an ingested operation) and from the op id
    (:func:`resolve_op_class`). A step of a multi-step operation has only
    its op id. An operation a connector marked with
    :func:`~meho_backplane.op_classes.declare_credential_capable` counts too,
    whatever its class.
    """
    if (
        not is_credential_capable(op_id)
        and resolve_op_class(op_id, stored_op_class) not in CREDENTIAL_CLASSES
    ):
        return None
    return _credential_reason_text(op_id, only_uses=only_uses_credential(op_id, stored_op_class))


def only_uses_credential(op_id: str, stored_op_class: str | None = None) -> bool:
    """True for a ``credential_use`` operation that no connector marked credential capable."""
    return (
        not is_credential_capable(op_id)
        and resolve_op_class(op_id, stored_op_class) == "credential_use"
    )


def _credential_reason_text(op_id: str, *, only_uses: bool) -> str:
    action = "uses a credential" if only_uses else "reads, writes or makes a credential"
    return (
        f"A standing grant, an agent grant or a run approval never covers {op_id!r}: "
        f"it {action}, so a person approves each call."
    )


def credential_refusal(op_id: str, stored_op_class: str | None = None) -> str | None:
    """The answer when someone makes a grant or a run approval for *op_id*, or ``None``.

    The reason of :func:`credential_grant_reason`, and what to do.
    """
    reason = credential_grant_reason(op_id, stored_op_class)
    if reason is None:
        return None
    return f"{reason} Leave it out."


def credential_call_waits(op_id: str, stored_op_class: str | None = None) -> bool:
    """Return whether the credential class of *op_id* asks for a person's approval of a call.

    For an operation that declares all nine facts, the gate decides by the
    level in force, and a standing grant or a run approval can cover a
    ``dangerous`` call (:func:`consult_and_record_grant`).

    True for every ``credential_mint``, ``credential_write`` and
    ``credential_use`` operation.
    A ``credential_read`` operation waits when its floor applies
    (:func:`~meho_backplane.operations.credential_read.has_credential_read_floor`):
    a read that is marked in code as one that returns no secret value runs
    at once. ``vault.kv.read`` waits only for a call with ``reveal_secret``;
    that call has a raised risk level and the approval flag on its row.
    An operation a connector marked with
    :func:`~meho_backplane.op_classes.declare_credential_capable` always waits.
    """
    if is_credential_capable(op_id):
        return True
    op_class = resolve_op_class(op_id, stored_op_class)
    if op_class == "credential_read":
        return has_credential_read_floor(op_id, stored_op_class=stored_op_class)
    return op_class in CREDENTIAL_CLASSES


#: The line on the approval card of a call that reads, writes or makes a credential.
CREDENTIAL_CARD_LINE: Final[str] = (
    "This call waits for a person every time: it can read, write or make a credential, "
    "so no standing grant, agent grant or run approval covers it."
)

#: The line on the approval card of a ``credential_use`` call.
CREDENTIAL_USE_CARD_LINE: Final[str] = (
    "This call waits for a person every time: it uses a credential, "
    "so no standing grant, agent grant or run approval covers it."
)


def descriptor_credential_reason(descriptor: EndpointDescriptor) -> str | None:
    """:func:`credential_grant_reason` for the row of one call.

    Also not ``None`` when the params of this call make it a credential
    call (``credential_call`` on the row, set by
    :func:`~meho_backplane.operations.wait_when_set.raise_descriptor_for_params`).
    """
    if getattr(descriptor, "credential_call", False):
        return _credential_reason_text(descriptor.op_id, only_uses=False)
    return credential_grant_reason(descriptor.op_id, getattr(descriptor, "op_class", None))


def descriptor_credential_card_line(descriptor: EndpointDescriptor) -> str:
    """The approval card line of a credential call: :data:`CREDENTIAL_USE_CARD_LINE` for a use."""
    if not getattr(descriptor, "credential_call", False) and only_uses_credential(
        descriptor.op_id, getattr(descriptor, "op_class", None)
    ):
        return CREDENTIAL_USE_CARD_LINE
    return CREDENTIAL_CARD_LINE


def descriptor_credential_waits(descriptor: EndpointDescriptor) -> bool:
    """:func:`credential_call_waits` for the row of one call, with its params' mark."""
    if getattr(descriptor, "credential_call", False):
        return True
    return credential_call_waits(descriptor.op_id, getattr(descriptor, "op_class", None))


def per_call_approval_grant_reason(
    op_id: str, descriptor: EndpointDescriptor | None = None
) -> str | None:
    """Return why a grant cannot cover *op_id*, or ``None`` when it can.

    A connector marks an operation with
    :func:`~meho_backplane.op_classes.declare_per_call_approval` when a
    person approves each of its calls. Grant create refuses it and
    :func:`consult_and_record_grant` never lets a grant row clear it. A
    mark for one connector counts for the connector of *descriptor*; with
    no descriptor, a mark of any connector counts.
    """
    if not needs_per_call_approval(
        op_id, getattr(descriptor, "product", None), getattr(descriptor, "impl_id", None)
    ):
        return None
    return f"A standing grant cannot cover {op_id}: a person approves each call."


def caller_address_grant_reason(descriptor: EndpointDescriptor | None) -> str | None:
    """Return why a grant cannot cover *descriptor*, or ``None`` when it can.

    An operation with a parameter marked ``x-meho-caller-address: true``
    connects to an address the caller gives. A grant covers an operation,
    a connector and a target, never the address in the call. So for an
    operation that leaves out a fact a person approves each call: grant
    create refuses it, and :func:`consult_and_record_grant` never lets a
    grant row clear it. An operation that declares all nine facts is
    covered by its level: up to ``dangerous``.
    """
    if descriptor is None or not has_caller_address(descriptor.parameter_schema):
        return None
    return (
        f"op {descriptor.op_id!r} connects to an address the caller gives; "
        "a standing grant never covers it, a person approves each call"
    )


def always_wait_grant_reason(descriptor: EndpointDescriptor | None) -> str | None:
    """Return why a grant cannot cover *descriptor*, or ``None`` when it can.

    A call can carry the "always wait" mark
    (:attr:`~meho_backplane.db.models.EndpointDescriptor.policy_always_wait`,
    set when the row is looked up). Then a person approves each call:
    grant create refuses it, and :func:`consult_and_record_grant` never
    lets a grant row clear it, also a grant made before the entry.
    """
    if descriptor is None or not descriptor.policy_always_wait:
        return None
    return (
        f"op {descriptor.op_id!r} is classified to always wait; "
        "a standing grant never covers it, a person approves each call"
    )


#: The kinds of operation that no standing grant and no run approval covers,
#: in the order :func:`never_covered_reason` checks them.
NeverCoveredKind = Literal[
    "credential", "per_call_approval", "caller_address", "always_wait", "delete_shaped"
]


def never_covered_reason(descriptor: EndpointDescriptor) -> tuple[NeverCoveredKind, str] | None:
    """Return why no standing grant and no run approval covers *descriptor*.

    MEHO asks it only for an operation that leaves out a fact
    (:func:`~meho_backplane.operations.attribute_rules.leaves_out_a_fact`).
    One rule for both call-time checks: :func:`consult_and_record_grant` and
    the run approval gate
    (:func:`meho_backplane.operations.run_approval_gate.consult_and_record_run_approval`).
    The answer is the first of: a call that reads, writes or makes a
    credential (:func:`credential_grant_reason`, by stored class or op id),
    per-call approval, a caller-address field, always wait, and a delete
    sign. ``None`` when none holds.
    """
    op_id = descriptor.op_id
    patterns = STANDING_GRANT_DELETE_PATTERNS
    checks: tuple[tuple[NeverCoveredKind, str | None], ...] = (
        ("credential", descriptor_credential_reason(descriptor)),
        ("per_call_approval", per_call_approval_grant_reason(op_id, descriptor)),
        ("caller_address", caller_address_grant_reason(descriptor)),
        ("always_wait", always_wait_grant_reason(descriptor)),
        ("delete_shaped", delete_grant_reason(op_id, patterns, descriptor)),
    )
    for kind, reason in checks:
        if reason is not None:
            return kind, reason
    return None


def delete_shaped_refusal_reason(op_id: str, patterns: tuple[str, ...]) -> str | None:
    """Return why *op_id* is delete-shaped by its id alone, or ``None`` (#3349).

    Two signs need no stored row: a name pattern and a vendor action
    name that means delete (#4632). The governed-subop discovery surface
    (:func:`meho_backplane.operations.governed_subops.classify_subop_grantability`)
    flags a child op un-grantable through this single-sourced rule — the same
    one :meth:`ServicePrincipalGrantService.create` refuses on — so a rollback
    / delete leg is flagged on discovery exactly as it would be refused at
    grant-create time.
    """
    pattern_reason = _delete_shaped_reason_by_pattern(op_id, patterns)
    if pattern_reason is not None:
        return pattern_reason
    return _delete_shaped_reason_by_action_name(op_id)


def _delete_shaped_reason_by_action_name(op_id: str) -> str | None:
    """Return a refusal reason if the op id ends in a vendor delete action name.

    ``POST:/VirtualMachine/{moId}/Destroy_Task`` is a delete even though its
    method is ``POST`` and no pattern names it. The rule and the word list
    are the ingest parser's (:mod:`meho_backplane.delete_names`), so the
    grant checks and the parser cannot drift.
    """
    action_name = destructive_action_name_in_op_id(op_id)
    if action_name is None:
        return None
    return (
        f"op {op_id!r} is a delete (vendor action name {action_name!r}); "
        "delete operations are never grantable — a standing grant is the floor "
        "of what runs unattended, not a bypass of a destructive gate"
    )


def _delete_shaped_reason_by_pattern(op_id: str, patterns: tuple[str, ...]) -> str | None:
    """Return a refusal reason if *op_id* matches a delete-shaped glob of *patterns*.

    Case-sensitive ``fnmatchcase`` over the exact op id — raw HTTP ops are
    upper-cased (``DELETE:/path``) and typed ops are dotted lower-case
    (``vault.sys.policy.delete``), so the default pattern set is spelled to
    match both without case folding.
    """
    for pattern in patterns:
        if fnmatchcase(op_id, pattern):
            return (
                f"op {op_id!r} is delete-shaped (matches configured pattern "
                f"{pattern!r}); delete-shaped operations are never grantable — "
                "a standing grant is the floor of what runs unattended, not a "
                "bypass of a destructive gate"
            )
    return None


def _delete_shaped_reason_by_descriptor(descriptor: EndpointDescriptor) -> str | None:
    """Return a refusal reason if the resolved descriptor marks destruction.

    Best-effort second check (only when a descriptor resolves): the
    ``destructive`` safety tier (#3183) on the row or in the code
    (``code_safety_level``, so a lowered level is still a delete), the HTTP
    ``DELETE`` verb, or a hand-authored ``destructive`` tag on a typed op. The three inputs
    single-source the delete-shaped classification — ``DELETE:`` verbs and
    ``destructive``-tagged typed ops are the shapes an operator resolves
    into the ``destructive`` tier, so once the tier is set it is itself the
    authoritative signal.

    The level counts on the row and in the code: an admin's edit that lowers
    the row's level keeps the delete sign of a ``destructive`` operation.
    """
    if "destructive" in (descriptor.safety_level, getattr(descriptor, "code_safety_level", None)):
        return (
            f"op {descriptor.op_id!r} is safety_level=destructive; delete-shaped "
            "operations are never grantable — a standing grant is the floor of "
            "what runs unattended, not a bypass of a destructive gate"
        )
    method = (descriptor.method or "").upper()
    if method == "DELETE":
        return (
            f"op {descriptor.op_id!r} is a DELETE operation; delete-shaped "
            "operations are never grantable"
        )
    tags = descriptor.tags or []
    if "destructive" in tags:
        return (
            f"op {descriptor.op_id!r} carries the 'destructive' tag; "
            "delete-shaped operations are never grantable"
        )
    return None


def _check_creator_role(payload: ServiceGrantCreate, creator_role: TenantRole) -> None:
    """Refuse a grant whose maker lacks the role the operation needs."""
    floor_denial = role_floor_denial(payload.op_id, creator_role)
    if floor_denial is not None:
        raise GrantRoleFloorError(
            f"a standing grant for {payload.op_id!r} lets the service principal run it "
            f"with no approval, so the person who makes it needs the op's role: "
            f"{floor_denial}"
        )


async def _named_target(tenant_id: uuid.UUID, target_id: uuid.UUID | None) -> Any:
    """The live target a grant names, or ``None`` for a grant that names none.

    Raises :class:`GrantValidationError` when *tenant_id* has no live
    target with that id.
    """
    if target_id is None:
        return None
    from meho_backplane.targets.resolver import resolve_target_by_id

    async with get_sessionmaker()() as session:
        target = await resolve_target_by_id(session, tenant_id, target_id)
    if target is None:
        raise GrantValidationError(
            f"target {target_id} was not found in this tenant, so a grant cannot name it"
        )
    return target


def _marked_refusal(op_id: str, descriptor: EndpointDescriptor) -> str | None:
    """Why a mark of its connector keeps every cover from *op_id*, or ``None``."""
    per_call_reason = per_call_approval_grant_reason(op_id, descriptor)
    if per_call_reason is not None:
        return per_call_reason
    if is_credential_capable(op_id):
        return credential_refusal(op_id) or ""
    return None


def _level_refusal(op_id: str, level: Any, target: Any, cover: str) -> str | None:
    """Why the level in force *level* keeps a *cover* from *op_id* on *target*, or ``None``."""
    if level.level == "destructive":
        where = " on this target" if target is not None else ""
        return (
            f"op {op_id!r} is destructive{where} ({', '.join(level.reasons)}); a "
            f"destructive call always waits for a person, so no {cover} covers it"
        )
    if level.always_waits:
        return (
            f"every call of op {op_id!r} waits for a person "
            f"({', '.join(level.reasons)}), so no {cover} covers it"
        )
    return None


async def cover_refusal_by_level(
    tenant_id: uuid.UUID,
    op_id: str,
    descriptor: EndpointDescriptor,
    target: Any = None,
    *,
    cover: str = "standing grant",
) -> str | None:
    """Why no *cover* can cover a call of *op_id*, or ``None``; for a fully declared operation.

    The one check for making a standing grant and for asking for a run
    approval. A cover is refused when the level in force is
    ``destructive``, when every call of the operation waits for a person
    (:attr:`~meho_backplane.policy.level.LevelInForce.always_waits`), and
    when its connector marked it "a person approves each call"
    (:func:`per_call_approval_grant_reason`) or as credential capable. A
    ``dangerous`` operation, also one with a credential or an address the
    caller gives, may get a cover. *target* is the one target the cover
    names, so its high-risk mark counts.
    """
    from meho_backplane.operations.call_level import call_level

    marked = _marked_refusal(op_id, descriptor)
    if marked is not None:
        return marked
    level = await call_level(tenant_id, descriptor, target)
    return _level_refusal(op_id, level, target, cover)


#: The levels a standing grant can cover: a ``destructive`` call always waits.
_COVERABLE_LEVELS: Final[tuple[str, ...]] = ("safe", "caution", "dangerous")


async def _check_approve_rule(
    tenant_id: uuid.UUID, payload: ServiceGrantCreate, levels: tuple[str, ...], creator: Role
) -> None:
    """Refuse a grant whose maker may not approve the calls it covers.

    The one approve rule decides, as for a person who approves a waiting
    call: the maker's role (*creator*), each level in *levels* a call the
    grant covers may have, and the stricter entries of the stored policy
    files of the install and the tenant. *levels* is the level in force of a
    call of the operation on the grant's one target (or on no target); for
    an operation MEHO cannot find yet it is every level a grant can cover,
    since a stricter entry may name any of them. The maker must be allowed
    for every level. The relation is ``own_agent``: the maker becomes one of
    the people behind the service login's calls the grant covers. A refusal
    puts its rule on the audit row of the attempt (``approval_rule``).
    """
    from meho_backplane.operations.approval_queue import load_approve_policy

    stricter = (await load_approve_policy(tenant_id)).stricter(payload.op_id)
    refused: list[tuple[tuple[Role, ...], str, str]] = []
    for level in levels:
        answer = may_approve(creator, level, relation="own_agent", stricter=stricter)
        if not answer.yes:
            who = roles_that_may_approve(level, relation="own_agent", stricter=stricter)
            refused.append((who, level, answer.rule))
    if not refused:
        return
    # The strictest level is the one the fewest roles may approve.
    who, level, rule = min(refused, key=lambda entry: len(entry[0]))
    structlog.contextvars.bind_contextvars(audit_approval_rule=rule)
    what = f"approves its {level} calls ahead of time, so only a person who may approve them"
    if len(levels) > 1:
        what = (
            "approves its calls ahead of time. MEHO cannot find the operation yet, so its "
            f"calls may be {', '.join(levels[:-1])} or {levels[-1]}, and only a person who may "
            "approve each of them"
        )
    why = ""
    if stricter.not_readable_in:
        why = f" The stored policy of {stricter.not_readable_in} cannot be read."
    raise GrantApproveRuleError(
        f"a standing grant for {payload.op_id!r} {what} may make it: "
        f"{roles_in_words(who)} (rule {rule}).{why}"
    )


async def _review_by_level(
    tenant_id: uuid.UUID,
    payload: ServiceGrantCreate,
    descriptor: EndpointDescriptor,
    creator_role: TenantRole,
    creator: Role,
) -> None:
    """The create check for an operation that declares all nine facts.

    Refused when the maker lacks the operation's role, when no grant can
    cover a call of the operation (:func:`cover_refusal_by_level`), and
    when the maker may not approve such a call (:func:`_check_approve_rule`).
    A grant that names one target is checked with that target, so its
    high-risk mark counts; a target the maker's tenant does not have is
    refused.
    """
    from meho_backplane.operations.call_level import call_level

    marked = _marked_refusal(payload.op_id, descriptor)
    if marked is not None:
        raise GrantValidationError(marked)
    _check_creator_role(payload, creator_role)
    _validate_expires_at(payload.expires_at)
    target = await _named_target(tenant_id, payload.target_id)
    level = await call_level(tenant_id, descriptor, target)
    refusal = _level_refusal(payload.op_id, level, target, "standing grant")
    if refusal is not None:
        raise GrantValidationError(refusal)
    await _check_approve_rule(tenant_id, payload, (level.level,), creator)


async def _resolve_descriptor_for_classification(
    tenant_id: uuid.UUID,
    connector_id: str,
    op_id: str,
) -> EndpointDescriptor | None:
    """Best-effort descriptor lookup for the delete-shaped tag/method check.

    Returns ``None`` (skip the descriptor-level check, keep the pattern
    check authoritative) when ``connector_id`` does not parse or no
    descriptor resolves — a grant must not be blocked purely on ingestion
    timing / version drift.
    """
    from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id

    product, version, impl_id = parse_connector_id(connector_id)
    return await lookup_descriptor(
        tenant_id=tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
    )


# ---------------------------------------------------------------------------
# Orphaned-grant classification (read time, #3430)
# ---------------------------------------------------------------------------


def _orphan_remediation(target_id: uuid.UUID, old_name: str | None) -> str:
    """Plain-language fix for a grant whose concrete target is gone.

    ``target_name_pattern`` is an ``fnmatchcase`` glob, and target names may
    hold ``*``, ``?`` or ``[``. The suggested pattern escapes them so it
    matches the old name literally, not a different target.
    """
    example = (
        f"target_name_pattern={glob_escape(old_name)!r}"
        if old_name
        else "target_name_pattern or target_product"
    )
    return (
        f"Target {target_id} no longer exists: it was deleted, or registered "
        "again under a new id. This grant can never match, so the op waits for "
        "approval. To fix it, create a new grant with a target selector (for "
        f"example {example}), which matches by name or product and survives a "
        "new registration. Then revoke this grant."
    )


async def classify_orphaned_grants(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    entries: Sequence[ServiceGrantRead],
) -> list[ServiceGrantRead]:
    """Flag grants whose concrete ``target_id`` no longer resolves (#3430).

    A grant is **orphaned** when it is not revoked, carries a concrete
    ``target_id``, and no live (``deleted_at IS NULL``) target with that id
    exists in the tenant. That happens when the target was deleted, or when
    it was registered again: the new registration gets a new id, so the old
    grant never matches again (:func:`find_live_grant` matches ``target_id``
    exactly).

    This is a read-time check only. It never revokes or changes a grant;
    cleanup stays an operator decision. Selector and targetless grants are
    never orphaned (they do not point at one target id). One query finds the
    live targets; a second, only when something is orphaned, reads the old
    target names (soft-deleted rows keep them) for the remediation hint.
    """
    candidate_ids = {
        entry.target_id
        for entry in entries
        if entry.target_id is not None and entry.revoked_at is None
    }
    if not candidate_ids:
        return list(entries)

    live_ids = set(
        (
            await session.execute(
                select(Target.id).where(
                    Target.tenant_id == tenant_id,
                    Target.id.in_(candidate_ids),
                    Target.deleted_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    missing_ids = candidate_ids - live_ids
    if not missing_ids:
        return list(entries)

    old_names: dict[uuid.UUID, str] = {
        row.id: row.name
        for row in (
            await session.execute(
                select(Target.id, Target.name).where(
                    Target.tenant_id == tenant_id,
                    Target.id.in_(missing_ids),
                )
            )
        ).all()
    }
    classified: list[ServiceGrantRead] = []
    for entry in entries:
        if entry.target_id in missing_ids and entry.revoked_at is None:
            entry = entry.model_copy(
                update={
                    "orphaned": True,
                    "orphan_remediation": _orphan_remediation(
                        entry.target_id, old_names.get(entry.target_id)
                    ),
                }
            )
        classified.append(entry)
    return classified


# ---------------------------------------------------------------------------
# CRUD service (operator-only REST surface)
# ---------------------------------------------------------------------------


class ServicePrincipalGrantService:
    """Tenant-scoped CRUD over :class:`~meho_backplane.db.models.ServicePrincipalGrant`.

    Stateless and async; each public method opens its own session, commits,
    and closes (mirrors :class:`~meho_backplane.agents.grants.AgentGrantService`).
    Callers own the ``require_role(TenantRole.OPERATOR)`` gate — the service
    does not enforce roles.
    """

    def __init__(self) -> None:
        self._log = structlog.get_logger()

    async def create(
        self,
        tenant_id: uuid.UUID,
        created_by_sub: str,
        payload: ServiceGrantCreate,
        *,
        from_console: bool = False,
        creator_role: TenantRole = TenantRole.OPERATOR,
        creator_platform_admin: bool = False,
    ) -> ServiceGrantRead:
        """Create one standing grant row after the full create-time review.

        Refuses wildcards, delete-shaped ops, ops that connect to an address
        the caller gives, and past/naive expiries;
        raises :exc:`GrantValidationError` (→ 422) on any of those or on a
        duplicate active grant for the same fully-scoped key (a duplicate
        target selector included, #3349).

        ``creator_role`` is the role of the person who makes the grant. An
        op with a role floor needs at least that role
        (:exc:`GrantRoleFloorError`). The default is the lowest role that
        makes grants, so a caller that does not pass it is held to the floor.
        ``creator_platform_admin`` says the maker is a platform admin. The
        maker must also be a person the one approve rule lets approve the
        calls the grant covers (:exc:`GrantApproveRuleError`).
        """
        await self._review(
            tenant_id,
            payload,
            from_console=from_console,
            creator_role=creator_role,
            creator_platform_admin=creator_platform_admin,
        )
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            entry = await self._insert(session, tenant_id, created_by_sub, payload)
            await session.commit()
            (entry,) = await classify_orphaned_grants(session, tenant_id, [entry])

        self._log.info(
            "service_grant_created",
            tenant_id=str(tenant_id),
            grant_id=str(entry.id),
            principal_sub=payload.principal_sub,
            op_id=payload.op_id,
            connector_id=payload.connector_id,
            target_id=str(payload.target_id) if payload.target_id else None,
            target_product=payload.target_product,
            target_name_pattern=payload.target_name_pattern,
            created_by_sub=created_by_sub,
            expires_at=payload.expires_at.isoformat() if payload.expires_at else None,
        )
        return entry

    @staticmethod
    async def _review(
        tenant_id: uuid.UUID,
        payload: ServiceGrantCreate,
        *,
        from_console: bool,
        creator_role: TenantRole,
        creator_platform_admin: bool = False,
    ) -> type[ServicePrincipalGrant]:
        """Run the full create-time review; return the table the grant goes in.

        Raises when the grant is refused. *from_console* says whether the
        web console asked. The review is the same for both ways.

        Opens no session of its own except the descriptor lookup, so a
        caller may run it before it writes. The role floor of the op is
        checked against *creator_role* here, and the one approve rule
        against the maker's role, so every path that makes a grant checks
        both.
        """
        from meho_backplane.operations.approval_queue import approver_role_of
        from meho_backplane.operations.call_level import call_level

        creator = approver_role_of(
            creator_role,
            platform_admin=creator_platform_admin and creator_role == TenantRole.TENANT_ADMIN,
        )
        if payload.principal_sub == WHAT_IF_SUB:
            raise GrantValidationError(WHAT_IF_SUB_REFUSAL)
        _reject_wildcards(payload)
        descriptor = await _resolve_descriptor_for_classification(
            tenant_id, payload.connector_id, payload.op_id
        )
        if descriptor is not None and not leaves_out_a_fact(descriptor):
            await _review_by_level(tenant_id, payload, descriptor, creator_role, creator)
            return ServicePrincipalGrant
        credential_reason = credential_refusal(payload.op_id)
        if credential_reason is not None:
            raise GrantValidationError(credential_reason)
        per_call_reason = per_call_approval_grant_reason(payload.op_id, descriptor)
        if per_call_reason is not None:
            raise GrantValidationError(per_call_reason)
        _check_creator_role(payload, creator_role)
        _validate_expires_at(payload.expires_at)

        stored_op_class = getattr(descriptor, "op_class", None)
        address_reason = (
            credential_refusal(payload.op_id, stored_op_class)
            or caller_address_grant_reason(descriptor)
            or always_wait_grant_reason(descriptor)
        )
        if address_reason is not None:
            raise GrantValidationError(address_reason)
        delete_reason = delete_grant_reason(
            payload.op_id, STANDING_GRANT_DELETE_PATTERNS, descriptor
        )
        if delete_reason is not None:
            raise GrantValidationError(delete_reason)
        # An operation MEHO cannot find yet may load at any level a grant
        # covers, so the maker must be allowed for each of them.
        levels = _COVERABLE_LEVELS
        if descriptor is not None:
            target = await _named_target(tenant_id, payload.target_id)
            level_in_force = await call_level(tenant_id, descriptor, target)
            refusal = _level_refusal(payload.op_id, level_in_force, target, "standing grant")
            if refusal is not None:
                raise GrantValidationError(refusal)
            levels = (level_in_force.level,)
        await _check_approve_rule(tenant_id, payload, levels, creator)
        return ServicePrincipalGrant

    async def _insert(
        self,
        session: AsyncSession,
        tenant_id: uuid.UUID,
        created_by_sub: str,
        payload: ServiceGrantCreate,
    ) -> ServiceGrantRead:
        """Add one reviewed grant row to *session* and flush it; the caller commits.

        A grant with the same key that has ended (``expires_at`` in the
        past) but was never revoked does not count as a duplicate (#5424):
        it is marked ``replaced_at`` in the same transaction, which takes
        it out of the unique indexes. A duplicate grant that has not ended
        raises :exc:`GrantValidationError` after the session is rolled
        back, so a multi-row caller writes nothing.
        """
        is_selector = payload.target_product is not None or payload.target_name_pattern is not None
        row = ServicePrincipalGrant(
            tenant_id=tenant_id,
            principal_sub=payload.principal_sub,
            op_id=payload.op_id,
            connector_id=payload.connector_id,
            target_id=payload.target_id,
            target_product=payload.target_product,
            target_name_pattern=payload.target_name_pattern,
            reason=payload.reason,
            created_by_sub=created_by_sub,
            expires_at=payload.expires_at,
        )
        await self._mark_ended_grants_replaced(session, tenant_id, payload)
        # Selector grants are not covered by a DB partial unique index
        # (the nullable selector columns make a portable NULL-safe unique
        # index awkward), so enforce "at most one active selector per
        # (key, product, pattern)" in the CRUD layer to preserve the
        # same duplicate-refusal contract the targeted / targetless
        # indexes give.
        if is_selector:
            try:
                await self._reject_duplicate_selector(session, tenant_id, payload)
            except GrantValidationError:
                await session.rollback()
                raise
        session.add(row)
        try:
            await session.flush()
        except IntegrityError as exc:
            await session.rollback()
            raise GrantValidationError(
                f"an active grant for principal {payload.principal_sub!r} on "
                f"op {payload.op_id!r} / connector {payload.connector_id!r} / "
                f"target {payload.target_id} already exists; revoke it first"
            ) from exc
        await session.refresh(row)
        return ServiceGrantRead.model_validate(row)

    @staticmethod
    async def _mark_ended_grants_replaced(
        session: AsyncSession,
        tenant_id: uuid.UUID,
        payload: ServiceGrantCreate,
    ) -> None:
        """Mark the ended, never revoked grants with this exact key as replaced (#5424).

        An index cannot compare with the current time, so an ended grant
        would still hold its key in ``uq_<table>_*``. Setting
        ``replaced_at`` frees the key for the new row. The ended row keeps
        its ``expires_at`` and ``revoked_at`` and stays in the list. The
        key is matched NULL-safe on the target id and both selector
        columns, so each grant shape only frees its own key.
        """
        now = datetime.now(UTC)
        model = ServicePrincipalGrant
        await session.execute(
            update(model)
            .where(
                model.tenant_id == tenant_id,
                model.principal_sub == payload.principal_sub,
                model.op_id == payload.op_id,
                model.connector_id == payload.connector_id,
                model.target_id.is_not_distinct_from(payload.target_id),
                model.target_product.is_not_distinct_from(payload.target_product),
                model.target_name_pattern.is_not_distinct_from(payload.target_name_pattern),
                model.revoked_at.is_(None),
                model.replaced_at.is_(None),
                model.expires_at.is_not(None),
                model.expires_at <= now,
            )
            .values(replaced_at=now)
        )

    @staticmethod
    async def _reject_duplicate_selector(
        session: AsyncSession,
        tenant_id: uuid.UUID,
        payload: ServiceGrantCreate,
    ) -> None:
        """Raise if a live selector grant with the identical scope exists (#3349).

        The CRUD-layer twin of the ``uq_<table>_*`` partial indexes for
        selector grants (which those indexes deliberately do not cover).
        Matches an active (``revoked_at IS NULL`` and ``replaced_at IS
        NULL``) selector row on the full key plus the exact
        ``(target_product, target_name_pattern)`` pair. Run it after
        :meth:`_mark_ended_grants_replaced`, so an ended grant does not count.
        """
        model = ServicePrincipalGrant
        existing = await session.execute(
            select(model.id)
            .where(
                model.tenant_id == tenant_id,
                model.principal_sub == payload.principal_sub,
                model.op_id == payload.op_id,
                model.connector_id == payload.connector_id,
                model.target_id.is_(None),
                # NULL-safe equality (``IS NOT DISTINCT FROM`` on Postgres,
                # ``IS`` on SQLite) so a NULL selector column compares equal
                # to NULL — a selector with only a product set collides with
                # another product-only selector for the same product.
                model.target_product.is_not_distinct_from(payload.target_product),
                model.target_name_pattern.is_not_distinct_from(payload.target_name_pattern),
                model.revoked_at.is_(None),
                model.replaced_at.is_(None),
            )
            .limit(1)
        )
        if existing.first() is not None:
            raise GrantValidationError(
                f"an active selector grant for principal {payload.principal_sub!r} on "
                f"op {payload.op_id!r} / connector {payload.connector_id!r} / "
                f"target_product={payload.target_product!r} / "
                f"target_name_pattern={payload.target_name_pattern!r} already exists; "
                "revoke it first"
            )

    async def revoke(
        self,
        tenant_id: uuid.UUID,
        grant_id: uuid.UUID,
        revoked_by_sub: str,
        *,
        reason: str | None = None,
    ) -> bool:
        """Soft-delete the grant matching ``(tenant_id, grant_id)``.

        Stamps ``revoked_at`` / ``revoked_by_sub`` / ``revoked_reason`` on a
        still-live row (the row is retained for history). ``reason`` is
        optional: unlike create, a revoke without a reason stays valid.
        Returns ``True`` when a live row was revoked, ``False`` when none
        matched (absent, already revoked, or cross-tenant — the ``tenant_id``
        predicate hides other tenants).
        """
        now = datetime.now(UTC)
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(
                update(ServicePrincipalGrant)
                .where(
                    ServicePrincipalGrant.tenant_id == tenant_id,
                    ServicePrincipalGrant.id == grant_id,
                    ServicePrincipalGrant.revoked_at.is_(None),
                )
                .values(
                    revoked_at=now,
                    revoked_by_sub=revoked_by_sub,
                    revoked_reason=reason,
                )
                .returning(ServicePrincipalGrant.id)
            )
            revoked = result.scalar_one_or_none() is not None
            await session.commit()

        self._log.info(
            "service_grant_revoked",
            tenant_id=str(tenant_id),
            grant_id=str(grant_id),
            revoked_by_sub=revoked_by_sub,
            revoked=revoked,
        )
        return revoked

    async def get(
        self,
        tenant_id: uuid.UUID,
        grant_id: uuid.UUID,
    ) -> ServiceGrantRead | None:
        """Fetch one grant by ``(tenant_id, grant_id)``; ``None`` if absent."""
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(
                select(ServicePrincipalGrant).where(
                    ServicePrincipalGrant.tenant_id == tenant_id,
                    ServicePrincipalGrant.id == grant_id,
                )
            )
            row = result.scalar_one_or_none()
            if row is None:
                return None
            (entry,) = await classify_orphaned_grants(
                session, tenant_id, [ServiceGrantRead.model_validate(row)]
            )
        return entry

    async def list_(
        self,
        tenant_id: uuid.UUID,
        *,
        principal_sub: str | None = None,
        include_revoked: bool = False,
        include_expired: bool = True,
        limit: int = DEFAULT_LIST_LIMIT,
        offset: int = 0,
    ) -> list[ServiceGrantRead]:
        """Return up to *limit* grants for *tenant_id*, newest-first.

        ``include_revoked=False`` (default) hides soft-deleted rows;
        ``True`` returns the full history (revoked rows included).
        ``include_expired=True`` preserves the historic list behavior;
        ``False`` returns only rows that have not reached their expiry.
        Each entry carries the read-time ``orphaned`` flag (#3430, see
        :func:`classify_orphaned_grants`).
        """
        if limit < 0:
            raise ValueError(f"limit must be >= 0; got {limit}")
        if offset < 0:
            raise ValueError(f"offset must be >= 0; got {offset}")
        if limit == 0:
            return []

        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            model = ServicePrincipalGrant
            stmt = (
                select(model)
                .where(model.tenant_id == tenant_id)
                .order_by(model.created_at.desc())
                .limit(limit + offset)
            )
            if principal_sub is not None:
                stmt = stmt.where(model.principal_sub == principal_sub)
            if not include_revoked:
                stmt = stmt.where(model.revoked_at.is_(None))
            if not include_expired:
                now = datetime.now(UTC)
                stmt = stmt.where(or_(model.expires_at.is_(None), model.expires_at > now))
            result = await session.execute(stmt)
            entries = [ServiceGrantRead.model_validate(row) for row in result.scalars().all()]
            entries.sort(key=lambda entry: entry.created_at, reverse=True)
            page = entries[offset : offset + limit]
            return await classify_orphaned_grants(session, tenant_id, page)


# ---------------------------------------------------------------------------
# Enforcement (dispatch-time)
# ---------------------------------------------------------------------------


def _target_uuid(target: Any) -> uuid.UUID | None:
    """Extract a target's UUID id, or ``None`` for a targetless op."""
    raw = getattr(target, "id", None) if target is not None else None
    return raw if isinstance(raw, uuid.UUID) else None


def _live_grant_scope_predicates(
    *,
    tenant_id: uuid.UUID,
    principal_sub: str,
    op_id: str,
    connector_id: str,
    cutoff: datetime,
) -> tuple[Any, ...]:
    """The scope + liveness predicates shared by every grant lookup.

    Exact on ``(tenant, principal_sub, op_id, connector_id)`` with
    revocation and expiry honoured at dispatch time (``revoked_at IS NULL``
    and (``expires_at IS NULL`` or ``expires_at > now``)). The target
    dimension (exact id / selector / targetless) is applied by the caller.
    """
    model = ServicePrincipalGrant
    return (
        model.tenant_id == tenant_id,
        model.principal_sub == principal_sub,
        model.op_id == op_id,
        model.connector_id == connector_id,
        model.revoked_at.is_(None),
        or_(
            model.expires_at.is_(None),
            model.expires_at > cutoff,
        ),
    )


async def _has_grant_rows(session: AsyncSession, tenant_id: uuid.UUID, principal_sub: str) -> bool:
    """True when the login has any grant row in the tenant, live or not."""
    model = ServicePrincipalGrant
    found = await session.execute(
        select(model.id)
        .where(model.tenant_id == tenant_id, model.principal_sub == principal_sub)
        .limit(1)
    )
    return found.first() is not None


def _selector_matches(
    grant: ServicePrincipalGrant,
    *,
    target_product: str | None,
    target_name: str | None,
) -> bool:
    """Whether a selector grant's fingerprint predicate covers this target.

    ``target_product`` (when set) is matched exactly; ``target_name_pattern``
    (when set) is an ``fnmatchcase`` glob over the target name. A dimension
    left NULL on the grant is a "don't care" — but at least one is non-NULL
    (the caller only passes selector grants), so the grant is never a blanket
    any-target match by accident.
    """
    product_ok = grant.target_product is None or grant.target_product == target_product
    name_ok = grant.target_name_pattern is None or (
        target_name is not None and fnmatchcase(target_name, grant.target_name_pattern)
    )
    return product_ok and name_ok


async def find_live_grant(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    principal_sub: str,
    op_id: str,
    connector_id: str,
    target_id: uuid.UUID | None,
    target_product: str | None = None,
    target_name: str | None = None,
    now: datetime | None = None,
) -> ServicePrincipalGrant | None:
    """Return the live grant covering this dispatch, or ``None``.

    Exact match on ``(tenant, principal_sub, op_id, connector_id)`` with
    revocation and expiry both honoured **at dispatch time**. The target
    dimension resolves in this order:

    * **targetless dispatch** (``target_id is None``) — matches a *pure*
      targetless grant only (``target_id`` and both selector columns NULL).
      A selector needs a target fingerprint to match, so it never covers a
      targetless dispatch; and a null ``target_id`` is still **not** a
      wildcard (the #3349 loud-hint case).
    * **target-scoped dispatch** — a concrete-``target_id`` grant is tried
      first (the exact, pre-#3349 match). Absent that, a **selector** grant
      (#3349) matches when the dispatch's ``target_product`` / ``target_name``
      satisfy its predicate (``product`` exact + ``name`` ``fnmatch`` glob).
      The concrete match is preferred so a specific grant always wins over a
      broad selector.
    """
    model = ServicePrincipalGrant
    if card_reads_open() and not await remembered(
        ("grant_rows", tenant_id, principal_sub),
        lambda: _has_grant_rows(session, tenant_id, principal_sub),
    ):
        # The import card asks for each operation: a login with no grant row has no grant.
        return None
    cutoff = now or datetime.now(UTC)
    scope = _live_grant_scope_predicates(
        tenant_id=tenant_id,
        principal_sub=principal_sub,
        op_id=op_id,
        connector_id=connector_id,
        cutoff=cutoff,
    )

    if target_id is None:
        stmt = (
            select(model)
            .where(
                *scope,
                model.target_id.is_(None),
                model.target_product.is_(None),
                model.target_name_pattern.is_(None),
            )
            .limit(1)
        )
        return (await session.execute(stmt)).scalar_one_or_none()

    # Target-scoped dispatch: prefer a concrete-target grant, then selectors.
    exact_stmt = select(model).where(*scope, model.target_id == target_id).limit(1)
    exact = (await session.execute(exact_stmt)).scalar_one_or_none()
    if exact is not None:
        return exact

    selector_stmt = select(model).where(
        *scope,
        model.target_id.is_(None),
        or_(
            model.target_product.isnot(None),
            model.target_name_pattern.isnot(None),
        ),
    )
    candidates = (await session.execute(selector_stmt)).scalars().all()
    for grant in candidates:
        if _selector_matches(grant, target_product=target_product, target_name=target_name):
            return grant
    return None


async def null_target_only_park_hint(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    principal_sub: str,
    op_id: str,
    connector_id: str,
    target_id: uuid.UUID | None,
    now: datetime | None = None,
) -> str | None:
    """Return the #3349 loud-hint when a target-scoped dispatch parks with
    only a *pure* null-target grant as a candidate.

    A grant created with ``target_id=null`` in the belief that null means
    "any target" never matches a target-scoped dispatch (null is matched
    literally, not as a wildcard). Absent a runtime signal that is a silent
    misfire, so when such a dispatch parks and the *only* live candidate for
    ``(principal_sub, op_id, connector_id)`` is a pure null-target grant, the
    gate appends this hint to the park reason. Returns ``None`` for a
    targetless dispatch (there is no mismatch to name) or when no null-target
    grant exists.

    Scoped to the park path only (already the slow path): the extra query
    never touches the auto-execute hot path.
    """
    if target_id is None:
        return None
    cutoff = now or datetime.now(UTC)
    stmt = (
        select(ServicePrincipalGrant.id)
        .where(
            *_live_grant_scope_predicates(
                tenant_id=tenant_id,
                principal_sub=principal_sub,
                op_id=op_id,
                connector_id=connector_id,
                cutoff=cutoff,
            ),
            ServicePrincipalGrant.target_id.is_(None),
            ServicePrincipalGrant.target_product.is_(None),
            ServicePrincipalGrant.target_name_pattern.is_(None),
        )
        .limit(1)
    )
    if (await session.execute(stmt)).first() is None:
        return None
    return (
        "this service login has a standing grant with no target, and such a grant "
        "covers only calls with no target, not a call on any target. Give the grant "
        "this target, or a product or a name pattern of targets, which also matches "
        "targets that are added later"
    )


async def count_live_grants_for_principal(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    principal_sub: str,
    now: datetime | None = None,
) -> int:
    """Count this principal's live standing grants across **all** scopes.

    Liveness matches :func:`find_live_grant` (``revoked_at IS NULL`` and
    (``expires_at IS NULL`` or ``expires_at > now``)) but ignores the
    op/connector/target scope — it answers only "does this ``sub`` hold any
    grant that *should* be evaluated" (#3178): a non-service principal
    holding a live grant is almost certainly a service account whose token
    missed the service-account marker. Never on the auto-execute hot path.
    """
    cutoff = now or datetime.now(UTC)
    stmt = (
        select(func.count())
        .select_from(ServicePrincipalGrant)
        .where(
            ServicePrincipalGrant.tenant_id == tenant_id,
            ServicePrincipalGrant.principal_sub == principal_sub,
            ServicePrincipalGrant.revoked_at.is_(None),
            or_(
                ServicePrincipalGrant.expires_at.is_(None),
                ServicePrincipalGrant.expires_at > cutoff,
            ),
        )
    )
    result = await session.execute(stmt)
    return int(result.scalar_one())


async def consult_and_record_grant(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    connector_id: str,
    record: bool = True,
) -> uuid.UUID | None:
    """Look up a live standing grant and, on a hit, record its use.

    Returns the grant id when a live grant authorises this dispatch (the
    caller then clears the gate to ``AUTO_EXECUTE``), or ``None`` when no
    grant matches (the caller parks the op). On a hit it writes the
    grant-use audit row (``approval.decision`` shape) in its own committed
    transaction before returning. The audit row is the record; no
    Broadcast event is published (#3758).

    A grant names one connector. When the target picks another connector
    (:func:`~meho_backplane.operations._target_connector_limit.target_picks_other_connector`),
    no grant is looked up and the call waits for a person.

    An operation that declares all nine facts is covered by its level. The
    policy gate asks for a cover only when the level in force is below
    ``destructive``, so a ``destructive`` call is never covered. Up to
    ``dangerous`` a grant covers the call, also an operation that declares
    a credential, an address from the caller or a delete that can be
    undone. The gate asks for no cover for a call that always waits
    (``model:always_waits``). The one mark that refuses the lookup here is
    :func:`~meho_backplane.op_classes.declare_per_call_approval`
    (:func:`per_call_approval_grant_reason`): a person approves each call.

    An operation that leaves out a fact
    (:func:`~meho_backplane.operations.attribute_rules.leaves_out_a_fact`)
    is checked by :func:`never_covered_reason` before any lookup, the same
    rule the run approval gate uses. No grant covers it, and a person
    approves each call, when one of these holds:

    * it reads, writes or makes a credential (:func:`credential_grant_reason`);
    * a connector marked it with
      :func:`~meho_backplane.op_classes.declare_per_call_approval`;
    * a parameter is marked ``x-meho-caller-address: true``
      (:func:`caller_address_grant_reason`);
    * it has the "always wait" mark (:func:`always_wait_grant_reason`);
    * it has a delete sign, by the rule grant create uses
      (:func:`delete_grant_reason`): a name pattern of the built-in list, a
      vendor delete action name, the ``destructive`` tier, the HTTP verb
      ``DELETE`` or the ``destructive`` tag. A composite's inner step
      arrives as an in-memory record with its declared level only (no
      method, no tags), so for it the op id is the only sign, and both id
      signs are checked.

    For such an operation, a grant row stored ahead of the mark or the sign
    never covers the call.

    ``record=False`` (#4923) only looks the grant up and writes nothing:
    the preview asks "would a grant clear this call?" without using the
    grant.
    """
    other_connector = await target_picks_other_connector(descriptor, target, connector_id)
    if other_connector is not None:
        _log.info(
            "service_grant_refused_other_connector",
            op_id=descriptor.op_id,
            connector_id=connector_id,
            target_connector_id=other_connector,
            principal_sub=operator.sub,
            tenant_id=str(operator.tenant_id),
        )
        return None

    if not leaves_out_a_fact(descriptor):
        # The policy model decided the level: the gate asks for a cover only
        # below ``destructive``, so no class refuses the lookup here. A mark
        # "a person approves each call" still does.
        if per_call_approval_grant_reason(descriptor.op_id, descriptor) is not None:
            return None
        return await _consult_live_grant(
            operator=operator,
            descriptor=descriptor,
            target=target,
            connector_id=connector_id,
            record=record,
        )
    never = never_covered_reason(descriptor)
    if never is not None:
        kind, reason = never
        _log.info(
            f"service_grant_refused_{kind}",
            op_id=descriptor.op_id,
            connector_id=connector_id,
            safety_level=descriptor.safety_level,
            principal_sub=operator.sub,
            tenant_id=str(operator.tenant_id),
            reason=reason,
        )
        return None

    return await _consult_live_grant(
        operator=operator,
        descriptor=descriptor,
        target=target,
        connector_id=connector_id,
        record=record,
    )


async def _consult_live_grant(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    connector_id: str,
    record: bool,
) -> uuid.UUID | None:
    """A live standing grant for the call. On a hit its use is recorded, unless *record* is off."""
    target_id, target_product, target_name = _target_fields(target)
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        grant = await find_live_grant(
            session,
            tenant_id=operator.tenant_id,
            principal_sub=operator.sub,
            op_id=descriptor.op_id,
            connector_id=connector_id,
            target_id=target_id,
            target_product=target_product,
            target_name=target_name,
        )
    if grant is None:
        return None

    matched_by_selector = grant.target_id is None and (
        grant.target_product is not None or grant.target_name_pattern is not None
    )
    if not record:
        return grant.id
    await _record_grant_use(
        operator=operator,
        grant=grant,
        connector_id=connector_id,
        target_id=target_id,
        matched_by_selector=matched_by_selector,
    )
    _log.info(
        "service_grant_auto_approved",
        grant_id=str(grant.id),
        op_id=grant.op_id,
        connector_id=connector_id,
        principal_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
        matched_by_selector=matched_by_selector,
    )
    return grant.id


def _target_fields(target: Any) -> tuple[uuid.UUID | None, str | None, str | None]:
    """``(target_id, target_product, target_name)`` of a dispatch target."""
    target_product = getattr(target, "product", None) if target is not None else None
    target_name = getattr(target, "name", None) if target is not None else None
    return (
        _target_uuid(target),
        target_product if isinstance(target_product, str) else None,
        target_name if isinstance(target_name, str) else None,
    )


async def _record_grant_use(
    *,
    operator: Operator,
    grant: ServicePrincipalGrant,
    connector_id: str,
    target_id: uuid.UUID | None,
    matched_by_selector: bool = False,
) -> uuid.UUID:
    """Write one ``approval.decision`` audit row for a standing-grant use.

    Mirrors :func:`~meho_backplane.operations.approval_queue._write_audit_row`
    (``method='APPROVAL'``, ``path='approval.decision'``, status ``200``) so
    the row is indistinguishable in the ledger from a human approval,
    except the ``reviewed_by`` reads ``grant:<id>`` and the payload carries
    ``decision='auto-approved'`` + ``grant_id``. Written in its own
    committed transaction so the authorisation is durable before the op
    runs (the synchronous-audit invariant).

    When the grant matched via a target **selector** (#3349) the payload
    records ``matched_by='selector'`` plus the grant's selector predicate,
    so the auto-approval is visibly distinct on the ledger from a
    concrete-target / targetless match (the operator can see the op ran on a
    runtime-created target the selector authorised, not a pre-existing one).

    Lineage (#3695): the row carries the same ids the parked path stamps, so
    an auto-approval links to the call it cleared. ``request_id`` is the
    request's correlation id (the dispatch's ``DISPATCH`` row carries the
    same value), ``agent_session_id`` is the agent-run or MCP session (NULL
    for a plain REST call), and ``parent_audit_id`` is the composite parent's
    audit id when a composite child is the call being cleared (NULL for a
    top-level call).
    """
    from meho_backplane.operations._audit import (
        parent_audit_id_var,
        resolve_audit_session_id,
        work_ref_var,
    )
    from meho_backplane.request_usage.collector import current_request_id

    audit_id = uuid.uuid4()
    reason = f"auto-granted by standing grant {grant.id}"
    payload: dict[str, Any] = {
        "decision": "auto-approved",
        "reviewed_by": f"grant:{grant.id}",
        "grant_id": str(grant.id),
        "op_id": grant.op_id,
        "connector_id": connector_id,
        "principal_sub": operator.sub,
        "reason": reason,
        "result_status": "decision",
        "matched_by": "selector" if matched_by_selector else "target",
    }
    if matched_by_selector:
        payload["target_selector"] = {
            "target_product": grant.target_product,
            "target_name_pattern": grant.target_name_pattern,
        }
    payload.update(tenant_role_source_payload(operator))
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        row = AuditLog(
            id=audit_id,
            event_class=AuditEventClass.APPROVAL_DECISION,
            audit_query=False,
            occurred_at=datetime.now(UTC),
            operator_sub=operator.sub,
            tenant_id=operator.tenant_id,
            target_id=target_id,
            parent_audit_id=parent_audit_id_var.get(),
            agent_session_id=resolve_audit_session_id(),
            method=_GRANT_USE_METHOD,
            path=_GRANT_USE_PATH,
            status_code=_GRANT_USE_STATUS_CODE,
            request_id=current_request_id(),
            duration_ms=Decimal("0.00"),
            payload=payload,
            work_ref=work_ref_var.get(),
            **caller_columns(operator),
        )
        session.add(row)
        await session.commit()
    return audit_id
