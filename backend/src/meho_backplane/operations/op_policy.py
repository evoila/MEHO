# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Operator overrides of an operation's risk level and approval flag (#4711).

The value in code (typed operations) or in the API description (ingested
operations) stays on :class:`~meho_backplane.db.models.EndpointDescriptor`.
That value is the *classification*. An operator's choice is kept apart, in
:class:`~meho_backplane.db.models.OperationPolicyOverride`, so a start or a
new ingest never overwrites it.

The rules:

* **Risk level.** The effective level is the highest of the
  classification and every override that applies. An edit can never set a
  level below the classification; that needs a pull request.
* **Approval.** Approval is required when the classification says so or
  an override requires it. The one way to turn it off is an override with
  ``requires_approval=False`` that a platform admin sets with a reason, for
  the whole install or for one tenant's own copy of the operation. Every
  edit that ends approval (also removing an override) passes these checks.
  A destructive operation always waits
  for approval. This edit also ends the per-call wait of an operation that a
  connector marked with ``declare_per_call_approval``: a ``caution``
  operation then runs at once for a person in the web console, a
  ``dangerous`` operation still waits because of its risk level, and a
  change of rights is refused. A credential write or mint keeps its
  approval (see below).
* **Scope.** A tenant admin's override (``tenant_id`` = the tenant) applies
  to that tenant only. A platform admin's override on a built-in operation
  (``tenant_id IS NULL``) applies to the whole install. Each scope's
  override is stored on its own, against the classification: a tenant's
  choice stays when an install-wide override that said the same goes away.
* **Fresh sign-in.** An edit or removal that ends approval in any scope it
  reaches, or lowers the risk level in force in any of them, and an edit
  that asks to turn approval off, needs a person who signed in at most
  ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` ago.
  The time is read from the login of the person who changes it (its
  ``auth_time``), on every door: the web console, and the run of an edit
  that an admin approved. A login with no sign-in time, and a login that is
  not a person, is refused (``needs_fresh_sign_in``). Only the check when an
  edit is asked skips it: the asker's sign-in does not count, the run does.
* **Removal.** :func:`remove_override` deletes one scope's override. A
  platform admin can remove any tenant's; a tenant admin only their own.
  Ending approval this way passes the same checks as turning it off.
* **Reach.** An install-wide override also applies to a tenant's own copy
  of the operation (a tenant row with the same name), whose
  classification may differ from the built-in one. Before an install-wide
  override is lowered or removed, every tenant it reaches is checked: when
  approval ends for any of them, the approval-off checks apply, and the
  audit row names those tenants. An install-wide "require approval" is
  kept when any tenant copy needs it.
* **One at a time.** Edits and removals of the same operation run one
  after the other, across all scopes: both take a transaction-level
  PostgreSQL advisory lock on the operation name before they read any
  override (:func:`_lock_operation`). So the checks always see what the
  edit before them wrote, also when two requests arrive at once.

* **Caller address.** An operation with a parameter that holds an address
  MEHO connects to (:mod:`meho_backplane.operations.caller_address`) is at
  least ``caution`` and waits for approval. No override removes this.
* **Credential read.** An operation that shows a secret value
  (:mod:`meho_backplane.operations.credential_read`) is at least
  ``caution`` and waits for approval. No override removes this.
* **Credential write or mint.** An operation that writes or makes a
  credential (class ``credential_write`` or ``credential_mint``) always
  waits for approval, also when its connector registered it without the
  approval flag. No override removes it.
* **Classification.** The category and the labels of a stored policy
  file are data (:mod:`meho_backplane.policy.classification`). No call
  reads them: ``category``, ``labels`` and ``rule_ref`` of a looked-up
  row stay empty, and no entry raises a level or makes a call wait.

Dispatch, preview, search and the operation contract all read the
effective values through :func:`apply_effective_policy` /
:func:`effective_policy_map`, so they always agree.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any, Final, Literal
from uuid import UUID

from sqlalchemy import and_, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.fresh_sign_in import has_fresh_sign_in
from meho_backplane.auth.operator import Operator
from meho_backplane.broadcast.events import resolve_op_class
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationPolicyOverride
from meho_backplane.delete_names import STANDING_GRANT_DELETE_PATTERNS
from meho_backplane.op_classes import (
    CREDENTIAL_CHANGE_OP_CLASSES,
    is_credential_capable,
    needs_per_call_approval,
)
from meho_backplane.operations.caller_address import (
    has_caller_address,
    raise_for_caller_address,
)
from meho_backplane.operations.card_reads import card_overrides
from meho_backplane.operations.change_reason import reason_refusal
from meho_backplane.operations.credential_read import raise_for_credential_read
from meho_backplane.operations.grant_approval import is_rights_change_op
from meho_backplane.operations.switch_params import (
    checked_parameter_schema,
    visible_llm_instructions,
    visible_parameter_schema,
)

__all__ = [
    "CLASSIFICATION_FIELDS",
    "SAFETY_RANK",
    "EffectivePolicy",
    "OpKey",
    "OpPolicyEditError",
    "OverrideNotFoundError",
    "PolicyEditResult",
    "apply_effective_policy",
    "apply_policy_edit",
    "apply_step_policy",
    "effective_policy",
    "effective_policy_map",
    "has_plain_mark",
    "list_overrides",
    "load_overrides",
    "policy_in_force",
    "remove_override",
    "writes_a_credential",
]

#: Order of the four risk levels, lowest first.
SAFETY_RANK: Final[dict[str, int]] = {"safe": 0, "caution": 1, "dangerous": 2, "destructive": 3}

#: The fields of a search hit and of the call contract that would show the
#: classification. No call reads the classification, so the operations code
#: leaves them out of both answers.
CLASSIFICATION_FIELDS: Final[frozenset[str]] = frozenset({"category", "labels"})

#: The classes of an operation that writes or makes a credential. Such an
#: operation always waits for approval: no connector and no override turns it off.
_CREDENTIAL_CHANGE_CLASSES: Final[frozenset[str]] = CREDENTIAL_CHANGE_OP_CLASSES


def writes_a_credential(op_id: str, declared: str | None = None) -> bool:
    """True when *op_id* writes or makes a credential (its resolved class)."""
    return resolve_op_class(op_id, declared) in _CREDENTIAL_CHANGE_CLASSES


#: What the edit tools say when a risk level would go below the classification.
_PULL_REQUEST_HINT: Final[str] = (
    "An edit can only raise the risk level. To lower the classification, "
    "open a pull request that changes it in the code."
)

PolicyEditErrorCode = Literal[
    "risk_level_below_classification",
    "edit_tool_cannot_loosen",
    "approval_off_destructive",
    "approval_off_caller_address",
    "approval_off_rights_change",
    "approval_off_needs_platform_admin",
    "approval_off_needs_reason",
    "reason_looks_like_secret",
    "needs_fresh_sign_in",
    "approval_required_for_install",
    "policy_holds_for_every_copy",
]


class OpPolicyEditError(ValueError):
    """A risk level or approval edit that the rules refuse.

    A :class:`ValueError` so every edit surface that already maps
    ``ValueError`` to a caller error (REST ``400``, MCP ``-32602``, console
    panel) keeps working. ``code`` lets REST pick ``403`` / ``401`` for the
    two cases that are about who is asking, not about the value.
    """

    def __init__(self, code: PolicyEditErrorCode, message: str) -> None:
        super().__init__(message)
        self.code: PolicyEditErrorCode = code


class OverrideNotFoundError(LookupError):
    """There is no override of the operation in the asked scope."""

    def __init__(self, op_id: str, tenant_id: UUID | None) -> None:
        scope = "the whole install" if tenant_id is None else f"tenant {tenant_id}"
        super().__init__(f"{op_id!r} has no override for {scope}.")


@dataclass(frozen=True)
class OpKey:
    """The name of one operation, the key overrides are stored under."""

    product: str
    version: str
    impl_id: str
    op_id: str

    @classmethod
    def of(cls, row: EndpointDescriptor) -> OpKey:
        """Return the key of a descriptor row."""
        return cls(row.product, row.version, row.impl_id, row.op_id)


@dataclass(frozen=True)
class EffectivePolicy:
    """The risk level and approval flag that apply after overrides.

    ``category``, ``labels``, ``rule_ref``, ``install_category`` and
    ``always_wait`` keep their empty values: no call reads the
    classification of a stored policy file.
    """

    safety_level: str
    requires_approval: bool
    category: str | None = None
    install_category: str | None = None
    labels: Mapping[str, str] = field(default_factory=dict)
    rule_ref: str | None = None
    always_wait: bool = False


def _approval(code_approval: bool, overrides: Iterable[OperationPolicyOverride]) -> bool:
    """Return the approval flag from the classification and *overrides*.

    Any override that requires approval wins. An override that turned
    approval off removes the classification's requirement. The destructive
    rule is applied by the caller.
    """
    flags = [o.requires_approval for o in overrides if o.requires_approval is not None]
    if True in flags:
        return True
    return code_approval and False not in flags


def _max_level(levels: Iterable[str]) -> str:
    return max(levels, key=lambda level: SAFETY_RANK.get(level, 0))


def effective_policy(
    code_safety: str,
    code_approval: bool,
    overrides: Iterable[OperationPolicyOverride | None],
) -> EffectivePolicy:
    """Return the stricter of the classification and *overrides*."""
    present = [o for o in overrides if o is not None]
    safety = _max_level([code_safety, *(o.safety_level for o in present if o.safety_level)])
    approval = _approval(code_approval, present)
    return EffectivePolicy(
        safety_level=safety, requires_approval=approval or safety == "destructive"
    )


def has_plain_mark(descriptor: EndpointDescriptor) -> bool:
    """Return ``True`` when *descriptor* waits only because of the code's plain approval mark.

    Plain means: the code (or the import) turns ``requires_approval`` on,
    and the operation has none of these reasons to wait: a credential
    call, a field with an address the caller gives, a change of rights,
    "approve each call", or a delete sign (the ``destructive`` level of
    the code, the HTTP verb ``DELETE``, the ``destructive`` tag, a delete
    name). It reads the
    code's own values (``code_requires_approval``, ``code_safety_level``,
    ``code_parameter_schema``), so an admin's edit
    or a switch that hides a field never looks like the code's mark.

    The delete names are the built-in list
    (:data:`~meho_backplane.delete_names.STANDING_GRANT_DELETE_PATTERNS`).
    No database.
    """
    from meho_backplane.operations.service_grants import (
        delete_grant_reason,
        descriptor_credential_reason,
    )

    code_approval = descriptor.code_requires_approval
    if code_approval is None:
        code_approval = descriptor.requires_approval
    code_safety = descriptor.code_safety_level or descriptor.safety_level
    schema = descriptor.code_parameter_schema
    if schema is None:
        schema = descriptor.parameter_schema
    op_id = descriptor.op_id
    delete_sign = (
        code_safety == "destructive"
        or (descriptor.method or "").upper() == "DELETE"
        or "destructive" in (descriptor.tags or [])
        or delete_grant_reason(op_id, STANDING_GRANT_DELETE_PATTERNS) is not None
    )
    return bool(code_approval) and not (
        delete_sign
        or descriptor_credential_reason(descriptor) is not None
        or has_caller_address(schema)
        or is_rights_change_op(op_id)
        or needs_per_call_approval(
            op_id, getattr(descriptor, "product", None), getattr(descriptor, "impl_id", None)
        )
    )


def _visible_scope(tenant_id: UUID | None) -> Any:
    """Overrides that apply to *tenant_id*: the install-wide ones plus its own."""
    install = OperationPolicyOverride.tenant_id.is_(None)
    if tenant_id is None:
        return install
    return or_(install, OperationPolicyOverride.tenant_id == tenant_id)


#: The most connectors one read of :func:`load_overrides` names.
_CONNECTORS_PER_READ: Final[int] = 250


async def load_overrides(
    session: AsyncSession,
    *,
    tenant_id: UUID | None,
    keys: Iterable[OpKey],
) -> dict[OpKey, list[OperationPolicyOverride]]:
    """Load the overrides that apply to *tenant_id* for *keys*.

    One query per :data:`_CONNECTORS_PER_READ` connectors the keys belong
    to, so a long list never makes one statement too deep for the database.
    The table holds one row per operator choice, so it stays small. While
    the import card is open, the overrides it loaded answer with no read.
    """
    wanted = set(keys)
    if not wanted:
        return {}
    loaded = card_overrides(tenant_id)
    if loaded is not None:
        return {
            key: list(rows)
            for key in wanted
            if (rows := loaded.get((key.product, key.version, key.impl_id, key.op_id)))
        }
    triples = sorted({(k.product, k.version, k.impl_id) for k in wanted})
    found: dict[OpKey, list[OperationPolicyOverride]] = {}
    for start in range(0, len(triples), _CONNECTORS_PER_READ):
        stmt = select(OperationPolicyOverride).where(
            _visible_scope(tenant_id),
            or_(
                *(
                    and_(
                        OperationPolicyOverride.product == product,
                        OperationPolicyOverride.version == version,
                        OperationPolicyOverride.impl_id == impl_id,
                    )
                    for product, version, impl_id in triples[start : start + _CONNECTORS_PER_READ]
                )
            ),
        )
        for row in (await session.execute(stmt)).scalars().all():
            key = OpKey(row.product, row.version, row.impl_id, row.op_id)
            if key in wanted:
                found.setdefault(key, []).append(row)
    return found


async def effective_policy_map(
    session: AsyncSession,
    *,
    tenant_id: UUID | None,
    rows: Sequence[EndpointDescriptor],
) -> dict[OpKey, EffectivePolicy]:
    """Return the effective policy of every row in *rows* for *tenant_id*.

    The order: the overrides (:func:`effective_policy`), then the floors:
    a credential
    read and an operation with a parameter that holds an address MEHO
    connects to stay at least ``caution`` with approval, and a change of
    rights keeps approval, also when an override turned approval off, and
    also for a row stored before the floor existed.
    """
    overrides = await load_overrides(session, tenant_id=tenant_id, keys=map(OpKey.of, rows))
    return {
        OpKey.of(row): _with_floors(
            row,
            effective_policy(
                row.safety_level, row.requires_approval, overrides.get(OpKey.of(row), [])
            ),
        )
        for row in rows
    }


def policy_in_force(
    row: EndpointDescriptor, overrides: Iterable[OperationPolicyOverride]
) -> EffectivePolicy:
    """The policy of *row* with *overrides*: the code's value, the overrides, then the floors.

    The same order as :func:`effective_policy_map`. The dry run of a
    classification edit shows it: a classification entry changes neither
    the level nor the wait.
    """
    return _with_floors(row, effective_policy(row.safety_level, row.requires_approval, overrides))


def _with_floors(row: EndpointDescriptor, policy: EffectivePolicy) -> EffectivePolicy:
    """Raise *policy* for a credential call, a caller-address parameter and a change of rights.

    A change of rights (an operation registered with
    :func:`~meho_backplane.operations.grant_approval.register_rights_change_op`
    or :func:`~meho_backplane.operations.grant_approval.register_grant_op`)
    always waits for approval, also when an older override turned it off.
    An operation that writes or makes a credential always waits for
    approval: also when its connector registered it without the approval
    flag, and also when an install or tenant override turns it off. An
    operation a connector marked with
    :func:`~meho_backplane.op_classes.declare_credential_capable` keeps the
    approval its code turns on; each of its calls waits anyway
    (:func:`~meho_backplane.operations.wait_when_set.raise_descriptor_for_params`).
    """
    stored_op_class = getattr(row, "op_class", None)
    safety_level, requires_approval = raise_for_credential_read(
        row.op_id,
        safety_level=policy.safety_level,
        requires_approval=policy.requires_approval,
        stored_op_class=stored_op_class,
    )
    if writes_a_credential(row.op_id, stored_op_class) or (
        row.requires_approval and is_credential_capable(row.op_id)
    ):
        requires_approval = True
    safety_level, requires_approval = raise_for_caller_address(
        row.parameter_schema,
        safety_level=safety_level,
        requires_approval=requires_approval,
    )
    if is_rights_change_op(row.op_id):
        requires_approval = True
    return replace(policy, safety_level=safety_level, requires_approval=requires_approval)


async def apply_effective_policy(
    session: AsyncSession,
    *,
    tenant_id: UUID | None,
    row: EndpointDescriptor,
) -> EndpointDescriptor:
    """Detach *row* from *session* and set its effective risk level and approval.

    The row is expunged first, so the changed values are never written
    back: the stored row keeps the classification.
    ``row.parameter_schema`` gets the shown schema and
    ``row.parameter_check_schema`` (not a column) the schema a call is
    checked against, and ``row.llm_instructions`` loses the examples and
    hints that name a hidden parameter (``operations/switch_params.py``).
    """
    policies = await effective_policy_map(session, tenant_id=tenant_id, rows=[row])
    policy = policies[OpKey.of(row)]
    session.expunge(row)
    _keep_code_values(row)
    row.safety_level = policy.safety_level
    row.requires_approval = policy.requires_approval
    row.parameter_check_schema = checked_parameter_schema(row.parameter_schema)
    row.llm_instructions = visible_llm_instructions(row.llm_instructions, row.parameter_schema)
    row.parameter_schema = visible_parameter_schema(row.parameter_schema)
    return row


async def apply_step_policy(
    *, tenant_id: UUID | None, step: EndpointDescriptor, session: AsyncSession | None = None
) -> EndpointDescriptor:
    """Apply the override rows to *step*.

    *step* is the in-memory row of a write step of a multi-step operation,
    built from the step's declared risk level and approval flag. The step
    gate and the step preview both call this, so they give the same answer.
    *session* is a database session to read with; without one the function
    opens its own.

    The override rows of the step's operation (install-wide plus the
    tenant's, :func:`load_overrides`) apply like for a direct call
    (:func:`effective_policy`): the highest risk level wins, and an
    override that sets the approval flag makes the step wait. They only
    make a step stricter: an override that turns approval off leaves the
    step's own approval flag as it is.

    A step whose operation writes or makes a credential (class
    ``credential_write`` or ``credential_mint``) always gets the approval
    flag, the same as :func:`_with_floors` gives it to a called operation.
    Its risk level stays as it is.
    """
    if session is None:
        async with get_sessionmaker()() as own:
            return await apply_step_policy(tenant_id=tenant_id, step=step, session=own)
    key = OpKey.of(step)
    overrides = (await load_overrides(session, tenant_id=tenant_id, keys=[key])).get(key, [])
    policy = EffectivePolicy(
        safety_level=step.safety_level, requires_approval=step.requires_approval
    )
    if overrides:
        raised = effective_policy(step.safety_level, step.requires_approval, overrides)
        policy = replace(
            raised, requires_approval=step.requires_approval or raised.requires_approval
        )
    if writes_a_credential(step.op_id, getattr(step, "op_class", None)):
        policy = replace(policy, requires_approval=True)
    _keep_code_values(step)
    step.safety_level = policy.safety_level
    step.requires_approval = policy.requires_approval
    return step


def _keep_code_values(row: EndpointDescriptor) -> None:
    """Keep the code's own risk level, approval flag and stored schema before they change."""
    row.code_safety_level = row.safety_level
    row.code_requires_approval = row.requires_approval
    row.code_parameter_schema = row.parameter_schema


# ---------------------------------------------------------------------------
# One editor at a time per operation
# ---------------------------------------------------------------------------


def _lock_key(key: OpKey) -> int:
    """Map an operation name to a stable, non-negative 63-bit advisory-lock key.

    A blake2b digest of the four name parts, masked to 63 bits so it fits
    the ``bigint`` that ``pg_advisory_xact_lock`` takes without touching
    the sign bit. The same shape as the other advisory-lock keys in the
    code base.
    """
    label = "\0".join(("meho:operation-policy", key.product, key.version, key.impl_id, key.op_id))
    digest = hashlib.blake2b(label.encode(), digest_size=8).digest()
    return int.from_bytes(digest, "big") & 0x7FFF_FFFF_FFFF_FFFF


async def _lock_operation(session: AsyncSession, key: OpKey) -> None:
    """Make edits and removals of *key* run one at a time, across all scopes.

    Takes a transaction-level PostgreSQL advisory lock on the operation
    name, before any override is read. A second editor waits until the
    first commits or rolls back, and then reads what it wrote. Without
    this, two removals in different scopes could each see the other's
    row, both pass the approval-off checks, and leave the operation
    without approval. PostgreSQL releases the lock with the transaction,
    so a crash never leaves it behind. On other databases (the
    single-writer SQLite test path) it does nothing.
    """
    conn = await session.connection()
    if conn.dialect.name != "postgresql":
        return
    await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _lock_key(key)})


# ---------------------------------------------------------------------------
# Edits
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PolicyEditResult:
    """What an edit changed, for the audit row.

    ``approval_ended_for_tenants`` names the tenants whose own copy of the
    operation lost its approval requirement through an install-wide
    change, while the built-in operation kept it.
    ``needs_fresh_sign_in`` is the answer of the fresh sign-in rule
    (:func:`_refuse_without_fresh_sign_in`): the person who makes the change
    needs a fresh sign-in. The approval card of an edit carries it, and the
    approve asks for the fresh sign-in by it.
    """

    changes: dict[str, dict[str, Any]]
    scope: Literal["tenant", "install"]
    approval_ended_for_tenants: tuple[UUID, ...] = ()
    needs_fresh_sign_in: bool = False


@dataclass(frozen=True)
class _TenantScope:
    """One tenant that an install-wide override reaches, with that tenant's values."""

    tenant_id: UUID
    code_safety: str
    code_approval: bool
    own: list[OperationPolicyOverride]


def _key_clause(model: type[EndpointDescriptor] | type[OperationPolicyOverride], key: OpKey) -> Any:
    return and_(
        model.product == key.product,
        model.version == key.version,
        model.impl_id == key.impl_id,
        model.op_id == key.op_id,
    )


async def _tenant_scopes(
    session: AsyncSession, key: OpKey, *, code_safety: str, code_approval: bool
) -> list[_TenantScope]:
    """Return every tenant an install-wide override of *key* reaches.

    A tenant with its own copy of the operation keeps that copy's
    classification. A tenant with only its own override keeps the
    built-in one (*code_safety*, *code_approval*).
    """
    copies: dict[UUID, EndpointDescriptor] = {}
    for row in (
        await session.execute(
            select(EndpointDescriptor).where(
                _key_clause(EndpointDescriptor, key), EndpointDescriptor.tenant_id.is_not(None)
            )
        )
    ).scalars():
        if row.tenant_id is not None:
            copies[row.tenant_id] = row
    own: dict[UUID, list[OperationPolicyOverride]] = {}
    for override in (
        await session.execute(
            select(OperationPolicyOverride).where(
                _key_clause(OperationPolicyOverride, key),
                OperationPolicyOverride.tenant_id.is_not(None),
            )
        )
    ).scalars():
        if override.tenant_id is not None:
            own.setdefault(override.tenant_id, []).append(override)
    scopes: list[_TenantScope] = []
    for tenant_id in sorted(copies.keys() | own.keys()):
        copy = copies.get(tenant_id)
        scopes.append(
            _TenantScope(
                tenant_id=tenant_id,
                code_safety=copy.safety_level if copy is not None else code_safety,
                code_approval=copy.requires_approval if copy is not None else code_approval,
                own=own.get(tenant_id, []),
            )
        )
    return scopes


def _tenants_losing_approval(
    scopes: Sequence[_TenantScope],
    *,
    before: OperationPolicyOverride | None,
    after: OperationPolicyOverride | None,
) -> tuple[UUID, ...]:
    """The tenants in *scopes* where approval ends when *before* becomes *after*."""
    lost: list[UUID] = []
    for scope in scopes:
        old = effective_policy(scope.code_safety, scope.code_approval, [before, *scope.own])
        new = effective_policy(scope.code_safety, scope.code_approval, [after, *scope.own])
        if old.requires_approval and not new.requires_approval:
            lost.append(scope.tenant_id)
    return tuple(lost)


def _lowers_a_tenant_level(
    scopes: Sequence[_TenantScope],
    *,
    before: OperationPolicyOverride | None,
    after: OperationPolicyOverride | None,
) -> bool:
    """Whether *after* in place of *before* lowers the level in force of a tenant in *scopes*."""
    for scope in scopes:
        old = effective_policy(scope.code_safety, scope.code_approval, [before, *scope.own])
        new = effective_policy(scope.code_safety, scope.code_approval, [after, *scope.own])
        if SAFETY_RANK[new.safety_level] < SAFETY_RANK[old.safety_level]:
            return True
    return False


def _refuse_without_fresh_sign_in(
    *,
    old: EffectivePolicy,
    new: EffectivePolicy,
    lost: Sequence[UUID],
    lowers: bool,
    who: _Requester,
    asks_approval_off: bool = False,
) -> bool:
    """Refuse an edit that loosens, unless a person who signed in just now makes it.

    An edit loosens when it ends approval in any scope it reaches (*old* to
    *new*, or a tenant in *lost*), or lowers the level in force in any of
    them (*old* to *new*, or *lowers* for a tenant). An edit that asks to
    turn approval off (*asks_approval_off*) counts too, also when approval
    stays because of the code or another scope. The sign-in time is read
    from the login of the person who changes it. No time, and a login that
    is not a person, are refused. The check of an ask skips it
    (``who.check_only``): the sign-in that counts is the one of the run.
    Returns whether the edit needs the fresh sign-in, for the approval card.
    """
    ends_approval = (old.requires_approval and not new.requires_approval) or bool(lost)
    lowers = lowers or SAFETY_RANK[new.safety_level] < SAFETY_RANK[old.safety_level]
    needs = ends_approval or lowers or asks_approval_off
    if not needs or who.check_only or has_fresh_sign_in(who.operator):
        return needs
    raise OpPolicyEditError(
        "needs_fresh_sign_in",
        "turning approval off or lowering a risk level needs a person who signed in "
        "just now. Sign in again, then make the change. An API token, a service "
        "principal or an agent cannot do it.",
    )


def _refuse_unless_may_end_approval(
    op_id: str,
    *,
    old: EffectivePolicy,
    new: EffectivePolicy,
    lost: Sequence[UUID],
    who: _Requester,
) -> None:
    """Run the approval-off checks when approval ends in any scope the edit reaches.

    That is the edited scope itself (*old* to *new*) or a tenant in
    *lost*. A level of ``destructive`` always keeps approval, so when
    approval ends anywhere, *new* is not destructive.
    """
    if not (old.requires_approval and not new.requires_approval) and not lost:
        return
    if who.tighten_only:
        raise _edit_tool_cannot_loosen()
    _check_may_turn_approval_off(op_id, new.safety_level, who)


def _split(
    overrides: list[OperationPolicyOverride], scope_tenant_id: UUID | None
) -> tuple[OperationPolicyOverride | None, list[OperationPolicyOverride]]:
    mine = next((o for o in overrides if o.tenant_id == scope_tenant_id), None)
    return mine, [o for o in overrides if o is not mine]


def _new_safety_field(
    *,
    row: EndpointDescriptor,
    old: EffectivePolicy,
    requested: str,
    tighten_only: bool,
) -> str | None:
    """Check a requested risk level; return the value to store (``None`` = no override).

    The stored value is measured against the classification only, not
    against the other scopes' overrides: a tenant's choice must still hold
    when an install-wide override that said the same is removed.
    """
    if SAFETY_RANK[requested] < SAFETY_RANK[row.safety_level]:
        raise OpPolicyEditError(
            "risk_level_below_classification",
            f"safety_level {requested!r} is lower than the classification of "
            f"{row.op_id!r} ({row.safety_level!r}). {_PULL_REQUEST_HINT}",
        )
    if tighten_only and SAFETY_RANK[requested] < SAFETY_RANK[old.safety_level]:
        raise _edit_tool_cannot_loosen()
    return None if SAFETY_RANK[requested] <= SAFETY_RANK[row.safety_level] else requested


def _edit_tool_cannot_loosen() -> OpPolicyEditError:
    return OpPolicyEditError(
        "edit_tool_cannot_loosen",
        "meho_connector_edit_op can only make an operation stricter. It cannot "
        "turn approval off or lower a risk level. To turn approval off, a "
        "platform admin uses the console or the CLI (`meho connector edit-op "
        "--no-requires-approval --reason ...`). To lower a risk level, open a "
        "pull request that changes the classification in the code.",
    )


@dataclass(frozen=True)
class _Requester:
    """Who asks for the edit, and how."""

    operator: Operator
    reason: str | None
    tighten_only: bool
    #: Only the checks of an ask: the sign-in of the asker does not count.
    check_only: bool


def _check_approval_off(
    *,
    row: EndpointDescriptor,
    others: list[OperationPolicyOverride],
    new_safety: str,
    who: _Requester,
) -> None:
    """Check a request to turn approval off; raise when a rule refuses it.

    No approval flag is stored for it: the policy gate reads only the risk
    level of an edit. The caller ends this scope's raise to ``destructive``.
    """
    base = _approval(row.requires_approval, others)
    if who.tighten_only:
        raise _edit_tool_cannot_loosen()
    if has_caller_address(row.parameter_schema):
        raise OpPolicyEditError(
            "approval_off_caller_address",
            f"approval cannot be turned off for {row.op_id!r}: a parameter holds an "
            "address that MEHO or the target connects to, and such an operation "
            "always waits for approval.",
        )
    if is_rights_change_op(row.op_id):
        raise OpPolicyEditError(
            "approval_off_rights_change",
            f"approval cannot be turned off for {row.op_id!r}: it is a change of "
            "rights. A call of it with a token always waits until an admin approves it "
            "in the web console.",
        )
    if not base:
        return
    if not row.requires_approval:
        raise OpPolicyEditError(
            "approval_required_for_install",
            f"approval for {row.op_id!r} is required by a setting for the whole "
            "install. Only a platform admin can remove that setting.",
        )
    _check_may_turn_approval_off(row.op_id, new_safety, who)


def _check_may_turn_approval_off(op_id: str, new_safety: str, who: _Requester) -> None:
    """Refuse turning approval off unless every condition of the rule holds."""
    if new_safety == "destructive":
        raise OpPolicyEditError(
            "approval_off_destructive",
            f"approval cannot be turned off for {op_id!r}: it is a destructive "
            "operation, and a destructive operation always waits for approval.",
        )
    if not who.operator.platform_admin:
        raise OpPolicyEditError(
            "approval_off_needs_platform_admin",
            f"only a platform admin can turn approval off for {op_id!r}. A tenant "
            "admin can only make an operation stricter.",
        )
    if not (who.reason and who.reason.strip()):
        raise OpPolicyEditError(
            "approval_off_needs_reason",
            f"turning approval off for {op_id!r} needs a reason. Pass a non-empty `reason`.",
        )


async def apply_policy_edit(
    session: AsyncSession,
    *,
    row: EndpointDescriptor,
    scope_tenant_id: UUID | None,
    operator: Operator,
    safety_level: str | None,
    requires_approval: bool | None,
    reason: str | None,
    tighten_only: bool,
    check_only: bool = False,
) -> PolicyEditResult:
    """Check one risk level / approval edit and store it as an override.

    An edit stores only a risk level, because the policy gate reads only
    that. "Approval on" (*requires_approval* true) is stored as a raise to
    ``destructive``, the way migration 0206 converts the edits of earlier
    releases: every call of the operation then needs a person. "Approval
    off" passes the checks of who may ask for it and stores no approval
    flag. It ends this scope's raise to ``destructive`` (what "approval on"
    stores), when the edit names no other level.

    *row* holds the classification; it is never changed. *scope_tenant_id*
    is where the override is stored: a tenant UUID (that tenant only) or
    ``None`` (the whole install). Raises :class:`OpPolicyEditError` when a
    rule refuses the edit; nothing is written then. Edits of the same
    operation run one at a time (:func:`_lock_operation`), so the checks
    see the edit before them. *check_only* marks the checks of an ask: they
    skip the fresh sign-in (:func:`_refuse_without_fresh_sign_in`).
    """
    if (refusal := reason_refusal(reason)) is not None:
        raise OpPolicyEditError("reason_looks_like_secret", refusal)
    key = OpKey.of(row)
    await _lock_operation(session, key)
    overrides = (await load_overrides(session, tenant_id=scope_tenant_id, keys=[key])).get(key, [])
    mine, others = _split(overrides, scope_tenant_id)
    old = effective_policy(row.safety_level, row.requires_approval, overrides)
    who = _Requester(operator, reason, tighten_only, check_only)
    tenants: list[_TenantScope] = []
    if scope_tenant_id is None:
        tenants = await _tenant_scopes(
            session, key, code_safety=row.safety_level, code_approval=row.requires_approval
        )

    safety_field = mine.safety_level if mine is not None else None
    if safety_level is not None:
        safety_field = _new_safety_field(
            row=row, old=old, requested=safety_level, tighten_only=tighten_only
        )
    if requires_approval is True:
        # "Approval on" is a raise to ``destructive``: the level every call waits at.
        safety_field = "destructive"
    elif requires_approval is False and safety_level is None and safety_field == "destructive":
        # "Approval off" ends this scope's raise to ``destructive``.
        safety_field = None
    new_safety = effective_policy(
        row.safety_level, row.requires_approval, [*others, _probe(safety_field)]
    ).safety_level
    if requires_approval is False:
        # Only the checks: an edit stores no "approval off".
        _check_approval_off(row=row, others=others, new_safety=new_safety, who=who)
    approval_field = None
    candidate = OperationPolicyOverride(safety_level=safety_field, requires_approval=approval_field)
    new = effective_policy(row.safety_level, row.requires_approval, [*others, candidate])
    # Every edit that ends approval passes the same checks, also one that
    # only removes an override or lowers a raised risk level, and one that
    # ends approval for a tenant's own copy of a built-in operation.
    lost = _tenants_losing_approval(tenants, before=mine, after=candidate)
    _refuse_unless_may_end_approval(row.op_id, old=old, new=new, lost=lost, who=who)
    lowers = _lowers_a_tenant_level(tenants, before=mine, after=candidate)
    if tighten_only and lowers:
        # The edited scope keeps its level, but a tenant it reaches goes down.
        raise _edit_tool_cannot_loosen()
    needs_fresh_sign_in = _refuse_without_fresh_sign_in(
        old=old,
        new=new,
        lost=lost,
        lowers=lowers,
        who=who,
        asks_approval_off=requires_approval is False,
    )
    await _store(
        session,
        key=key,
        mine=mine,
        scope_tenant_id=scope_tenant_id,
        safety_field=safety_field,
        approval_field=approval_field,
        reason=reason,
        operator=operator,
        approval_edited=requires_approval is not None,
    )
    return PolicyEditResult(
        changes=_changes(
            old,
            new,
            safety_touched=safety_level is not None,
            approval_touched=requires_approval is not None,
        ),
        scope=_scope_label(scope_tenant_id),
        approval_ended_for_tenants=lost,
        needs_fresh_sign_in=needs_fresh_sign_in,
    )


def _scope_label(scope_tenant_id: UUID | None) -> Literal["tenant", "install"]:
    return "install" if scope_tenant_id is None else "tenant"


def _changes(
    old: EffectivePolicy, new: EffectivePolicy, *, safety_touched: bool, approval_touched: bool
) -> dict[str, dict[str, Any]]:
    """The old and new effective values for the audit row."""
    changes: dict[str, dict[str, Any]] = {}
    if safety_touched or new.safety_level != old.safety_level:
        changes["safety_level"] = {"old": old.safety_level, "new": new.safety_level}
    if approval_touched or new.requires_approval != old.requires_approval:
        changes["requires_approval"] = {"old": old.requires_approval, "new": new.requires_approval}
    return changes


async def remove_override(
    session: AsyncSession,
    *,
    key: OpKey,
    scope_tenant_id: UUID | None,
    operator: Operator,
    reason: str | None,
    check_only: bool = False,
) -> PolicyEditResult:
    """Delete the override of one scope; return what changed there.

    *scope_tenant_id* names the override: a tenant UUID or ``None`` for
    the install-wide one. The caller checks that *operator* may act on
    that scope. When the removal ends approval in that scope, or for a
    tenant that an install-wide override reaches, it passes the same
    checks as turning approval off. A removal that ends approval or lowers
    the level in force needs a fresh sign-in, as an edit does; *check_only*
    marks the checks of an ask. Raises :class:`OverrideNotFoundError`
    when the scope has no override. Removals and edits of the same
    operation run one at a time (:func:`_lock_operation`), also across
    scopes, so two removals cannot both pass on each other's row.
    """
    if (refusal := reason_refusal(reason)) is not None:
        raise OpPolicyEditError("reason_looks_like_secret", refusal)
    await _lock_operation(session, key)
    overrides = (await load_overrides(session, tenant_id=scope_tenant_id, keys=[key])).get(key, [])
    mine, others = _split(overrides, scope_tenant_id)
    if mine is None:
        raise OverrideNotFoundError(key.op_id, scope_tenant_id)
    descriptor = await _scope_descriptor(session, key, scope_tenant_id)
    code_safety, code_approval = _classification_of(descriptor)
    old = effective_policy(code_safety, code_approval, overrides)
    new = effective_policy(code_safety, code_approval, others)
    tenants: list[_TenantScope] = []
    if scope_tenant_id is None:
        tenants = await _tenant_scopes(
            session, key, code_safety=code_safety, code_approval=code_approval
        )
    lost = _tenants_losing_approval(tenants, before=mine, after=None)
    who = _Requester(operator, reason, False, check_only)
    _refuse_unless_may_end_approval(key.op_id, old=old, new=new, lost=lost, who=who)
    lowers = _lowers_a_tenant_level(tenants, before=mine, after=None)
    needs_fresh_sign_in = _refuse_without_fresh_sign_in(
        old=old, new=new, lost=lost, lowers=lowers, who=who
    )
    await session.delete(mine)
    await session.flush()
    return PolicyEditResult(
        changes=_changes(
            old,
            new,
            safety_touched=mine.safety_level is not None,
            approval_touched=mine.requires_approval is not None,
        ),
        scope=_scope_label(scope_tenant_id),
        approval_ended_for_tenants=lost,
        needs_fresh_sign_in=needs_fresh_sign_in,
    )


def _probe(safety_field: str | None) -> OperationPolicyOverride:
    """A throw-away override carrying only *safety_field*, for computing a level."""
    return OperationPolicyOverride(safety_level=safety_field, requires_approval=None)


async def _store(
    session: AsyncSession,
    *,
    key: OpKey,
    mine: OperationPolicyOverride | None,
    scope_tenant_id: UUID | None,
    safety_field: str | None,
    approval_field: bool | None,
    reason: str | None,
    operator: Operator,
    approval_edited: bool,
) -> None:
    """Write, update or delete the override of this scope.

    A row that keeps a category or labels is kept, also when the edit
    leaves no risk level and no approval in it.
    """
    if safety_field is None and approval_field is None:
        if mine is not None and mine.category is None and not mine.labels:
            await session.delete(mine)
            return
        if mine is None:
            return
    if mine is None:
        mine = OperationPolicyOverride(
            tenant_id=scope_tenant_id,
            product=key.product,
            version=key.version,
            impl_id=key.impl_id,
            op_id=key.op_id,
        )
        session.add(mine)
    elif not approval_edited and approval_field is False and mine.requires_approval is False:
        # This edit did not touch the approval exception. Keep who turned
        # approval off, when, and why; the audit row records this edit.
        mine.safety_level = safety_field
        await session.flush()
        return
    mine.safety_level = safety_field
    mine.requires_approval = approval_field
    mine.reason = reason.strip() if reason and reason.strip() else None
    mine.set_by_sub = operator.sub
    mine.set_at = datetime.now(UTC)
    await session.flush()


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


async def list_overrides(
    session: AsyncSession,
    *,
    operator: Operator,
    reduced_approval_only: bool,
) -> list[tuple[OperationPolicyOverride, EffectivePolicy]]:
    """Return the overrides *operator* may see, each with its effective policy.

    A tenant admin sees the install-wide overrides and their own tenant's.
    A platform admin sees every tenant's too. The effective policy of a row
    is what applies in the row's scope: the classification plus every
    override visible there. ``reduced_approval_only`` keeps only the
    overrides that turned approval off and where approval is really off.
    """
    stmt = select(OperationPolicyOverride)
    if not operator.platform_admin:
        stmt = stmt.where(_visible_scope(operator.tenant_id))
    if reduced_approval_only:
        stmt = stmt.where(OperationPolicyOverride.requires_approval.is_(False))
    stmt = stmt.order_by(
        OperationPolicyOverride.impl_id,
        OperationPolicyOverride.version,
        OperationPolicyOverride.op_id,
        OperationPolicyOverride.set_at,
    )
    rows = list((await session.execute(stmt)).scalars().all())
    report = [(row, await _scope_policy(session, row)) for row in rows]
    if reduced_approval_only:
        report = [(row, policy) for row, policy in report if not policy.requires_approval]
    return report


async def _scope_policy(session: AsyncSession, row: OperationPolicyOverride) -> EffectivePolicy:
    """Return the effective policy of *row*'s operation in *row*'s scope.

    The same steps as dispatch (:func:`effective_policy_map`): the
    overrides, then the floors. So the report never lists approval as off
    for an operation that a floor still makes wait. With no descriptor
    (the operation is gone) the lowest values apply, so only the overrides
    count.
    """
    key = OpKey(row.product, row.version, row.impl_id, row.op_id)
    descriptor = await _scope_descriptor(session, key, row.tenant_id)
    if descriptor is None:
        overrides = await load_overrides(session, tenant_id=row.tenant_id, keys=[key])
        return effective_policy("safe", False, overrides.get(key, []))
    policies = await effective_policy_map(session, tenant_id=row.tenant_id, rows=[descriptor])
    return policies[key]


def _classification_of(descriptor: EndpointDescriptor | None) -> tuple[str, bool]:
    """Return the classification of *descriptor*, the row of one scope.

    With no descriptor (the operation is gone) the lowest values apply, so
    only the overrides count.
    """
    if descriptor is None:
        return "safe", False
    return descriptor.safety_level, descriptor.requires_approval


async def _scope_descriptor(
    session: AsyncSession, key: OpKey, tenant_id: UUID | None
) -> EndpointDescriptor | None:
    """Return the descriptor row of *key* as seen from *tenant_id*'s scope.

    That is the scope's own descriptor row when the tenant has one, else
    the built-in row, else ``None``.
    """
    descriptors = (
        (
            await session.execute(
                select(EndpointDescriptor).where(
                    _key_clause(EndpointDescriptor, key),
                    or_(
                        EndpointDescriptor.tenant_id.is_(None),
                        EndpointDescriptor.tenant_id == tenant_id,
                    ),
                )
            )
        )
        .scalars()
        .all()
    )
    return next(
        (d for d in descriptors if d.tenant_id is not None),
        next(iter(descriptors), None),
    )
