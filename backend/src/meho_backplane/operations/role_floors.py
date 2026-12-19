# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The role a person needs for an operation, checked on every path.

A few operations of MEHO's own registries need the ``tenant_admin`` role
from the person who runs them: ``targets.register`` and the five
``topology.*`` writes. Their dedicated REST routes and MCP tools check the
role at the door. ``call_operation``, the REST dispatch route and the CLI
reach the same operation through ``dispatch``, so the role is checked
there as well:

* in the policy gate (``_validate.py``), for a person whose call would
  otherwise run at once or wait for approval. The call is denied and the
  audit row says ``denied``. ``preview_operation`` shows the same verdict.
* at the approval decision (``approval_queue.py``), for the person who
  approves a parked call of an agent or a service login. An approver
  below the floor is refused, the request stays pending, and nothing is
  written. So every resume of an approved call, by the person from an
  approvals surface or by the agent itself, runs a call that a person
  with the role approved. The approve-and-run path (``dispatcher.py``)
  checks the reviewer who runs it from an approvals surface once more.
  A re-run of a failed call by the requester checks the caller's role
  from the caller's token now
  (:mod:`~meho_backplane.operations.approved_run_rights`).

A caller with the Reader role (``read_only``) cannot ask for a change at
all (:func:`reader_change_denial`). A Platform Admin counts as an Admin in
every tenant, also when their group there is Readers, so they can ask.
This holds for every kind of login in
a new call, and in a re-run of an approved request by the requester
(``POST /api/v1/approvals/{id}/rerun``), checked with the role in the
caller's token at the re-run. The REST, MCP and console doors give the
same code and sentence (:func:`reader_change_refusal`). A multi-step
operation that registers a step list is a change, so an agent of a Reader
is refused before the call waits for approval or anything is stored. In
a run after an approval, a step that asks for a change is refused when
the Reader's agent asked for the run (:func:`requester_change_denial`).

The floor applies to people. An agent login parks or is refused by the
policy gate as before, and a service login parks or runs under a grant a
person made.

A connector module registers the floor at import time, next to the
handler (the same shape as ``register_params_check`` and the preview
builders). The floor is in memory; it is not a column of the operation
row.

Every check of a floor reads the role with
``Operator.effective_tenant_role``: the check of the person who asks
(:func:`asker_floor_denial`), the approver, and the run after an approval.
A platform admin counts as ``tenant_admin`` in every tenant, whatever
their role group there is, so no floor limits them. One rule for every
operation with a floor.

An operation can also register a requester check
(:func:`register_requester_check`): who may ask for a call with these
params at all, for example only a person. The policy gate runs it first,
for every kind of login, so a refused call is denied before an approval
request or its preview is built.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Final

from meho_backplane.auth.operator import TenantRole

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.db.models import EndpointDescriptor

__all__ = [
    "READER_CHANGE_CODE",
    "READER_CHANGE_SENTENCE",
    "RequesterCheck",
    "asker_floor_denial",
    "asks_for_change",
    "has_requester_check",
    "reader_change_denial",
    "reader_change_refusal",
    "register_requester_check",
    "register_role_floor",
    "requester_change_denial",
    "requester_check_denial",
    "role_floor_denial",
    "role_floor_for",
]

#: The code of the answer to a Reader who asks for a change. REST sends
#: the same code for every role refusal.
READER_CHANGE_CODE: Final[str] = "insufficient_role"

#: The sentence next to :data:`READER_CHANGE_CODE`, the same on every way in.
READER_CHANGE_SENTENCE: Final[str] = (
    "You have the Reader role. A Reader cannot ask for changes, so MEHO did not "
    "store or run this call. Ask an admin for a role that may make this change."
)

#: Why the caller may not ask for a call with these params, or ``None``.
RequesterCheck = Callable[["Operator", dict[str, Any]], str | None]

#: op_id -> the lowest role a person needs. Absent means no floor.
_FLOORS: dict[str, TenantRole] = {}

#: op_id -> who may ask for a call of it. Absent means no check.
_REQUESTER_CHECKS: dict[str, RequesterCheck] = {}

#: The role ladder, lowest first. The same order as ``auth/rbac.py``
#: (REST) and ``mcp/registry.py`` (MCP); those modules are not imported
#: here so the dispatch layer stays free of the HTTP layer.
_ROLE_ORDER: tuple[TenantRole, ...] = (
    TenantRole.READ_ONLY,
    TenantRole.OPERATOR,
    TenantRole.TENANT_ADMIN,
)

#: The name of each role as people see it in MEHO.
_ROLE_NAMES: Final[dict[TenantRole, str]] = {
    TenantRole.READ_ONLY: "Reader",
    TenantRole.OPERATOR: "Operator",
    TenantRole.TENANT_ADMIN: "Admin",
}


def register_role_floor(op_id: str, role: TenantRole) -> None:
    """Record that a person needs at least *role* to run *op_id*."""
    _FLOORS[op_id] = role


def role_floor_for(op_id: str) -> TenantRole | None:
    """The lowest role a person needs for *op_id*, or ``None`` without a floor."""
    return _FLOORS.get(op_id)


def role_floor_denial(op_id: str, role: TenantRole) -> str | None:
    """Why *role* may not run *op_id*, or ``None`` when it may.

    The text names the operation, the role it needs and the caller's role,
    as people see the roles, so the caller can tell whom to ask.
    """
    floor = _FLOORS.get(op_id)
    if floor is None or _ROLE_ORDER.index(role) >= _ROLE_ORDER.index(floor):
        return None
    return f"{op_id} needs the {_ROLE_NAMES[floor]} role; your role is {_ROLE_NAMES[role]}"


def asker_floor_denial(op_id: str, operator: Operator) -> str | None:
    """Why the person *operator* may not ask for a call of *op_id*, or ``None``.

    The floor of :func:`role_floor_denial`, with the role every role check
    reads (:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`):
    a platform admin counts as ``tenant_admin`` in every tenant, so no
    floor refuses them, whatever their role group in the tenant is.
    """
    return role_floor_denial(op_id, operator.effective_tenant_role)


def register_requester_check(op_id: str, check: RequesterCheck) -> None:
    """Record *check*: who may ask for a call of *op_id* with given params."""
    _REQUESTER_CHECKS[op_id] = check


def has_requester_check(op_id: str) -> bool:
    """True when a check of who may ask is registered for *op_id*."""
    return op_id in _REQUESTER_CHECKS


def requester_check_denial(op_id: str, operator: Operator, params: dict[str, Any]) -> str | None:
    """Why *operator* may not ask for this call of *op_id*, or ``None`` when it may."""
    check = _REQUESTER_CHECKS.get(op_id)
    return None if check is None else check(operator, params)


def reader_change_refusal(role: TenantRole, *, is_change: bool) -> str | None:
    """The sentence for a Reader who asks for a change, or ``None``.

    *is_change* says whether the call asks for a change. The doors pass
    what they know: the HTTP method of a REST or console route, the class
    of an MCP tool. The policy gate passes :func:`asks_for_change`.
    """
    if role is TenantRole.READ_ONLY and is_change:
        return READER_CHANGE_SENTENCE
    return None


async def asks_for_change(
    tenant_id: Any, descriptor: EndpointDescriptor, params: dict[str, Any] | None
) -> bool:
    """True when a call of *descriptor* by *tenant_id* would not run at once as a plain read.

    That is a call at any risk level above ``safe`` (a write, a delete, a
    multi-step operation that changes something), an operation that always
    waits for approval, an operation that declares an effect other than
    ``read``, a write (class ``write``, or marked by its connector
    as a safe write), a credential write or mint, a change of rights, and a
    multi-step operation that registers a step list
    (:func:`~meho_backplane.operations.governed_subops.register_governed_subops`),
    unless it is itself a declared read and every step on its list is a
    declared read (:func:`~meho_backplane.operations.declared_effects.is_declared_read`).
    A multi-step operation with no step list counts by its own class.

    A ``safe`` read is not a change. An operation that declares the effect
    ``read`` is no change at any level (also a credential read), unless it
    is a safe write, changes rights or its params write a credential, by the code's rules or
    by the row's stored facts: a Reader's call of it gets the answer of its
    level. Every other operation is judged as above, by its level and its
    class.

    The stored facts count at every level, also at ``safe``: ``changes_rights``,
    and a credential that is written or made. For an imported operation the
    credential kind comes from its op class, as in
    :func:`~meho_backplane.operations.attribute_rules.facts_of`.
    """
    from meho_backplane.broadcast.events import resolve_op_class
    from meho_backplane.op_classes import is_credential_capable, is_safe_write
    from meho_backplane.operations.grant_approval import is_rights_change_op
    from meho_backplane.operations.rights_change_console import params_write_credential

    op_id = descriptor.op_id
    if descriptor.safety_level != "safe" or descriptor.requires_approval:
        if getattr(descriptor, "effect", None) == "read":
            # A declared read above safe (a credential read, for example) asks for no
            # change, unless its connector marked it a safe write (targets.probe raised
            # by an admin): that stores something, so it stays a change.
            return (
                is_safe_write(op_id)
                or is_rights_change_op(op_id)
                or params_write_credential(op_id, params)
                or _stored_facts_change(descriptor)
                or await _steps_ask_for_change(tenant_id, descriptor)
            )
        return True
    if getattr(descriptor, "policy_always_wait", False):
        return True
    if getattr(descriptor, "effect", None) not in (None, "read"):
        # An operation that declares an effect other than a read is a change.
        return True
    op_class = resolve_op_class(op_id, getattr(descriptor, "op_class", None))
    if op_class in _CHANGE_CLASSES or is_safe_write(op_id) or is_credential_capable(op_id):
        return True
    if is_rights_change_op(op_id) or params_write_credential(op_id, params):
        return True
    return _stored_facts_change(descriptor) or await _steps_ask_for_change(tenant_id, descriptor)


#: The stored credential facts of a row that stores or makes a credential.
_CREDENTIAL_CHANGES: Final[frozenset[str]] = frozenset({"write", "mint"})


def _stored_facts_change(descriptor: EndpointDescriptor) -> bool:
    """True when the row's stored facts say the call changes rights or stores or makes a credential.

    A declared read is accepted only when these facts agree with it. The facts
    are the ones the level code reads
    (:func:`~meho_backplane.operations.attribute_rules.facts_of`). So an
    imported operation has its credential kind in its op class, and its
    ``credential`` column does not count.
    """
    from meho_backplane.operations.attribute_rules import facts_of

    facts = facts_of(descriptor)
    return facts.changes_rights is True or facts.credential in _CREDENTIAL_CHANGES


async def _steps_ask_for_change(tenant_id: Any, descriptor: EndpointDescriptor) -> bool:
    """True for a multi-step operation with a step list that is not all declared reads.

    The operation's own stored facts must say no change
    (:func:`~meho_backplane.operations.declared_effects.says_no_change`: the
    effect ``read``, ``changes_rights`` false, and a declared credential that
    is not ``write`` or ``mint``), each of its lists must be registered under
    its own connector, and each step on a list must be a declared read of that
    connector
    (:func:`~meho_backplane.operations.declared_effects.is_declared_read`:
    the effect ``read`` and stored facts that say no change). A step with
    its own list is checked the same way, at every level; each operation is
    visited once, so a list that leads back to an operation already seen
    ends. A step that was never registered, or declares no effect, counts
    as a change.
    """
    from meho_backplane.operations._lookup import connector_key
    from meho_backplane.operations.declared_effects import is_declared_read, says_no_change
    from meho_backplane.operations.governed_subops import governed_subops_for

    if descriptor.source_kind != "composite":
        return False
    lists = governed_subops_for(descriptor.op_id)
    if not lists:
        return False
    if not says_no_change(
        getattr(descriptor, "effect", None),
        getattr(descriptor, "changes_rights", None),
        getattr(descriptor, "credential", None),
    ):
        return True
    # Every declared list counts (the stricter answer): a list under another
    # connector than the call's own counts as a change.
    connector_id = connector_key(descriptor.product, descriptor.version, descriptor.impl_id)
    seen = {descriptor.op_id}
    pending = list(lists)
    while pending:
        surface = pending.pop(0)
        if surface.connector_id != connector_id:
            return True
        for step in surface.sub_op_ids:
            if not await is_declared_read(tenant_id, connector_id, step):
                return True
            if step in seen:
                continue
            seen.add(step)
            pending.extend(governed_subops_for(step))
    return False


async def reader_change_denial(
    operator: Operator, descriptor: EndpointDescriptor, params: dict[str, Any] | None
) -> str | None:
    """The deny reason when a Reader asks for a change, or ``None``.

    The text starts with :data:`READER_CHANGE_CODE`, so the audit row of
    the refusal names this rule. The role is the one every role check
    reads (:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`):
    a Platform Admin counts as an Admin in every tenant, so this check
    never refuses them.
    """
    role = operator.effective_tenant_role
    if role is not TenantRole.READ_ONLY:
        return None
    sentence = reader_change_refusal(
        role, is_change=await asks_for_change(operator.tenant_id, descriptor, params)
    )
    return None if sentence is None else f"{READER_CHANGE_CODE}: {sentence}"


async def requester_change_denial(
    descriptor: EndpointDescriptor, params: dict[str, Any] | None
) -> str | None:
    """The deny reason for a step that the Reader who asked may not run, or ``None``.

    Inside a run after a person's approval, a step is checked with the
    rights of the person who runs it. When an agent asked for the run (an
    agent login, or a hosted agent run) and the one who asked has the
    Reader role, a step that asks for a change is refused too. This holds
    for a multi-step operation whose steps MEHO could not read before the
    run started.
    """
    from meho_backplane.operations.composite import runs_after_approval
    from meho_backplane.operations.secondary_target_policy import approved_agent_requester

    if not runs_after_approval():
        return None
    requester = approved_agent_requester()
    if requester is None or requester[0] is None:
        return None
    return await reader_change_denial(requester[0], descriptor, params)


#: The op classes that change something (a read is not one).
_CHANGE_CLASSES: Final[frozenset[str]] = frozenset({"write", "credential_write", "credential_mint"})
