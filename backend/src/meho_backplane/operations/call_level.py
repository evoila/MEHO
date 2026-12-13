# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The level in force of one call, as the policy gate reads it (release 0.50).

:func:`call_level` gives the level of :func:`~meho_backplane.policy.level.level_in_force`
for one call: the level the operation was registered with
(:func:`as_registered`), the stored raises of the install and the tenant,
the declared steps as the step gate checks them, the high-risk mark of the
target and the preview fact of the server
(:func:`~meho_backplane.operations._preview.has_blast_radius_preview`).

A step row that the step gate builds in memory declares no fact itself:
it takes the facts of the stored row of its operation, when there is one
(:func:`with_stored_facts`). The policy gate resolves that row once and
reads the level, the open-row check, the agent rules and the cover from it,
so a step gets the answer of the same call made directly.

An **open row** (:func:`is_open_row`) is a typed or multi-step operation
that leaves out one of the nine facts. As before the policy model, its
approval flag, an address parameter, and for an agent, a service login or a
hosted run its credential call and the root shell mark make it at least
``dangerous``.
A multi-step operation counts each declared step at the level the step gate
checks that step at, on the target of the call (:func:`_declared_steps`).
The one function :func:`~meho_backplane.operations.step_level.step_check`
gives that level, and the step gate calls the same function when the step
runs. So the approval card of the operation shows the level its steps are
checked at, and one approval of that card covers them. This module reads no
row, no mark and no classification of a step itself.

Every list declared for the operation counts, and each step is checked on
the connector of its list and on the connector of the call
(:mod:`~meho_backplane.operations.governed_subops`).
A step that waits for its own approval on every call does not count: no
card covers it. Its
own declared steps still count. A step that is an operation already on the
way to it is a loop, not a step with no stored row.

A call whose input makes it a delete counts at least as ``dangerous``. A
call with a rule for the call itself waits for a person on every call, and
no agent rule, no standing grant and no run approval covers it: a call that
handles a credential by its input or by its connector's mark
(:func:`_credential_call`), a call that sets a parameter marked "wait
when set", and every call of an operation its connector marked with
:func:`~meho_backplane.op_classes.declare_per_call_approval`.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, cast

from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.op_classes import (
    is_credential_capable,
    is_root_shell,
    needs_per_call_approval,
    params_make_credential_call,
    waits_when_set,
)
from meho_backplane.operations._lookup import (
    connector_key,
    imported_and_off_clause,
    installed_owner_clause,
    usable_row,
    visible_scope_clause,
    why_not_usable,
)
from meho_backplane.operations._preview import has_blast_radius_preview
from meho_backplane.operations.attribute_rules import LEVELS, leaves_out_a_fact
from meho_backplane.operations.caller_address import has_caller_address
from meho_backplane.operations.governed_subops import governed_subops_for
from meho_backplane.operations.write_steps import WRITE_STEP_LEVEL, step_gate_row
from meho_backplane.policy.level import LevelInForce, Step, level_in_force, of_a_package
from meho_backplane.targets.high_risk import is_high_risk

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from meho_backplane.db.models import OperationPolicyOverride

__all__ = [
    "LevelInForce",
    "as_registered",
    "call_level",
    "is_open_row",
    "raised_when_called",
    "step_as_stored",
    "stored_row_of",
    "with_stored_facts",
]


class _AsRegistered:
    """A view of a row with the level and schema the operation was registered with.

    ``apply_effective_policy`` puts the effective level on the row. The level
    in force starts from the registered level and adds the stored raises
    itself, so it never counts an old classification entry.
    """

    def __init__(self, row: EndpointDescriptor) -> None:
        self._row = row

    @property
    def safety_level(self) -> str:
        return self._row.code_safety_level or self._row.safety_level

    @property
    def parameter_schema(self) -> Any:
        code = self._row.code_parameter_schema
        return self._row.parameter_schema if code is None else code

    def __getattr__(self, name: str) -> Any:
        return getattr(self._row, name)


#: What a step row built in memory takes from the stored row of its operation.
#: ``handler_ref`` says whose code the operation is: the level code reads it
#: for a declared step with no stored row.
_STORED_FACTS = frozenset(
    {
        "source_kind",
        "handler_ref",
        "op_class",
        "effect",
        "credential",
        "changes_rights",
        "caller_address",
        "cannot_be_undone",
        "runs_caller_code",
        "turns_off_safeguard",
        "interrupts_service",
        "deletes",
    }
)


class _WithStoredFacts:
    """A step row built in memory, with the facts of the stored row of its operation.

    The step gate builds a row from the level a multi-step operation names
    for the step. That row declares no fact. The facts are the ones the
    operation itself declares, so they come from its stored row; the level
    and everything else stay the step's own.
    """

    def __init__(self, row: EndpointDescriptor, stored: EndpointDescriptor) -> None:
        self._row = row
        self._stored = stored

    def __getattr__(self, name: str) -> Any:
        if name in _STORED_FACTS:
            return getattr(self._stored, name)
        return getattr(self._row, name)


async def _stored_row(
    session: AsyncSession, tenant_id: Any, row: EndpointDescriptor
) -> EndpointDescriptor | None:
    """The stored row of the operation of *row* that counts for the tenant, or ``None``.

    It is found the way a direct call finds it
    (:func:`~meho_backplane.operations._lookup.usable_row`): the tenant's view
    of the connector, the tenant's on/off setting, an installed package and
    the code of the connector. A row that was imported and whose own switch
    is off counts too (:func:`~meho_backplane.operations._lookup.imported_and_off_clause`):
    the step is judged on its level and its facts.
    """
    found = await usable_row(
        session,
        tenant_id=tenant_id,
        product=row.product,
        version=row.version,
        impl_id=row.impl_id,
        op_id=row.op_id,
    )
    if found is not None:
        return found
    imported = await session.execute(
        select(EndpointDescriptor).where(
            visible_scope_clause(
                EndpointDescriptor,
                tenant_id=tenant_id,
                product=row.product,
                version=row.version,
                impl_id=row.impl_id,
            ),
            EndpointDescriptor.product == row.product,
            EndpointDescriptor.version == row.version,
            EndpointDescriptor.impl_id == row.impl_id,
            EndpointDescriptor.op_id == row.op_id,
            imported_and_off_clause(tenant_id=tenant_id),
            installed_owner_clause(),
        )
    )
    return imported.scalars().first()


async def step_not_available(tenant_id: Any, row: EndpointDescriptor) -> str | None:
    """Why the tenant may not use the operation of the step row *row*, or ``None``.

    A stored row of the operation exists, but a direct call of the
    operation does not find it
    (:func:`~meho_backplane.operations._lookup.why_not_usable`), for one of
    six reasons: the tenant turned it off, its package is not installed,
    MEHO left it out when it started, its code is not in this MEHO, the
    tenant's own copy of the connector does not have it, or MEHO cannot use
    it here for a reason it has no name for. A step whose operation has no
    row at all is not such a step: it keeps the rule of a step with no
    stored row. For an imported operation that is off, the step is not
    refused. It is checked on its stored row, with the row's level and
    facts, the same way as before this change (:func:`_stored_row`).
    """
    async with get_sessionmaker()() as session:
        return await why_not_usable(
            session,
            tenant_id=tenant_id,
            product=row.product,
            version=row.version,
            impl_id=row.impl_id,
            op_id=row.op_id,
        )


def as_registered(row: EndpointDescriptor) -> EndpointDescriptor:
    """*row* with the level and schema it was registered with (:class:`_AsRegistered`)."""
    if isinstance(row, _AsRegistered):
        return cast("EndpointDescriptor", row)
    return cast("EndpointDescriptor", _AsRegistered(row))


async def with_stored_facts(
    tenant_id: Any, descriptor: EndpointDescriptor, *, session: AsyncSession | None = None
) -> EndpointDescriptor:
    """*descriptor*, or for a step row built in memory, that row with its stored facts.

    A step row that the step gate builds declares no fact. When the tenant
    has a stored row for the step's operation, the answer reads the nine
    facts from it (:class:`_WithStoredFacts`). Every other row comes back
    as it is.
    """
    if isinstance(descriptor, (_AsRegistered, _WithStoredFacts)):
        return cast("EndpointDescriptor", descriptor)
    if descriptor.id is not None or not leaves_out_a_fact(descriptor):
        return descriptor
    if session is None:
        async with get_sessionmaker()() as own:
            stored = await _stored_row(own, tenant_id, descriptor)
    else:
        stored = await _stored_row(session, tenant_id, descriptor)
    if stored is None:
        return descriptor
    return cast("EndpointDescriptor", _WithStoredFacts(descriptor, stored))


class _StepAsStored:
    """A step row, as the checks that ask "is this a change" read it.

    The stored row of the step's operation counts: its level, its approval
    marks and its facts. The level and the approval marks the handler of
    the multi-step operation gives the step count only when they are
    stricter, so the handler's label never makes a step lighter.
    """

    def __init__(self, row: EndpointDescriptor, stored: EndpointDescriptor) -> None:
        self._row = row
        self._stored = stored

    @property
    def safety_level(self) -> str:
        return max(
            (
                _known_or_destructive(self._row.safety_level),
                _known_or_destructive(self._stored.safety_level),
            ),
            key=LEVELS.index,
        )

    @property
    def requires_approval(self) -> bool:
        return bool(self._row.requires_approval) or bool(self._stored.requires_approval)

    @property
    def policy_always_wait(self) -> bool:
        return bool(getattr(self._row, "policy_always_wait", False)) or bool(
            getattr(self._stored, "policy_always_wait", False)
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stored, name)


class _StepWithNoStoredRow:
    """A step row whose operation has no stored row: it counts as a change."""

    def __init__(self, row: EndpointDescriptor) -> None:
        self._row = row

    @property
    def safety_level(self) -> str:
        return max(
            (_known_or_destructive(self._row.safety_level), WRITE_STEP_LEVEL), key=LEVELS.index
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._row, name)


def _known_or_destructive(level: str) -> str:
    """*level*, or ``destructive`` when it is not one of the four levels."""
    return level if level in LEVELS else "destructive"


async def step_as_stored(tenant_id: Any, row: EndpointDescriptor) -> EndpointDescriptor:
    """The step row *row* as the checks that ask "is this a change" read it.

    The stored row of the step's operation (:func:`with_stored_facts`,
    :func:`stored_row_of`) gives the level, the approval marks and the facts;
    the handler's label counts only where it is stricter
    (:class:`_StepAsStored`). A step whose operation has no stored row is a
    change: it counts at least as :data:`WRITE_STEP_LEVEL`
    (:class:`_StepWithNoStoredRow`).
    """
    stored = stored_row_of(await with_stored_facts(tenant_id, row))
    if stored is None:
        return cast("EndpointDescriptor", _StepWithNoStoredRow(row))
    return cast("EndpointDescriptor", _StepAsStored(row, stored))


def stored_row_of(row: EndpointDescriptor) -> EndpointDescriptor | None:
    """The stored row whose facts *row* reads (:func:`with_stored_facts`), or ``None``."""
    return row._stored if isinstance(row, _WithStoredFacts) else None


def is_open_row(row: EndpointDescriptor) -> bool:
    """True for a typed or multi-step operation that leaves out one of the nine facts."""
    return leaves_out_a_fact(row)


def _open_row_floor(row: EndpointDescriptor, *, machine: bool) -> bool:
    """True when an open row counts at least as ``dangerous``, as before the policy model.

    The approval flag (the code's mark with the raises of
    ``op_policy._with_floors``) and an address parameter count for every
    caller. A credential call and the root shell mark count for an agent, a
    service login and a hosted agent run (*machine*), as before.
    """
    from meho_backplane.operations.service_grants import descriptor_credential_waits

    schema = row.code_parameter_schema
    if schema is None:
        schema = row.parameter_schema
    # The effective approval flag, as the gate read it before the model: the
    # code's mark with the raises for a change of rights and a credential.
    marked = bool(row.requires_approval) or bool(row.code_requires_approval)
    if marked or has_caller_address(schema):
        return True
    return machine and (descriptor_credential_waits(row) or is_root_shell(row.op_id))


def _at_least(answer: LevelInForce, level: str, reason: str) -> LevelInForce:
    if LEVELS.index(answer.level) >= LEVELS.index(level):
        return answer
    return LevelInForce(cast("Any", level), (*answer.reasons, reason), answer.always_waits)


async def _overrides(
    session: AsyncSession, tenant_id: Any, rows: Sequence[EndpointDescriptor]
) -> dict[tuple[str, str, str, str], list[OperationPolicyOverride]]:
    from meho_backplane.operations.op_policy import OpKey, load_overrides

    found = await load_overrides(session, tenant_id=tenant_id, keys=[OpKey.of(r) for r in rows])
    return {(k.product, k.version, k.impl_id, k.op_id): v for k, v in found.items()}


def _key(row: EndpointDescriptor) -> tuple[str, str, str, str]:
    return (row.product, row.version, row.impl_id, row.op_id)


async def _declared_steps(
    session: AsyncSession,
    tenant_id: Any,
    connector_id: str,
    op_id: str,
    target: Any,
    machine: bool,
    seen: frozenset[str],
) -> list[tuple[str, Step | None]] | None:
    """One step for each declared step of *op_id*, as the step gate checks it on *target*.

    *connector_id* is the connector of the call. Every list declared for
    *op_id* counts, by the stricter answer
    (:mod:`~meho_backplane.operations.governed_subops`):
    each step is checked on the connector its list names and on the
    connector of the call, and the higher level counts. *seen* holds the
    operations on the way to *op_id*. A step that is one of them is a loop
    (:attr:`~meho_backplane.policy.level.Step.loops`). Every other step gets
    the answer of :func:`~meho_backplane.operations.step_level.step_check`,
    which reads the step's own declared steps too. A step that waits for its
    own approval on every connector it is checked on does not count, and
    its declared steps count as steps of *op_id*.
    """
    # Imported late: the step check imports this module.
    from meho_backplane.operations.step_level import stricter_step_check

    lists = governed_subops_for(op_id)
    if not lists:
        return None
    high_risk = is_high_risk(target) if target is not None else False
    steps: list[tuple[str, Step | None]] = []
    for surface, step_id in ((s, step) for s in lists for step in s.sub_op_ids):
        preview = has_blast_radius_preview(step_id)
        if step_id in seen:
            row = step_gate_row(surface.connector_id, step_id)
            steps.append((step_id, Step(row, high_risk=high_risk, has_preview=preview, loops=True)))
            continue
        checks, own_approval = await stricter_step_check(
            tenant_id,
            surface.connector_id,
            connector_id,
            step_id,
            target,
            machine=machine,
            session=session,
            seen=seen,
        )
        # One entry per connector: the rule for a missing row applies to each,
        # by the kind of the connector the check is made on.
        for check in checks:
            package = await _kind_on(session, check.row, connector_id, op_id)
            steps.append(
                (
                    step_id,
                    Step(
                        check.row,
                        high_risk=high_risk,
                        has_preview=preview,
                        stored=check.stored,
                        own_approval=own_approval,
                        checked=check.answer,
                        package=package,
                    ),
                )
            )
        if own_approval:
            inner = await _declared_steps(
                session,
                tenant_id,
                connector_id,
                step_id,
                target,
                machine,
                seen | {step_id},
            )
            steps.extend(inner or ())
    return steps


async def _kind_on(
    session: AsyncSession, row: EndpointDescriptor, connector_id: str, op_id: str
) -> bool | None:
    """Whether the check of *row* is made on the connector of a connector package.

    ``None`` on *connector_id*, the connector of the call: the kind of the
    operation that runs the call counts. On another connector, the kind of
    *op_id* as that connector registered it; ``None`` when it has no row there.
    """
    if connector_key(row.product, row.version, row.impl_id) == connector_id:
        return None
    stored = await session.scalar(
        select(EndpointDescriptor)
        .where(
            EndpointDescriptor.tenant_id.is_(None),
            EndpointDescriptor.product == row.product,
            EndpointDescriptor.version == row.version,
            EndpointDescriptor.impl_id == row.impl_id,
            EndpointDescriptor.op_id == op_id,
        )
        .limit(1)
    )
    return None if stored is None else of_a_package(stored)


async def call_level(
    tenant_id: Any,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any] | None = None,
    *,
    machine: bool = True,
    session: AsyncSession | None = None,
    seen: frozenset[str] | None = None,
) -> LevelInForce:
    """The level in force of one call in *tenant_id* (see the module text, step 2).

    *machine* is true for an agent, a service login and a hosted agent run.
    Grant create asks it with the target the grant names, and no params.
    *session* is a database session to read with; without one the function
    opens its own. *seen* holds the operations on the way to this one, when
    the call is a declared step of a walk; the operation itself is always
    one of them.
    """
    if session is None:
        async with get_sessionmaker()() as own:
            return await call_level(
                tenant_id, descriptor, target, params, machine=machine, session=own, seen=seen
            )
    descriptor = await with_stored_facts(tenant_id, descriptor, session=session)
    row = as_registered(descriptor)
    high_risk = is_high_risk(target) if target is not None else False
    overrides = (await _overrides(session, tenant_id, [descriptor])).get(_key(descriptor), [])
    steps = await _declared_steps(
        session,
        tenant_id,
        connector_key(descriptor.product, descriptor.version, descriptor.impl_id),
        descriptor.op_id,
        target,
        machine,
        (seen or frozenset()) | {descriptor.op_id},
    )
    answer = level_in_force(
        row,
        high_risk=high_risk,
        overrides=overrides,
        steps=steps,
        has_preview=has_blast_radius_preview(descriptor.op_id),
    )
    if is_open_row(row) and _open_row_floor(descriptor, machine=machine):
        answer = _at_least(answer, "dangerous", "open_row_floor")
    if _credential_call(descriptor, params):
        level = answer.level if answer.level == "destructive" else "dangerous"
        answer = LevelInForce(level, (*answer.reasons, "credential_call"), True)
    if params and waits_when_set(descriptor.op_id, params):
        answer = LevelInForce(answer.level, (*answer.reasons, "wait_when_set"), True)
    if needs_per_call_approval(descriptor.op_id, descriptor.product, descriptor.impl_id):
        answer = LevelInForce(answer.level, (*answer.reasons, "per_call_approval"), True)
    return answer


def raised_when_called(row: EndpointDescriptor) -> bool:
    """True when a call of *row* counts at least as ``dangerous`` for every caller.

    The floor of an open row, as for the call itself (:func:`call_level`):
    the approval flag and an address parameter. The floor for an agent or a
    service login (a credential call, the root shell mark) is left out. The
    check of one step names it for a declared step
    (:func:`~meho_backplane.operations.step_level.step_check`).
    """
    return is_open_row(row) and _open_row_floor(row, machine=False)


def _credential_call(descriptor: EndpointDescriptor, params: dict[str, Any] | None) -> bool:
    """True when this one call handles a credential by a rule for the call itself.

    That is an operation a connector marked as credential capable, a call
    whose input a credential check flags (for example a read inside a guest
    machine through a generic call), and a row that
    :func:`~meho_backplane.operations.wait_when_set.raise_descriptor_for_params`
    marked. Such a call waits for a person on every call: no agent rule, no
    standing grant and no run approval covers it.
    """
    if getattr(descriptor, "credential_call", False) or is_credential_capable(descriptor.op_id):
        return True
    return bool(params) and params_make_credential_call(descriptor.op_id, params or {})
