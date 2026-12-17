# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The write steps of a multi-step operation, and the row a step is checked with.

A multi-step operation declares the steps it may run
(:mod:`~meho_backplane.operations.governed_subops`). A **write step**
(:func:`is_write_step`) is a declared step that is not a declared read
(:func:`~meho_backplane.operations.declared_effects.is_declared_read`), or
that writes or makes a credential. Every shipped write step is checked at
:data:`WRITE_STEP_LEVEL`.

Every list declared for an operation counts
(:func:`~meho_backplane.operations.governed_subops.governed_subops_for`),
and each step is checked on the connector of its list and on the
connector of the call
(:mod:`~meho_backplane.operations.governed_subops`).

One list and one row, read by:

* the check of one step
  (:func:`~meho_backplane.operations.step_level.step_check`), which the step
  gate and the level in force of an operation both call;
* the step check of the preview and the check before an agent's call
  (:mod:`~meho_backplane.operations._preview_steps`).
"""

from __future__ import annotations

from typing import Any, Final, NamedTuple
from weakref import WeakSet

from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations._lookup import parse_connector_id
from meho_backplane.operations.declared_effects import is_declared_read
from meho_backplane.operations.governed_subops import governed_subops_for

__all__ = [
    "WRITE_STEP_LEVEL",
    "WriteStep",
    "declared_read_steps",
    "declared_write_steps",
    "is_step_row",
    "is_write_step",
    "step_gate_row",
    "write_steps",
]

#: The level every shipped write step is checked at.
WRITE_STEP_LEVEL: Final = "dangerous"

#: Every row :func:`step_gate_row` built: the rows of a step of a multi-step operation.
_STEP_ROWS: Final[WeakSet[EndpointDescriptor]] = WeakSet()


class WriteStep(NamedTuple):
    """A declared write step, and the connector of the list that names it."""

    connector_id: str
    op_id: str


def step_gate_row(
    connector_id: str,
    op_id: str,
    safety_level: str = WRITE_STEP_LEVEL,
    requires_approval: bool = False,
    parameter_schema: dict[str, Any] | None = None,
) -> EndpointDescriptor:
    """The row one step of *connector_id* is checked with, before policy and stored facts.

    It is built in memory and never stored. It names the step's connector,
    and it declares no fact. *safety_level* and *requires_approval* are
    what the handler of the multi-step operation declares for the step; the
    defaults are the values of every shipped write step. The row counts as
    the row of a step (:func:`is_step_row`): the checks of the gate that ask
    whether a call is a change read the stored row of the step's operation
    (:func:`~meho_backplane.operations.call_level.step_as_stored`).
    """
    product, version, impl_id = parse_connector_id(connector_id)
    row = EndpointDescriptor(
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
        source_kind="composite",
        safety_level=safety_level,
        requires_approval=requires_approval,
        parameter_schema={} if parameter_schema is None else parameter_schema,
    )
    _STEP_ROWS.add(row)
    return row


def is_step_row(row: Any) -> bool:
    """True for a row :func:`step_gate_row` built: the row of a step of a multi-step operation."""
    return row in _STEP_ROWS


async def is_write_step(
    tenant_id: Any, connector_id: str, op_id: str, *, session: AsyncSession | None = None
) -> bool:
    """True when the declared step *op_id* of *connector_id* is a write step for *tenant_id*.

    A step whose row (the one the tenant's call would use) is a declared read
    (:func:`~meho_backplane.operations.declared_effects.is_declared_read`)
    is no write step; its id does not decide. A step with no row or no
    declared effect is one, and so is a declared read that writes or makes
    a credential
    (:func:`~meho_backplane.operations.op_policy.writes_a_credential`).
    """
    # Imported late: the policy code imports the modules that import this one.
    from meho_backplane.operations.op_policy import writes_a_credential

    if writes_a_credential(op_id):
        return True
    return not await is_declared_read(tenant_id, connector_id, op_id, session=session)


def _declared_steps(op_id: str) -> list[WriteStep]:
    """Every listed step of *op_id*, at every level, each once per list, reads too.

    Every list declared for *op_id* counts
    (:mod:`~meho_backplane.operations.governed_subops`).
    Each step names the connector of its list. A step can itself be a
    multi-step operation with its own lists (for example a host evacuation
    runs a VM migration, which runs a relocate step). Their steps are listed
    too. Each operation is expanded once, so a list that loops back cannot
    run forever.
    """
    steps: list[WriteStep] = []
    seen: set[str] = {op_id}
    pending: list[str] = [op_id]
    while pending:
        for surface in governed_subops_for(pending.pop(0)):
            for step_op_id in surface.sub_op_ids:
                if step_op_id == op_id:
                    # A list that loops back to the operation itself.
                    continue
                step = WriteStep(surface.connector_id, step_op_id)
                if step not in steps:
                    steps.append(step)
                if step_op_id not in seen:
                    # A step with its own lists: check their steps too.
                    seen.add(step_op_id)
                    pending.append(step_op_id)
    return steps


async def _is_write_for_call(
    tenant_id: Any, step: WriteStep, call_connector_id: str | None
) -> bool:
    """True when the connector of *step*'s list or of the call says the step is a write.

    Each connector is asked for *tenant_id* (:func:`is_write_step`).
    """
    for connector_id in dict.fromkeys((step.connector_id, call_connector_id or step.connector_id)):
        if await is_write_step(tenant_id, connector_id, step.op_id):
            return True
    return False


async def declared_write_steps(
    tenant_id: Any, op_id: str, call_connector_id: str | None = None
) -> list[WriteStep]:
    """Every listed write step of *op_id* for *tenant_id*, at every level, each once per list.

    The steps of :func:`_declared_steps`. Only a write step
    (:func:`is_write_step`) is on the answer: a step that the connector of
    its list or *call_connector_id*, the connector of the call, says is a
    write (:mod:`~meho_backplane.operations.governed_subops`).
    """
    return [
        step
        for step in _declared_steps(op_id)
        if await _is_write_for_call(tenant_id, step, call_connector_id)
    ]


async def declared_read_steps(
    tenant_id: Any, op_id: str, call_connector_id: str
) -> list[WriteStep]:
    """Every listed step of *op_id* that is no write step for *tenant_id*, in list order.

    The order is the one of :func:`_declared_steps`. A step is a read here
    only when the connector of its list and *call_connector_id*, the
    connector of the call, both say so. A read declaration of another
    version of the connector does not count for the call. These are the
    steps :func:`declared_write_steps` leaves out.
    """
    return [
        step
        for step in _declared_steps(op_id)
        if not await _is_write_for_call(tenant_id, step, call_connector_id)
    ]


async def write_steps(tenant_id: Any, op_id: str) -> list[str]:
    """The op ids of :func:`declared_write_steps`, in the same order."""
    return [step.op_id for step in await declared_write_steps(tenant_id, op_id)]
