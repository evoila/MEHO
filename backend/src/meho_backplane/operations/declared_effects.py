# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Which operations are declared reads, read from the row the call would use.

An operation is a declared read only when the stored row that a call of it
would use agrees on three facts: the effect is ``read``, it changes no rights
(``changes_rights`` is ``False``), and it stores or makes no credential
(``credential`` is declared and is not ``write`` or ``mint``). The facts are
the ones the level code reads
(:func:`~meho_backplane.operations.attribute_rules.facts_of`): a typed or
multi-step operation declares them in its code, and an imported operation
gets its effect when a person or a pack confirms it, and its credential kind
from its op class.

The row is found the way the dispatcher finds it
(:func:`~meho_backplane.operations._lookup.usable_row`): the connector id is
split by :func:`~meho_backplane.operations._lookup.parse_connector_id`, and
the tenant's own row counts first, then the built-in row. So the answer is
for one tenant, and a registration that was rolled back leaves no declared
read behind. The rules that read the steps of a multi-step operation ask here:

* :func:`~meho_backplane.operations.role_floors.asks_for_change`: a
  multi-step operation whose steps are all declared reads asks for no change;
* :func:`~meho_backplane.operations.write_steps.is_write_step`: a declared
  read step is no write step.

A step with no row the tenant may use, or whose row declares no effect, is
no declared read: it counts as a write step and as a change, the strictest
case.
"""

from __future__ import annotations

from typing import Any, Final

from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import EndpointDescriptor

__all__ = [
    "is_declared_read",
    "row_says_read",
    "says_no_change",
]

#: The credential facts of an operation that stores or makes a credential.
_CREDENTIAL_CHANGES: Final[frozenset[str]] = frozenset({"write", "mint"})


def says_no_change(effect: str | None, changes_rights: bool | None, credential: str | None) -> bool:
    """True when the three facts make an operation a read that changes nothing.

    The effect is ``read``, ``changes_rights`` is ``False``, and the
    ``credential`` is declared and is not ``write`` or ``mint``.
    """
    return (
        effect == "read"
        and changes_rights is False
        and credential is not None
        and credential not in _CREDENTIAL_CHANGES
    )


def row_says_read(row: EndpointDescriptor | None) -> bool:
    """True when the stored *row* declares a read that changes nothing; ``False`` for no row.

    A safe write (:func:`~meho_backplane.op_classes.declare_safe_writes`) is never
    such a read, whatever its row declares: it stores what it found.
    """
    # Imported late: the level code imports the modules that import this one.
    from meho_backplane.op_classes import is_safe_write
    from meho_backplane.operations.attribute_rules import facts_of

    if row is None or is_safe_write(row.op_id):
        return False
    facts = facts_of(row)
    return says_no_change(facts.effect, facts.changes_rights, facts.credential)


async def is_declared_read(
    tenant_id: Any, connector_id: str, op_id: str, *, session: AsyncSession | None = None
) -> bool:
    """True when the row a call of *op_id* on *connector_id* would use declares a read.

    The row is the one *tenant_id* may use (the tenant's own row, else the
    built-in row). *session* is a database session to read with; without
    one the read opens its own. While the import card is open
    (:mod:`~meho_backplane.operations.card_reads`), the loaded rows answer.
    """
    # Imported late: the lookup imports the modules that import this one.
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations._lookup import parse_connector_id, usable_row
    from meho_backplane.operations.card_reads import NOT_LOADED, card_usable_row

    product, version, impl_id = parse_connector_id(connector_id)
    found = card_usable_row(tenant_id, product, version, impl_id, op_id)
    if found is not NOT_LOADED:
        return row_says_read(found)
    if session is None:
        async with get_sessionmaker()() as own:
            return await is_declared_read(tenant_id, connector_id, op_id, session=own)
    row = await usable_row(
        session,
        tenant_id=tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
    )
    return row_says_read(row)
