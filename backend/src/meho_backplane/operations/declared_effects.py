# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Which built-in operations are declared reads, as they were registered.

:func:`~meho_backplane.operations.typed_register.register_typed_operation`
and :func:`~meho_backplane.operations.typed_register.register_composite_operation`
record what an operation declares: its ``effect`` (``read`` or ``change``),
``changes_rights`` and ``credential``. An operation is a declared read only
when all three agree: the effect is ``read``, it changes no rights
(``changes_rights`` is ``False``), and it stores or makes no credential
(``credential`` is declared and is not ``write`` or ``mint``). The rules
that read the steps of a multi-step operation ask here, with no database
read:

* :func:`~meho_backplane.operations.role_floors.asks_for_change`: a
  multi-step operation whose steps are all declared reads asks for no change;
* :func:`~meho_backplane.operations.write_steps.write_steps`: a declared
  read step is no write step.

A step that was never registered, or that declares no effect, is no
declared read: it counts as a write step and as a change, the strictest case.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "is_declared_read",
    "record_declared_effect",
    "says_no_change",
]

#: The credential facts of an operation that stores or makes a credential.
_CREDENTIAL_CHANGES: Final[frozenset[str]] = frozenset({"write", "mint"})

#: (connector id, op id) -> whether the operation is a declared read.
_READS: Final[dict[tuple[str, str], bool]] = {}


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


def record_declared_effect(
    connector_id: str,
    op_id: str,
    effect: str | None,
    *,
    changes_rights: bool | None,
    credential: str | None,
) -> None:
    """Record what *op_id* declares on *connector_id*. A later call overwrites it."""
    _READS[(connector_id, op_id)] = says_no_change(effect, changes_rights, credential)


def is_declared_read(connector_id: str, op_id: str) -> bool:
    """True when *op_id* on *connector_id* was registered as a read that changes nothing."""
    return _READS.get((connector_id, op_id), False)
