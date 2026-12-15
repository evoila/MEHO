# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``routing`` section of a policy file: the checks of the import.

A policy file may hold a ``routing`` section. It maps a category, a
connector or a risk level to login group kinds (``Readers``,
``Operators``, ``Admins``):

.. code-block:: yaml

    routing:
      - match: {category: network}
        approvers: [Operators, Admins]

The section is stored as data. It does not decide who may approve a
request: the one approve rule and the stricter entries under
``approvals`` do (:mod:`meho_backplane.policy.approve_rule`).

The import still checks the entries (:func:`routing_mistakes`): an unknown
category or risk level, a group kind that may approve none of the changes
the entry names, and a risk level that nobody of the entry may approve. A
file may still name the old kinds ``SA-Operators`` and ``Approvers``; they
are read as ``Operators`` and ``Readers``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Final

from meho_backplane.auth.operator import TenantRole
from meho_backplane.operations.role_floors import role_floor_for
from meho_backplane.policy.classification import RISK_LEVELS, Taxonomy
from meho_backplane.policy.document import ACCEPTED_KINDS, read_kind

__all__ = [
    "covers",
    "group_names",
    "routing_mistakes",
    "today_kinds",
]

#: The levels that only Admins may approve in the checks of this module.
_ADMIN_ONLY_LEVELS: Final[frozenset[str]] = frozenset({"dangerous", "destructive"})


def _ordered(kinds: Sequence[str] | set[str] | frozenset[str]) -> tuple[str, ...]:
    """*kinds* in the order of :data:`ACCEPTED_KINDS`, without unknown names.

    An old kind (``SA-Operators``, ``Approvers``) stays as it is.
    """
    return tuple(kind for kind in ACCEPTED_KINDS if kind in kinds)


def covers(kinds: Sequence[str], kind: str) -> bool:
    """True when every member of *kind* is in one of *kinds*.

    *kind* itself, or for an old kind the kind it is read as: every member
    of ``SA-Operators`` is an Operator. A new kind is never covered by an
    old one.
    """
    return kind in kinds or read_kind(kind) in kinds


def today_kinds(level: str | None, op_id: str) -> tuple[str, ...]:
    """The group kinds the import checks count as approvers of a change.

    A ``dangerous`` or ``destructive`` change only Admins;
    a lower one also Operators; an operation with the
    ``tenant_admin`` role floor only Admins. Readers never approve.
    """
    if role_floor_for(op_id) is TenantRole.TENANT_ADMIN or level in _ADMIN_ONLY_LEVELS:
        return ("Admins",)
    return _ordered({"Operators", "Admins"})


def group_names(kinds: Sequence[str]) -> str:
    """``MEHO-Operators or MEHO-Admins``: the kinds as group names."""
    names = [f"MEHO-{kind}" for kind in kinds]
    if len(names) <= 1:
        return "".join(names)
    return ", ".join(names[:-1]) + f" or {names[-1]}"


# ---------------------------------------------------------------------------
# Import checks
# ---------------------------------------------------------------------------


def _levels(risk: str | None) -> tuple[str, ...]:
    return (risk,) if risk is not None else RISK_LEVELS


def _entry_mistakes(index: int, raw: Mapping[str, Any], taxonomy: Taxonomy) -> list[str]:
    match = raw.get("match") or {}
    category, risk = match.get("category"), match.get("risk")
    mistakes: list[str] = []
    if category is not None and category not in taxonomy.categories:
        known = ", ".join(taxonomy.categories)
        mistakes.append(
            f"`routing[{index}].match.category` `{category}` is not in the taxonomy ({known})."
        )
    if risk is not None and risk not in RISK_LEVELS:
        mistakes.append(
            f"`routing[{index}].match.risk` `{risk}` is not a risk level; use "
            "safe, caution, dangerous or destructive."
        )
    return mistakes


def _approve_mistakes(index: int, raw: Mapping[str, Any]) -> list[str]:
    match = raw.get("match") or {}
    levels = _levels(match.get("risk"))
    approvers = [str(kind) for kind in raw.get("approvers") or []]
    mistakes = [
        f"`routing[{index}]` asks `{kind}`, but `{kind}` has no `approve` rule for these changes."
        for kind in approvers
        if not any(covers(today_kinds(level, ""), kind) for level in levels)
    ]
    where = (
        f"in category {match['category']}"
        if match.get("category") is not None
        else f"matched by `routing[{index}]`"
    )
    mistakes.extend(
        f"A {level} change {where} can wait, but no role may approve it. It would wait "
        "until it expires."
        for level in levels
        if not any(covers(today_kinds(level, ""), kind) for kind in approvers)
    )
    return mistakes


def routing_mistakes(raw_routes: Sequence[Mapping[str, Any]], taxonomy: Taxonomy) -> list[str]:
    """Check the ``routing`` entries of a valid file's stored form.

    An unknown category or risk level, a group kind that may approve none
    of the changes the entry routes, and a risk level that nobody of the
    entry may approve: each is one sentence.
    """
    mistakes: list[str] = []
    for index, raw in enumerate(raw_routes):
        found = _entry_mistakes(index, raw, taxonomy)
        mistakes.extend(found or _approve_mistakes(index, raw))
    return mistakes
