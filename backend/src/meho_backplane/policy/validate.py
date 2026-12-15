# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Check a policy file against the operations MEHO knows and against the floors.

The floors are rules in the code that no policy file can loosen:

* An operation that shows a secret stays at least ``caution`` and always
  waits (:mod:`meho_backplane.operations.credential_read`).
* An operation that connects to an address the caller gives stays at
  least ``caution`` and always waits
  (:mod:`meho_backplane.operations.caller_address`).
* A file can raise a risk level, never lower it below the level in the
  code.
* A tenant's file cannot switch off an "always wait" that the install's
  policy sets, and cannot set a lower risk level than the install's
  policy: the stricter of install and tenant counts.

Each problem is one sentence that names the entry
(``classifications[N]``) and the operation. :func:`check_document` also
refuses an unknown category or risk level, a ``taxonomy.default`` in a
tenant's file, and two entries that give one operation different
categories at the same level. The ``routing`` entries are checked by
:func:`meho_backplane.policy.routing.routing_mistakes`: a group kind that
may approve none of the changes an entry routes, and a change that nobody
may approve. The ``bindings`` are checked by
:func:`~meho_backplane.policy.bindings.binding_mistakes`: no binding in the
install's file, no runner, no agent or service with a kind that may
approve, and no unknown category. The key ``limits`` is checked by
:func:`~meho_backplane.policy.limits.limits_mistakes`: only in the
install's file. The ``agents`` rules are checked by
:func:`~meho_backplane.policy.agent_rules.agent_rules_mistakes`: only in a
tenant's file, and never above the outer limit of the install's policy.
The ``approvals`` part is checked by
:func:`~meho_backplane.policy.approvals_part.approvals_mistakes`: never
lower than the default, a tenant's entry never looser than the install's,
and each operation entry names a known op id or a named action. The three
parts are checked the same way on every install.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, Final
from uuid import UUID

from sqlalchemy import ColumnElement, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from meho_backplane.db.models import EndpointDescriptor, OperationGroup
from meho_backplane.operations.caller_address import has_caller_address
from meho_backplane.operations.credential_read import has_credential_read_floor
from meho_backplane.operations.role_floors import role_floor_for
from meho_backplane.policy.agent_rules import RULE_CALLERS, agent_rules_mistakes
from meho_backplane.policy.approvals_part import approvals_mistakes
from meho_backplane.policy.bindings import binding_mistakes
from meho_backplane.policy.classification import (
    RISK_LEVELS,
    ClassificationConflictError,
    ClassificationEntry,
    OpCoordinates,
    Scope,
    Taxonomy,
    check_no_conflict,
    classify,
    entries_from_document,
    install_floor_texts,
    taxonomy_from_documents,
)
from meho_backplane.policy.document import read_kind
from meho_backplane.policy.limits import agent_limit, limits_mistakes
from meho_backplane.policy.routing import group_names, routing_mistakes, today_kinds
from meho_backplane.policy.store import NO_NEW_RISK_OR_WAIT

__all__ = [
    "MAX_MISTAKES",
    "KnownOp",
    "check_document",
    "load_known_ops",
    "new_risk_or_wait_mistakes",
]

#: At most this many mistakes are listed; one more line says how many were left out.
MAX_MISTAKES: Final[int] = 50

_LEVELS_TEXT: Final[str] = "safe, caution, dangerous or destructive"


@dataclass(frozen=True)
class KnownOp:
    """One operation row, with what the floors need to know about it."""

    coords: OpCoordinates
    safety_level: str
    shows_secret: bool
    caller_address: bool


async def load_known_ops(
    session: AsyncSession, *, scope: Scope, tenant_id: UUID | None
) -> list[KnownOp]:
    """Every operation an entry of *scope* can match.

    A tenant's file matches the built-in operations and the tenant's own.
    The install's file matches every operation, of every tenant.
    """
    group = aliased(OperationGroup)
    stmt = select(
        EndpointDescriptor.impl_id,
        EndpointDescriptor.version,
        group.group_key,
        EndpointDescriptor.op_id,
        EndpointDescriptor.safety_level,
        EndpointDescriptor.parameter_schema,
        EndpointDescriptor.op_class,
    ).outerjoin(group, EndpointDescriptor.group_id == group.id)
    if scope == "tenant":
        visible: ColumnElement[bool] = EndpointDescriptor.tenant_id.is_(None)
        if tenant_id is not None:
            visible = or_(visible, EndpointDescriptor.tenant_id == tenant_id)
        stmt = stmt.where(visible)
    return [
        KnownOp(
            coords=OpCoordinates(f"{impl_id}-{version}", group_key, op_id),
            safety_level=str(safety_level),
            shows_secret=has_credential_read_floor(op_id, stored_op_class=stored_op_class),
            caller_address=has_caller_address(parameter_schema),
        )
        for impl_id, version, group_key, op_id, safety_level, parameter_schema, stored_op_class in (
            await session.execute(stmt)
        ).tuples()
    ]


def _taxonomy_mistakes(document: dict[str, Any], *, scope: Scope, taxonomy: Taxonomy) -> list[str]:
    raw = document.get("taxonomy") or {}
    if scope == "tenant":
        if raw.get("default") is None:
            return []
        return [
            "`taxonomy.default` belongs to the install's policy file; a tenant's file can "
            "only add categories."
        ]
    if taxonomy.default not in taxonomy.categories:
        known = ", ".join(taxonomy.categories)
        return [
            f"`taxonomy.default` `{taxonomy.default}` is not in the categories ({known}). "
            "Set `taxonomy.default` to one of them."
        ]
    return []


def _entry_value_mistakes(raw_entries: Sequence[dict[str, Any]], taxonomy: Taxonomy) -> list[str]:
    """An unknown risk level or category: one sentence each."""
    mistakes: list[str] = []
    known = ", ".join(taxonomy.categories)
    for index, raw in enumerate(raw_entries):
        risk = raw.get("risk")
        if risk is not None and risk not in RISK_LEVELS:
            mistakes.append(
                f"`classifications[{index}].risk` `{risk}` is not a risk level; use {_LEVELS_TEXT}."
            )
        category = raw.get("category")
        if category is not None and category not in taxonomy.categories:
            mistakes.append(
                f"`classifications[{index}].category` `{category}` is not in the "
                f"taxonomy ({known})."
            )
    return mistakes


def _decides(raw: Mapping[str, Any]) -> tuple[Any, bool]:
    """The risk level an entry sets, and whether it says "always wait"."""
    return raw.get("risk"), raw.get("always_wait") is True


def new_risk_or_wait_mistakes(
    document: Mapping[str, Any], stored: Mapping[str, Any] | None
) -> list[str]:
    """One sentence per entry of *document* that newly sets a risk level or "always wait".

    Such an entry decides nothing, so MEHO takes no new one
    (:data:`~meho_backplane.policy.store.NO_NEW_RISK_OR_WAIT`). An entry
    that *stored*, the stored document of the same scope, already holds
    with the same ``match`` and the same values stays: old data is kept.
    """
    old: dict[str, tuple[Any, bool]] = {}
    for raw in (stored or {}).get("classifications") or []:
        if isinstance(raw, Mapping):
            old[_match_key(raw)] = _decides(raw)
    mistakes: list[str] = []
    for index, raw in enumerate(document.get("classifications") or []):
        if not isinstance(raw, Mapping):
            continue
        risk, waits = _decides(raw)
        old_risk, old_waits = old.get(_match_key(raw), (None, False))
        if (risk is not None and risk != old_risk) or (waits and not old_waits):
            mistakes.append(f"`classifications[{index}]`: {NO_NEW_RISK_OR_WAIT}")
    return mistakes


def _match_key(raw: Mapping[str, Any]) -> str:
    match = raw.get("match")
    items = sorted(match.items()) if isinstance(match, Mapping) else []
    return repr(items)


def _floor_sentence(index: int, entry: ClassificationEntry, op: KnownOp) -> str | None:
    """Why *entry* may not apply to *op*, or ``None`` when it may."""
    op_id = op.coords.op_id
    loosens = entry.risk == "safe" or entry.always_wait is False
    if op.shows_secret and loosens:
        return (
            f"`classifications[{index}]` would make `{op_id}` safe or not waiting. "
            f"`{op_id}` shows a secret, so it stays at least caution and always waits."
        )
    if op.caller_address and loosens:
        return (
            f"`classifications[{index}]`: `{op_id}` connects to an address the caller "
            "gives, so it stays at least caution and always waits."
        )
    code_level = op.safety_level if op.safety_level in RISK_LEVELS else "safe"
    if entry.risk is not None and RISK_LEVELS.index(entry.risk) < RISK_LEVELS.index(code_level):
        return (
            f"`classifications[{index}]` would set `{op_id}` to {entry.risk}, below its "
            f"level in the code ({code_level}). A file can raise a risk level, not lower "
            "it. To lower it, open a pull request that changes the code."
        )
    return None


def _floor_mistakes(entries: Sequence[ClassificationEntry], ops: Sequence[KnownOp]) -> list[str]:
    mistakes: list[str] = []
    for index, entry in enumerate(entries):
        if entry.risk is None and entry.always_wait is not False:
            continue
        for op in ops:
            if not entry.matches(op.coords):
                continue
            sentence = _floor_sentence(index, entry, op)
            if sentence is not None and sentence not in mistakes:
                mistakes.append(sentence)
    return mistakes


def _lowest_level(op: KnownOp, classified_risk: str | None) -> int:
    """The index in :data:`RISK_LEVELS` of the lowest level *op* can wait at."""
    levels = [
        RISK_LEVELS.index(lvl) for lvl in (op.safety_level, classified_risk) if lvl in RISK_LEVELS
    ]
    return max(levels, default=0)


def _routing_floor_mistakes(
    raw_routes: Sequence[dict[str, Any]],
    ops: Sequence[KnownOp],
    entries: Sequence[ClassificationEntry],
    taxonomy: Taxonomy,
) -> list[str]:
    """A routing entry that sends an operation with a role floor to kinds that may not approve it.

    Only Admins may approve an operation with the ``tenant_admin`` role
    floor (for example ``targets.register``), at every risk level. Routing
    only narrows, so an entry without Admins would leave such a change with
    nobody to approve it. The check works like the run: for each risk level
    the operation can wait at, the first entry that fits that level wins,
    and only that entry is checked. An entry with ``risk`` fits only that
    level; an entry without ``risk`` fits every level.
    """
    mistakes: list[str] = []
    for op in ops:
        if role_floor_for(op.coords.op_id) is None:
            continue
        classified = classify(op.coords, entries, taxonomy)
        for level in RISK_LEVELS[_lowest_level(op, classified.risk) :]:
            winner = _first_route(raw_routes, op, classified.category, level)
            if winner is None:
                continue
            index, approvers = winner
            kinds = today_kinds(level, op.coords.op_id)
            if not approvers & set(kinds):
                sentence = (
                    f"`routing[{index}]` fits `{op.coords.op_id}` of connector "
                    f"`{op.coords.connector_id}`, but only {group_names(kinds)} may approve "
                    "it and the entry does not ask them. It would wait until it expires."
                )
                if sentence not in mistakes:
                    mistakes.append(sentence)
    return mistakes


def _first_route(
    raw_routes: Sequence[dict[str, Any]], op: KnownOp, category: str | None, level: str
) -> tuple[int, set[str]] | None:
    """The index and approvers of the first routing entry that fits *op* at *level*."""
    for index, raw in enumerate(raw_routes):
        match = raw.get("match") or {}
        if match.get("category") is not None and match["category"] != category:
            continue
        connector = match.get("connector")
        if connector is not None and not fnmatchcase(op.coords.connector_id, connector):
            continue
        if match.get("risk") is not None and match["risk"] != level:
            continue
        return index, {read_kind(str(kind)) for kind in raw.get("approvers") or []}
    return None


def _install_floor_mistakes(
    entries: Sequence[ClassificationEntry],
    install_entries: Sequence[ClassificationEntry],
    ops: Sequence[KnownOp],
) -> list[str]:
    """A tenant entry that undoes an install-wide wait or risk level: one sentence each part."""
    coords = [op.coords for op in ops]
    both = [*install_entries, *entries]
    mistakes: list[str] = []
    for index, entry in enumerate(entries):
        name = f"`classifications[{index}]`"
        mistakes.extend(install_floor_texts(name, entry, coords, both))
    return mistakes


def _capped(mistakes: list[str]) -> list[str]:
    if len(mistakes) <= MAX_MISTAKES:
        return mistakes
    left_out = len(mistakes) - MAX_MISTAKES
    return [*mistakes[:MAX_MISTAKES], f"And {left_out} more mistakes like these."]


def check_document(
    document: dict[str, Any],
    *,
    scope: Scope,
    install_document: dict[str, Any] | None,
    ops: Sequence[KnownOp],
    other_entries: Sequence[ClassificationEntry] = (),
) -> list[str]:
    """Return the mistakes of *document*, a valid file's stored form.

    *install_document* is the stored install policy (for a tenant's file:
    its taxonomy is the base, its "always wait" entries and risk levels
    cannot be set back, and its entries take part in the conflict check).
    *other_entries* are more entries that apply next to the file (the
    category and labels set on one operation).
    """
    taxonomy = (
        taxonomy_from_documents(document, None)
        if scope == "install"
        else taxonomy_from_documents(install_document, document)
    )
    raw_entries: list[dict[str, Any]] = list(document.get("classifications") or [])
    mistakes = _taxonomy_mistakes(document, scope=scope, taxonomy=taxonomy)
    mistakes.extend(_entry_value_mistakes(raw_entries, taxonomy))
    mistakes.extend(routing_mistakes(list(document.get("routing") or []), taxonomy))
    mistakes.extend(binding_mistakes(document, scope=scope, taxonomy=taxonomy))
    mistakes.extend(limits_mistakes(document, scope=scope))
    limits = {caller: agent_limit(install_document, caller) for caller in RULE_CALLERS}
    mistakes.extend(agent_rules_mistakes(document, scope=scope, limits=limits))
    mistakes.extend(
        approvals_mistakes(
            document,
            scope=scope,
            install_document=install_document,
            known_op_ids={op.coords.op_id for op in ops},
        )
    )
    if mistakes:
        return _capped(mistakes)
    entries = entries_from_document(document, scope=scope)
    base = entries_from_document(install_document, scope="install") if scope == "tenant" else []
    mistakes = _floor_mistakes(entries, ops)
    mistakes.extend(_install_floor_mistakes(entries, base, ops))
    if not mistakes:
        try:
            check_no_conflict(
                (op.coords for op in ops), [*base, *entries, *other_entries], taxonomy
            )
        except ClassificationConflictError as exc:
            mistakes.append(str(exc))
        if not mistakes:
            mistakes = _routing_floor_mistakes(
                list(document.get("routing") or []),
                ops,
                [*base, *entries, *other_entries],
                taxonomy,
            )
    return _capped(mistakes)
