# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The rule table: the nine attributes of an operation give its lowest risk level.

:func:`lowest_level` is pure. It reads only the facts it gets: no database,
no setting, no switch, no op id, no name and no HTTP verb. Every rule that
fits counts, and the highest level wins. On a tie, the first rule in table
order names the result.

:func:`facts_of` reads the nine attributes of a stored operation from its
declared sources only. For a typed or multi-step operation these are the
nine stored columns, and an empty column stays "not declared". It never
guesses from an op id, a name, a pattern or a verb. A fact that is not
declared makes the level ``destructive``: the strictest case. A parameter
marked as an address (``x-meho-caller-address``) makes "address from the
caller" yes when the column says no. An empty column stays "not declared",
also with the mark; the mark still makes every call wait for a person
(:mod:`meho_backplane.operations.caller_address`).

An imported operation (``source_kind="ingested"``) keeps its sources: the
credential kind comes from its op class, "address from the caller" from its
parameter schema, and an empty "changes rights" counts as no.

Registration compares the level of every operation with :func:`lowest_level`
(:mod:`meho_backplane.operations.level_fit`). The policy gate does not call
it (docs/codebase/policy-classification.md, "The rule table").
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, NamedTuple, cast

from meho_backplane.broadcast.events import resolve_op_class
from meho_backplane.op_classes import CREDENTIAL_OP_CLASSES
from meho_backplane.operations.caller_address import has_caller_address
from meho_backplane.operations.credential_read import has_credential_read_floor

# Types only: the ingest package imports much of MEHO, and registration imports this module.
if TYPE_CHECKING:
    from meho_backplane.db.models import EndpointDescriptor
    from meho_backplane.operations.ingest.schemas import SafetyLevel

__all__ = [
    "RULES",
    "Decision",
    "OperationFacts",
    "Rule",
    "class_credential",
    "facts_of",
    "leaves_out_a_fact",
    "lowest_level",
]

Effect = Literal["read", "change"]
Credential = Literal["none", "read", "mint", "write", "use"]

#: The credential kinds that count for the ``credential`` rule.
_CREDENTIAL_KINDS: Final[frozenset[str]] = frozenset({"read", "mint", "write", "use"})

#: The values of the stored ``credential`` column.
_DECLARABLE_CREDENTIALS: Final[frozenset[str]] = frozenset({"none", *_CREDENTIAL_KINDS})

#: Lowest first.
LEVELS: Final[tuple[SafetyLevel, ...]] = ("safe", "caution", "dangerous", "destructive")


@dataclass(frozen=True)
class OperationFacts:
    """The nine attributes of one operation. ``None`` means "not declared".

    ``credential`` is ``"none"`` for an operation that handles no credential.
    """

    effect: Effect | None
    credential: Credential | None
    changes_rights: bool | None
    caller_address: bool | None
    cannot_be_undone: bool | None
    runs_caller_code: bool | None
    turns_off_safeguard: bool | None
    interrupts_service: bool | None
    deletes: bool | None


class Decision(NamedTuple):
    """The lowest allowed risk level, and the name of the rule that decided it."""

    level: SafetyLevel
    rule: str


@dataclass(frozen=True)
class Rule:
    name: str
    level: SafetyLevel
    fits: Callable[[OperationFacts], bool]


#: The table, in order. A fact that is not declared counts as the strictest
#: case: its ``_not_declared`` rule gives ``destructive``.
RULES: Final[tuple[Rule, ...]] = (
    Rule("read", "safe", lambda f: f.effect == "read"),
    Rule("change", "caution", lambda f: f.effect == "change"),
    Rule("credential", "dangerous", lambda f: f.credential in _CREDENTIAL_KINDS),
    Rule("changes_rights", "dangerous", lambda f: f.changes_rights is True),
    Rule("caller_address", "dangerous", lambda f: f.caller_address is True),
    Rule("runs_caller_code", "dangerous", lambda f: f.runs_caller_code is True),
    Rule("turns_off_safeguard", "dangerous", lambda f: f.turns_off_safeguard is True),
    Rule("interrupts_service", "dangerous", lambda f: f.interrupts_service is True),
    Rule("deletes", "dangerous", lambda f: f.deletes is True),
    Rule("cannot_be_undone", "destructive", lambda f: f.cannot_be_undone is True),
    Rule("effect_not_declared", "destructive", lambda f: f.effect is None),
    Rule("credential_not_declared", "destructive", lambda f: f.credential is None),
    Rule("changes_rights_not_declared", "destructive", lambda f: f.changes_rights is None),
    Rule("caller_address_not_declared", "destructive", lambda f: f.caller_address is None),
    Rule("runs_caller_code_not_declared", "destructive", lambda f: f.runs_caller_code is None),
    Rule(
        "turns_off_safeguard_not_declared", "destructive", lambda f: f.turns_off_safeguard is None
    ),
    Rule("interrupts_service_not_declared", "destructive", lambda f: f.interrupts_service is None),
    Rule("deletes_not_declared", "destructive", lambda f: f.deletes is None),
    Rule("cannot_be_undone_not_declared", "destructive", lambda f: f.cannot_be_undone is None),
)


def lowest_level(facts: OperationFacts) -> Decision:
    """Return the lowest allowed risk level for *facts*, with the rule that decided it."""
    fitting = [rule for rule in RULES if rule.fits(facts)]
    # max() keeps the first of equal items, so a tie names the first rule in table order.
    winner = max(fitting, key=lambda rule: LEVELS.index(rule.level))
    return Decision(winner.level, winner.name)


def _effect(descriptor: EndpointDescriptor) -> Effect | None:
    effect = descriptor.effect
    if effect is not None and effect not in ("read", "change"):
        raise ValueError(f"{descriptor.op_id}: unknown effect {effect!r}")
    return cast("Effect | None", effect)


def class_credential(descriptor: EndpointDescriptor) -> Credential:
    """``read``, ``mint``, ``write`` or ``use`` for a credential class, else ``none``.

    A ``credential_read`` op counts only when its answer can hold a secret
    value, also when a call must ask to see the values.
    """
    op_class = resolve_op_class(descriptor.op_id, descriptor.op_class)
    if op_class not in CREDENTIAL_OP_CLASSES:
        return "none"
    if op_class == "credential_read" and not has_credential_read_floor(
        descriptor.op_id, reveal_secret=True, stored_op_class=descriptor.op_class
    ):
        return "none"
    return cast("Credential", op_class.removeprefix("credential_"))


def _credential(descriptor: EndpointDescriptor) -> Credential | None:
    credential = descriptor.credential
    if credential is not None and credential not in _DECLARABLE_CREDENTIALS:
        raise ValueError(f"{descriptor.op_id}: unknown credential {credential!r}")
    return cast("Credential | None", credential)


def _caller_address(descriptor: EndpointDescriptor) -> bool | None:
    declared = descriptor.caller_address
    if declared is None:
        return None
    return declared or has_caller_address(descriptor.parameter_schema)


def facts_of(descriptor: EndpointDescriptor) -> OperationFacts:
    """Return the nine attributes that *descriptor* declares."""
    imported = descriptor.source_kind == "ingested"
    return OperationFacts(
        effect=_effect(descriptor),
        credential=class_credential(descriptor) if imported else _credential(descriptor),
        changes_rights=bool(descriptor.changes_rights) if imported else descriptor.changes_rights,
        caller_address=(
            has_caller_address(descriptor.parameter_schema)
            if imported
            else _caller_address(descriptor)
        ),
        cannot_be_undone=descriptor.cannot_be_undone,
        runs_caller_code=descriptor.runs_caller_code,
        turns_off_safeguard=descriptor.turns_off_safeguard,
        interrupts_service=descriptor.interrupts_service,
        deletes=descriptor.deletes,
    )


def leaves_out_a_fact(descriptor: EndpointDescriptor) -> bool:
    """True for a typed or multi-step operation that leaves out one of the nine facts.

    An imported operation is never such a row: its sources fill every fact
    that a person has not confirmed, and the level code reads them.
    """
    if descriptor.source_kind == "ingested":
        return False
    facts = facts_of(descriptor)
    return any(getattr(facts, name) is None for name in facts.__dataclass_fields__)
