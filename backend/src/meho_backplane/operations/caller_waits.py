# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Whether a call of an operation waits for approval, before any call is made.

A list of operations (the operations of a group, a search hit, the exact
operation, the connector review) shows ``requires_approval`` next to the
risk level. The stored setting alone does not answer the question an agent
asks: a call made with a token (the command line, REST, MCP, an agent, a
service login) runs only ``safe`` operations at once (#3980). So a
``caution`` operation not set to wait still waits for such a call.

:func:`waits_for_caller` answers for the caller who reads the list, by the
default policy: an operation set to wait always waits; ``safe`` runs;
``caution`` runs at once only for a person in the web console; ``dangerous``
and ``destructive`` always wait. A level MEHO does not know waits.
:func:`token_call_waits` gives the same answer for any call made with a
token. Both read no database and no settings.

The answer of one call can still differ: an agent rule may let an agent run
``caution``, a standing grant may cover a service login, and a target or the
params may raise the level. ``preview_operation`` and ``meho policy
explain`` ask the policy gate itself and give the answer of one call.
"""

from __future__ import annotations

from typing import Any

from meho_backplane.auth.caller_kind import caller_kind
from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.operator import Operator

__all__ = ["token_call_waits", "waits_for_caller", "with_caller_waits"]


def _waits(safety_level: str, requires_approval: bool, *, person: bool) -> bool:
    if requires_approval:
        return True
    if safety_level == "safe":
        return False
    return not (person and safety_level == "caution")


def token_call_waits(safety_level: str, requires_approval: bool) -> bool:
    """True when a call made with a token waits for approval by the default policy."""
    return _waits(safety_level, requires_approval, person=False)


def waits_for_caller(operator: Operator, safety_level: str, requires_approval: bool) -> bool:
    """True when a call by *operator* waits for approval by the default policy.

    Only a person in the web console (caller kind ``person``) runs a
    ``caution`` operation at once; a hosted agent run never counts as one.
    """
    person = caller_kind(operator, resolve_actor_sub()) == "person"
    return _waits(safety_level, requires_approval, person=person)


def with_caller_waits(operator: Operator, item: dict[str, Any]) -> dict[str, Any]:
    """Return *item* with ``requires_approval`` set to the answer for *operator*.

    *item* holds ``safety_level`` and the stored ``requires_approval``.
    """
    waits = waits_for_caller(operator, item["safety_level"], bool(item["requires_approval"]))
    return {**item, "requires_approval": waits}
