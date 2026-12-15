# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""How each reader sees the plan of a policy import.

The stored card and the stored revision stay as they were planned. Each
reader gets a copy: :func:`policy_card_as_read` for an approval card
(:func:`~meho_backplane.operations.platform_admin_card.register_card_view`),
:func:`diff_as_read` for the ``diff`` of an entry of the policy history,
and :func:`with_short_lists` for the card that ``preview_operation`` gives.

* No reader gets ``planned_with_install_limits``. Only the run reads it,
  from the stored card.
* A reader that gets the short form (every MCP answer, and a caller that
  is not a person over REST) gets, for each role of ``runs_at_once``, the
  count, the first :data:`SHORT_LIST_ITEMS` items, and "N more" when there
  are more. A person over REST and in the web console gets the whole list.
  Both forms keep the sentence next to the list (``runs_at_once_note``).

An approval card is not an operation result, so it has no result link.
"""

from __future__ import annotations

from typing import Any, Final

__all__ = [
    "PLANNED_WITH_INSTALL_KEY",
    "SHORT_LIST_ITEMS",
    "diff_as_read",
    "policy_card_as_read",
    "with_short_lists",
]

#: The key of a tenant import's stored card that records
#: the hash of the install's limits and classifications at the plan. The run
#: compares it with the install's stored policy; no view shows it.
PLANNED_WITH_INSTALL_KEY: Final[str] = "planned_with_install_limits"

#: How many items of each role's list a reader of the short form gets.
SHORT_LIST_ITEMS: Final[int] = 50


def _short(items: Any) -> Any:
    if not isinstance(items, list):
        return items
    short: dict[str, Any] = {"count": len(items), "items": items[:SHORT_LIST_ITEMS]}
    if len(items) > SHORT_LIST_ITEMS:
        short["more"] = f"{len(items) - SHORT_LIST_ITEMS} more"
    return short


def _diff_short(diff: dict[str, Any]) -> dict[str, Any]:
    updated: dict[str, Any] = {}
    for key in ("runs_at_once", "service_agent_runs_at_once"):
        lists = diff.get(key)
        if isinstance(lists, dict):
            updated[key] = {role: _short(items) for role, items in lists.items()}
    if not updated:
        return diff
    return {**diff, **updated}


def diff_as_read(diff: Any, *, whole: bool) -> Any:
    """The ``diff`` of a stored plan as the reader gets it; *whole* gives each role's whole list."""
    if not isinstance(diff, dict):
        return diff
    return diff if whole else _diff_short(diff)


def with_short_lists(card: dict[str, Any]) -> dict[str, Any]:
    """*card* with each role's list of ``runs_at_once`` in the short form."""
    diff = card.get("diff")
    if not isinstance(diff, dict):
        return card
    short = _diff_short(diff)
    return card if short is diff else {**card, "diff": short}


def _without_install_record(card: dict[str, Any]) -> dict[str, Any]:
    if PLANNED_WITH_INSTALL_KEY not in card:
        return card
    return {key: value for key, value in card.items() if key != PLANNED_WITH_INSTALL_KEY}


def policy_card_as_read(effect: dict[str, Any], whole: bool) -> dict[str, Any]:
    """The stored ``proposed_effect`` of a policy import as the reader gets it.

    *whole* is true for a person over REST and in the web console, who gets
    each role's whole list.
    """
    card = effect.get("preview")
    if not isinstance(card, dict):
        return effect
    shown = _without_install_record(card)
    if not whole:
        shown = with_short_lists(shown)
    return effect if shown is card else {**effect, "preview": shown}
