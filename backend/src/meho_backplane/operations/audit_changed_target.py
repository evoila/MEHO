# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The target that an operation with no target of its own changed.

Some operations of MEHO's own registries name the target they change by its
id in the params (for example ``targets.mark_high_risk``). The dispatcher
runs them with no target, so their audit rows would have an empty
``target_id``, and an audit query for the target would not find them.

Two places give such rows the id:

* **The run.** The handler calls :func:`name_changed_target` once it has
  the row. The audit writer
  (:func:`~meho_backplane.operations._audit.write_audit_row`) stores that
  id in ``target_id``. It comes before the target of the call: it is the
  row the handler changed.
* **The request.** The operation registers where its approval card names
  the target (:func:`register_card_target`). The audit rows of the
  approval request (the request, the decision, a refused run) then store
  that id (:func:`card_target_id`) when the request has no target of its
  own. A run that is refused because the target is not the one on the card
  gets an audit row of its own, so the history of the target shows it.

The id of a run is kept under an ``audit_`` key of the bound log context.
So it lasts for one dispatch, like every other value a handler binds for
its audit row, and the payload of the row holds it as
``changed_target_id``.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping
from typing import Any, Final

import structlog

__all__ = [
    "card_target_id",
    "changed_target_id",
    "name_changed_target",
    "register_card_target",
]

_KEY: Final[str] = "audit_changed_target_id"

#: op_id -> how to read the id of the changed target from the preview of its card.
_CARD_TARGETS: dict[str, Callable[[Mapping[str, Any]], Any]] = {}


def register_card_target(op_id: str, read: Callable[[Mapping[str, Any]], Any]) -> None:
    """Record that the approval card of *op_id* names the target the call changes.

    *read* gets the preview of the card and returns the id of the target.
    """
    _CARD_TARGETS[op_id] = read


def _as_uuid(raw: Any) -> uuid.UUID | None:
    if raw is None:
        return None
    try:
        return uuid.UUID(str(raw))
    except ValueError:
        return None


def card_target_id(op_id: str, proposed_effect: Any) -> uuid.UUID | None:
    """The target a waiting request of *op_id* changes, read from its approval card.

    ``None`` for an operation that registered no reader, and for a card
    that names no target.
    """
    read = _CARD_TARGETS.get(op_id)
    preview = proposed_effect.get("preview") if isinstance(proposed_effect, Mapping) else None
    if read is None or not isinstance(preview, Mapping):
        return None
    try:
        return _as_uuid(read(preview))
    except (AttributeError, KeyError, TypeError):
        return None


def name_changed_target(target_id: uuid.UUID) -> None:
    """Record *target_id* as the target that the running call changes."""
    structlog.contextvars.bind_contextvars(**{_KEY: str(target_id)})


def changed_target_id() -> uuid.UUID | None:
    """The target the running call named with :func:`name_changed_target`, or ``None``."""
    return _as_uuid(structlog.contextvars.get_contextvars().get(_KEY))
