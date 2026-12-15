# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The check value of the parent of a step that waits for approval.

A step of a multi-step operation that waits for approval stores its parent
operation (``ApprovalRequest.resume_parent``): the parent's ``op_id`` and
``params``, and when they exist the saved ``state``, the
``after_main_effect`` mark, the saved ``steps`` and the ``request_sent``
mark. The run after the approval reads all of them. When MEHO stores the
request, it keeps one keyed check value over the whole parent in
``resume_parent_params_hash`` (:func:`parent_check_value`). Before the step
runs, the parent the run re-enters must give the same value
(:func:`parent_can_run`), so a change to any field of the parent, also a
field added or removed, stops the run.

The value is made from the parent in the form a JSON column gives it back
(:func:`_store_form`). PostgreSQL JSONB gives a whole-number float such as
``1e20`` back as an int, so an unchanged parent still matches after it
went through the database.

When the parent's inputs are kept only in the encrypted one-time store,
the row keeps ``op_id`` and ``request_sent`` only (:func:`row_parent`).
The check then also requires these row fields to be the ones of the parent
from the store.
"""

from __future__ import annotations

import hmac
import json
import math
from decimal import Decimal
from typing import Any, Final

from meho_backplane.operations._validate import compute_params_hash

__all__ = ["ROW_PARENT_KEYS", "parent_can_run", "parent_check_value", "row_parent"]

#: The fields of the parent that stay on the row when its inputs are kept
#: only in the encrypted one-time store.
ROW_PARENT_KEYS: Final[tuple[str, ...]] = ("op_id", "request_sent", "target")


def _whole_numbers_as_int(value: Any) -> Any:
    """*value* with each float that is a whole number written as an int.

    The int is made from the float's shortest decimal text, the way
    PostgreSQL reads the JSON number: ``1.5e300`` becomes 15 followed by
    299 zeros.
    """
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer():
            return int(Decimal(repr(value)))
        return value
    if isinstance(value, dict):
        return {key: _whole_numbers_as_int(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_whole_numbers_as_int(item) for item in value]
    return value


def _store_form(value: Any) -> Any:
    """*value* in the form a JSON column of the database gives it back."""
    return _whole_numbers_as_int(json.loads(json.dumps(value, default=str)))


def row_parent(resume_parent: dict[str, Any]) -> dict[str, Any]:
    """The part of *resume_parent* that stays on the row when the store keeps the rest."""
    return {key: resume_parent[key] for key in ROW_PARENT_KEYS if key in resume_parent}


def parent_check_value(resume_parent: dict[str, Any] | None) -> str | None:
    """The keyed check value of the whole parent of a step, or ``None`` for no step."""
    if resume_parent is None:
        return None
    return compute_params_hash(_store_form(resume_parent))


def parent_can_run(
    stored_value: str | None,
    resume_parent: dict[str, Any] | None,
    *,
    row: dict[str, Any] | None,
    from_store: bool,
) -> bool:
    """True when *resume_parent* is the parent stored with the step's request.

    *resume_parent* is the parent the run is about to re-enter: the one on
    the row, or the one read from the one-time store (*from_store*). Its
    check value must equal *stored_value*, which MEHO made when it stored
    the request. Only the keyed value counts. When the parent comes from the
    store, the parent on the row (*row*) must also be the part of it that
    the row keeps. No stored value, or no parent, never runs.
    """
    if resume_parent is None or not stored_value:
        return False
    if from_store and _store_form(row) != _store_form(row_parent(resume_parent)):
        return False
    expected = parent_check_value(resume_parent)
    return expected is not None and hmac.compare_digest(
        stored_value.encode("utf-8"), expected.encode("utf-8")
    )
