# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Keep a list answer under a wire size limit by leaving out its last rows.

Some MCP answers are a list of rows whose size MEHO does not control: the
hits of ``meho://retrieve/{query}``, the sensors of ``meho_sensor_list``,
the rows of ``meho_sensor_results``. :func:`keep_first_rows_that_fit`
finds how many leading rows fit. The caller builds the answer for that
count, so the answer can say what was left out and how to read it.

The size is measured the way the answer is sent
(:func:`~meho_backplane.operations.delivery_budget.measure_delivered_wire_bytes`).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from meho_backplane.operations.delivery_budget import measure_delivered_wire_bytes

__all__ = ["keep_first_rows_that_fit"]


def keep_first_rows_that_fit(
    build: Callable[[int], dict[str, Any]],
    total: int,
    max_bytes: int,
    *,
    structured: bool = False,
) -> tuple[dict[str, Any], int]:
    """Return the answer with the most leading rows under *max_bytes*, and that count.

    ``build(kept)`` gives the answer with the first *kept* of *total* rows.
    More rows never make the answer smaller, so a binary search finds the
    count with a few size checks, not one per row. When not even the answer
    with no rows fits, the answer with no rows comes back with ``0``; the
    caller decides what to say then.
    """

    def fits(kept: int) -> bool:
        return measure_delivered_wire_bytes(build(kept), structured=structured) <= max_bytes

    if fits(total):
        return build(total), total
    low, high = 0, total - 1
    while low < high:
        middle = (low + high + 1) // 2
        if fits(middle):
            low = middle
        else:
            high = middle - 1
    return build(low), low
