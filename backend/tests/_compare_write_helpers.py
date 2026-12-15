# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A slow write of a policy compare result, for the tests that open an approval page.

A page that asks "may this person approve?" could
start a write of the compare result in the background. The shared test
setup drops that write (``_no_background_compare_write`` in
``tests/conftest.py``). :func:`slow_compare_write` replaces the write with
one that does not stop when its event loop closes. So a test that opens an
approval page with it ends at once when the write is dropped, and hangs
until its own time limit when the write starts.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from meho_backplane.policy import shadow, shadow_results

#: How long the slow write holds its event loop open. Longer than the time
#: limit of the tests that use it, and short enough that a hung loop thread
#: ends on its own.
HOLD_SECONDS = 60.0

#: The time limit of a test that opens an approval page with the slow write.
TEST_LIMIT_SECONDS = 20


def slow_compare_write(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Make the compare result write slow; return the outcome of each write that started."""
    started: list[str] = []

    async def _write(_operator: Any, *, outcome: str, **_: Any) -> None:
        started.append(outcome)
        loop = asyncio.get_running_loop()
        end = loop.time() + HOLD_SECONDS
        while (left := end - loop.time()) > 0:
            try:
                await asyncio.sleep(left)
            except asyncio.CancelledError:
                continue

    monkeypatch.setattr(shadow_results, "record", _write)
    return started


def approval_compares() -> float:
    """How many "may this person approve?" compares ran so far."""
    return float(shadow.POLICY_SHADOW_COMPARED_TOTAL.labels(kind="approval")._value.get())
