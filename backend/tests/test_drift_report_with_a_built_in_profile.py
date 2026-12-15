# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A built-in profile limits no connector, so its drift report counts the removed targets.

Adversary tests of the Spaces drift report in the world of
``tests/test_drift_report_follows_the_view_now.py``. The ``operate`` and
``investigate`` profiles are built in and keep every connector. A session
with one of them gets the same missing targets, with the same count, as a
session with no profile; a profile with a connector list does not see a
removed target.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from meho_backplane.connectors.spaces.common import SPACES_CONNECTOR_ID
from meho_backplane.operations.meta_tools import call_operation
from tests.test_drift_report_follows_the_view_now import _assigned, _set, view
from tests.test_spaces_drift import _operator, _settings_env, _World, world

# The fixtures this module takes from the drift modules (the autouse one included).
__all__ = ["_settings_env", "view", "world"]


async def _report(w: _World, profile: str | None) -> dict[str, Any]:
    caller = _operator(w.tenant_a).model_copy(
        update={"mcp_tool_profile": profile, "web_session": False}
    )
    answer = await call_operation(
        caller, {"connector_id": SPACES_CONNECTOR_ID, "op_id": "spaces.drift", "params": {}}
    )
    assert answer["status"] == "ok", answer
    report: dict[str, Any] = answer["result"]
    return report


@pytest.mark.parametrize("profile", ["operate", "investigate"])
async def test_a_built_in_profile_counts_the_missing_targets_as_no_profile_does(
    view: _World, profile: str
) -> None:
    target_id = await _assigned(view, "drift-built-in-removed", "fence")
    await _set(target_id, deleted_at=datetime.now(UTC))

    built_in = await _report(view, profile)
    no_profile = await _report(view, None)
    limited = await _report(view, "spaces-fence")

    assert built_in["counts"]["missing_targets"] == no_profile["counts"]["missing_targets"] == 1
    assert built_in["missing_targets"] == no_profile["missing_targets"]
    assert limited["counts"]["missing_targets"] == 0
