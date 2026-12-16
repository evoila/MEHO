# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The Spaces drift report of a caller is the same with or without a hidden target (adversary pass).

The world of ``tests/test_spaces_drift.py``, with a profile that keeps
Spaces and the ``fence`` connector. A target of another product is outside
the view. Each test asks for the report through ``call_operation`` with
ONE hidden thing in the tenant: an unowned hidden target, or a hidden
target assigned to a space. Then the hidden thing is removed, the report
is asked again, and the two reports must be the same, counts included.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from sqlalchemy import delete

from meho_backplane.connectors.registry import deregister_connector_v2, register_connector_v2
from meho_backplane.connectors.spaces.common import SPACES_CONNECTOR_ID
from meho_backplane.connectors.spaces.registry import register_spaces_operations
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.settings import get_settings
from meho_backplane.spaces.models import ResourceAssignment
from tests.test_spaces_drift import (
    _add_target,
    _assign,
    _FenceConnector,
    _operator,
    _settings_env,
    _World,
    world,
)

# The fixtures this module takes from the drift module (the autouse one included).
__all__ = ["_settings_env", "world"]


@pytest_asyncio.fixture
async def view(world: _World, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[_World]:
    profiles = {
        "spaces-fence": {"tools": "operate", "connectors": ["spaces", "fence"], "read_only": True}
    }
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps(profiles))
    get_settings.cache_clear()
    register_connector_v2(product="fence", version="1.0", impl_id="fence", cls=_FenceConnector)
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_spaces_operations(embedding_service=service)
    await _add_target(world.tenant_a, "fence-seen", product="fence")
    seen_id = await _add_target(world.tenant_a, "fence-assigned", product="fence")
    await _assign(world.tenant_a, world.space_a, target_id=seen_id, name="fence-assigned")
    yield world
    deregister_connector_v2(product="fence", version="1.0", impl_id="fence")


async def _report(w: _World) -> dict[str, Any]:
    caller = _operator(w.tenant_a).model_copy(
        update={"mcp_tool_profile": "spaces-fence", "web_session": False}
    )
    answer = await call_operation(
        caller, {"connector_id": SPACES_CONNECTOR_ID, "op_id": "spaces.drift", "params": {}}
    )
    assert answer["status"] == "ok", answer
    result: dict[str, Any] = answer["result"]
    return result


async def _remove(target_id: Any, assignment_id: Any = None) -> None:
    async with get_sessionmaker()() as s, s.begin():
        if assignment_id is not None:
            await s.execute(
                delete(ResourceAssignment).where(ResourceAssignment.id == assignment_id)
            )
        await s.execute(delete(Target).where(Target.id == target_id))


@pytest.mark.parametrize("hidden", ["unowned", "assigned"])
async def test_the_drift_report_is_the_same_with_or_without_a_hidden_target(
    view: _World, hidden: str
) -> None:
    hidden_id = await _add_target(view.tenant_a, "demo-hidden")
    assignment_id = None
    if hidden == "assigned":
        assignment_id = await _assign(
            view.tenant_a, view.space_a, target_id=hidden_id, name="demo-hidden"
        )

    with_hidden = await _report(view)
    await _remove(hidden_id, assignment_id)
    without = await _report(view)

    assert with_hidden == without, (with_hidden, without)
    assert "demo-hidden" not in json.dumps(with_hidden)
    assert str(hidden_id) not in json.dumps(with_hidden)


async def test_the_drift_report_still_shows_the_visible_targets(view: _World) -> None:
    """The control: the visible unowned target is in the report and counted."""
    report = await _report(view)
    assert [row["name"] for row in report["unassigned_targets"]] == ["fence-seen"]
    assert report["counts"]["unassigned_targets"] == 1
