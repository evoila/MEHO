# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``spaces.overview`` shows an assignment only while its target is in the caller's view.

The world of ``tests/test_spaces_drift.py``, with an MCP profile that keeps
Spaces and the ``fence`` connector, so a target of another product is
outside the view. The restricted caller asks through ``call_operation``;
the whole tenant asks with the view of a signed-in REST call. The rule is
the one ``spaces.drift`` uses (``tests/test_drift_report_follows_the_view_now.py``).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio

from meho_backplane.connectors.registry import deregister_connector_v2, register_connector_v2
from meho_backplane.connectors.spaces.common import SPACES_CONNECTOR_ID
from meho_backplane.connectors.spaces.overview import spaces_overview
from meho_backplane.connectors.spaces.registry import register_spaces_operations
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import (
    WHOLE_TENANT,
    NoTargetViewError,
    TargetView,
    bound_target_view,
)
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
    yield world
    deregister_connector_v2(product="fence", version="1.0", impl_id="fence")


async def _restricted(tenant_id: uuid.UUID) -> dict[str, Any]:
    caller = _operator(tenant_id).model_copy(
        update={"mcp_tool_profile": "spaces-fence", "web_session": False}
    )
    answer = await call_operation(
        caller, {"connector_id": SPACES_CONNECTOR_ID, "op_id": "spaces.overview", "params": {}}
    )
    assert answer["status"] == "ok", answer
    report: dict[str, Any] = answer["result"]
    return report


async def _whole_tenant(tenant_id: uuid.UUID) -> dict[str, Any]:
    with bound_target_view(WHOLE_TENANT):
        return await spaces_overview(_operator(tenant_id), None, {})


def _assigned_names(report: dict[str, Any]) -> set[str]:
    return {a["name"] for s in report["spaces"] for a in s["assignments"]}


async def _mixed_space(w: _World) -> dict[str, uuid.UUID]:
    """One space with a visible target, a hidden one, a machine of the hidden one and a fact."""
    seen = await _add_target(w.tenant_a, "fence-seen", product="fence")
    hidden = await _add_target(w.tenant_a, "secret-lab-hidden")
    await _assign(w.tenant_a, w.space_a, target_id=seen, name="fence-seen")
    await _assign(w.tenant_a, w.space_a, target_id=hidden, name="secret-lab-hidden")
    await _assign(
        w.tenant_a, w.space_a, kind="object", target_id=hidden, object_id="vm-1", name="vm-hidden"
    )
    await _assign(w.tenant_a, w.space_a, kind="fact", name="a plain fact")
    return {"seen": seen, "hidden": hidden}


async def test_the_restricted_caller_sees_no_target_outside_its_view(view: _World) -> None:
    ids = await _mixed_space(view)

    report = await _restricted(view.tenant_a)

    assert _assigned_names(report) == {"fence-seen", "a plain fact"}
    text = json.dumps(report)
    assert "secret-lab-hidden" not in text
    assert "vm-hidden" not in text
    assert str(ids["hidden"]) not in text


async def test_the_whole_tenant_still_sees_every_assignment(view: _World) -> None:
    await _mixed_space(view)

    report = await _whole_tenant(view.tenant_a)

    assert _assigned_names(report) == {
        "fence-seen",
        "secret-lab-hidden",
        "vm-hidden",
        "a plain fact",
    }


async def test_a_removed_target_is_hidden_from_a_restricted_caller_only(view: _World) -> None:
    """MEHO cannot tell the connector of a removed target, so a limited view leaves it out."""
    gone = await _add_target(view.tenant_a, "fence-gone", product="fence", deleted=True)
    await _assign(view.tenant_a, view.space_a, target_id=gone, name="fence-gone")

    restricted = await _restricted(view.tenant_a)
    whole = await _whole_tenant(view.tenant_a)

    assert "fence-gone" not in json.dumps(restricted)
    (entry,) = [a for s in whole["spaces"] for a in s["assignments"]]
    assert (entry["name"], entry["product"]) == ("fence-gone", None)


async def test_a_view_that_sees_nothing_shows_only_assignments_without_a_target(
    view: _World,
) -> None:
    await _mixed_space(view)

    with bound_target_view(TargetView("caller", sees_nothing=True)):
        report = await spaces_overview(_operator(view.tenant_a), None, {})

    assert _assigned_names(report) == {"a plain fact"}
    # The spaces themselves stay: they are not target rows.
    assert {s["name"] for s in report["spaces"]} == {"lab-a"}


async def test_without_a_bound_view_the_overview_reads_nothing(view: _World) -> None:
    await _mixed_space(view)

    with pytest.raises(NoTargetViewError):
        await spaces_overview(_operator(view.tenant_a), None, {})


async def test_a_second_tenant_with_the_same_profile_sees_only_its_own(view: _World) -> None:
    await _mixed_space(view)
    other = await _add_target(view.tenant_b, "fence-seen", product="fence")
    await _assign(view.tenant_b, view.space_b, target_id=other, name="fence-seen")

    report = await _restricted(view.tenant_b)

    assert [s["name"] for s in report["spaces"]] == ["lab-b"]
    (entry,) = report["spaces"][0]["assignments"]
    assert entry["target_id"] == str(other)
    assert "a plain fact" not in json.dumps(report)
