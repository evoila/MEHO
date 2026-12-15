# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A restricted caller's drift report holds an assignment only while its target is in view now.

Adversary tests of the Spaces drift report (``connectors/spaces/drift.py``).
The world of ``tests/test_spaces_drift.py``, with a profile that keeps
Spaces and the ``fence`` connector, so a target of another product is
outside the view. Each test changes ONE thing about an assigned target and
asks for the report as the restricted caller, through ``call_operation``,
and as the whole tenant:

* a removed target that was hidden, and one that was in view;
* a live hidden target;
* a target that comes back: removed and restored, or out of the view and
  back in.

The restricted caller sees no name and no id of a target outside its view
now; the whole tenant sees every removed target, as before.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from sqlalchemy import update

from meho_backplane.connectors.registry import deregister_connector_v2, register_connector_v2
from meho_backplane.connectors.spaces.common import SPACES_CONNECTOR_ID
from meho_backplane.connectors.spaces.drift import spaces_drift
from meho_backplane.connectors.spaces.registry import register_spaces_operations
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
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


async def _restricted(w: _World) -> dict[str, Any]:
    caller = _operator(w.tenant_a).model_copy(
        update={"mcp_tool_profile": "spaces-fence", "web_session": False}
    )
    answer = await call_operation(
        caller, {"connector_id": SPACES_CONNECTOR_ID, "op_id": "spaces.drift", "params": {}}
    )
    assert answer["status"] == "ok", answer
    report: dict[str, Any] = answer["result"]
    return report


async def _whole_tenant(w: _World) -> dict[str, Any]:
    with bound_target_view(WHOLE_TENANT):
        return await spaces_drift(_operator(w.tenant_a), None, {})


async def _assigned(w: _World, name: str, product: str) -> uuid.UUID:
    target_id = await _add_target(w.tenant_a, name, product=product)
    await _assign(w.tenant_a, w.space_a, target_id=target_id, name=name)
    return target_id


async def _set(target_id: uuid.UUID, **values: Any) -> None:
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(update(Target).where(Target.id == target_id).values(**values))


def _names(report: dict[str, Any]) -> str:
    return json.dumps(report)


@pytest.mark.parametrize(
    ("product", "removed"),
    [("demo-product", True), ("fence", True), ("demo-product", False)],
    ids=["removed-hidden", "removed-visible", "live-hidden"],
)
async def test_the_restricted_report_holds_no_target_outside_its_view_now(
    view: _World, product: str, removed: bool
) -> None:
    target_id = await _assigned(view, "drift-probe-target", product)
    if removed:
        await _set(target_id, deleted_at=datetime.now(UTC))

    restricted = await _restricted(view)
    whole = await _whole_tenant(view)

    assert "drift-probe-target" not in _names(restricted), restricted
    assert str(target_id) not in _names(restricted), restricted
    if removed:
        # The whole tenant sees every removed target, as before.
        assert "drift-probe-target" in _names(whole["missing_targets"]), whole


async def test_a_visible_live_assigned_target_is_in_the_restricted_report_as_before(
    view: _World,
) -> None:
    """The control: a live target in view is kept; an unowned one is listed as before."""
    target_id = await _assigned(view, "drift-seen", "fence")
    await _add_target(view.tenant_a, "drift-unowned-seen", product="fence")

    restricted = await _restricted(view)

    assert [row["name"] for row in restricted["unassigned_targets"]] == ["drift-unowned-seen"]
    assert str(target_id) not in json.dumps(restricted["missing_targets"])


@pytest.mark.parametrize("how", ["removed-and-restored", "out-of-the-view-and-back"])
async def test_a_target_that_comes_back_is_seen_only_while_it_is_in_view(
    view: _World, how: str
) -> None:
    """Gone or hidden: no line; back in the view: its line is back, as for any target in view."""
    target_id = await _assigned(view, "drift-comes-back", "fence")
    before = await _restricted(view)
    if how == "removed-and-restored":
        await _set(target_id, deleted_at=datetime.now(UTC))
    else:
        await _set(target_id, product="demo-product")

    away = await _restricted(view)
    if how == "removed-and-restored":
        await _set(target_id, deleted_at=None)
    else:
        await _set(target_id, product="fence")
    back = await _restricted(view)

    assert "drift-comes-back" not in _names(away), away
    assert str(target_id) not in _names(away), away
    assert back == before, (back, before)
