# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A target outside the view of the caller answers like a name no target has (adversary pass).

The same world as ``tests/test_target_view_answers.py``: one target inside
the profile's view (``edge-seen``) and three outside it. Each test names a
hidden target in ONE other way than the tests there (by its id, in upper
case, by the start of its name in upper case, by an alias in upper case, or
by a near-miss spelling), at one real entrance, and compares the whole
answer field by field with the answer for a value that no target has.

It also checks that the near-miss names hold no hidden target when many
hidden targets come first, and that the audit rows of such a call name no
hidden target.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import PrincipalKind
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.mcp.handlers import handle_tools_call
from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE, get_tool
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.mcp.tools.connector_admin import CONNECTOR_LIST_NAME
from meho_backplane.mcp.tools.topology_refresh import _refresh_handler
from meho_backplane.operations._target_connector_limit import connector_id_of, connector_limit
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from tests.test_target_view_answers import (
    _INSIDE,
    _OUTSIDE,
    _PROFILE,
    _args,
    _cut,
    _env,
    _FenceRest,
    _login,
    _seed,
    _seed_targets,
)

# The fixture this module takes from the module of the same world (autouse).
__all__ = ["_env"]

_HIDDEN_NAMES = ("edge-hidden-one", "edge-hidden-two", "other-hidden")


async def _hidden_id() -> str:
    async with get_sessionmaker()() as s:
        row = (
            await s.execute(select(TargetORM).where(TargetORM.name == "edge-hidden-one"))
        ).scalar_one()
        return str(row.id)


#: (how the hidden target is named, the value for it, the value that names no target)
_FORMS = [
    ("id", "<hidden-id>", str(uuid.UUID(int=7))),
    ("upper-name", "EDGE-HIDDEN-ONE", "EDGE-NOTHING-HERE"),
    ("upper-start", "EDGE-HID", "EDGE-ZZZ"),
    ("upper-alias", "HIDDEN-ALIAS", "UNKNOWN-ALIAS"),
    ("misspelled", "edge-hiden-one", "edge-nothin-here"),
]
_FORM_IDS = [form[0] for form in _FORMS]


async def _values(form: tuple[str, str, str]) -> tuple[str, str]:
    _, hidden, none = form
    if hidden == "<hidden-id>":
        hidden = await _hidden_id()
    return hidden, none


def _no_hidden_name(answer: Any, hidden: str) -> None:
    shown = json.dumps(_cut(answer, hidden)).lower()
    for name in _HIDDEN_NAMES:
        assert name not in shown, shown
    assert "hidden-alias" not in shown or hidden.lower() == "hidden-alias", shown


async def _mcp(caller: Any, tool: str, target: str) -> Any:
    try:
        response = await handle_tools_call(caller, {"name": tool, "arguments": _args(target)})
    except McpInvalidParamsError as refused:
        return {"message": str(refused), "data": refused.data}
    return json.loads(response["content"][0]["text"])


async def _answer(entrance: str, target: str) -> Any:
    """The answer of *entrance* for *target*."""
    profile_caller = _login(profile=_PROFILE)
    if entrance == "call_operation":
        return await call_operation(profile_caller, _args(target))
    if entrance == "preview_operation":
        return await preview_operation(profile_caller, _args(target))
    if entrance in ("mcp-call_operation", "mcp-preview_operation"):
        return await _mcp(profile_caller, entrance.removeprefix("mcp-"), target)
    if entrance == "hosted-agent":
        agent = _login(kind=PrincipalKind.AGENT)
        limit = frozenset({connector_id_of(_FenceRest), TARGETS_REGISTRY_CONNECTOR_ID})
        with connector_limit(limit):
            return await call_operation(agent, _args(target))
    if entrance == "connector-list":
        try:
            await handle_tools_call(
                profile_caller, {"name": CONNECTOR_LIST_NAME, "arguments": {"target": target}}
            )
        except McpInvalidParamsError as refused:
            return {"message": str(refused), "data": refused.data}
        return {"answered": True}
    # The topology refresh of an admin session under a hosted agent's connector list.
    registered = get_tool("meho_topology_refresh")
    assert registered is not None and registered[1] is _refresh_handler, registered
    admin = _login().model_copy(update={"scopes": frozenset({MCP_ADMIN_SCOPE})})
    with connector_limit(frozenset({connector_id_of(_FenceRest)})):
        try:
            await handle_tools_call(
                admin, {"name": "meho_topology_refresh", "arguments": {"target": target}}
            )
        except McpInvalidParamsError as refused:
            return {"message": str(refused)}
    return {"answered": True}


_ENTRANCES = [
    "call_operation",
    "preview_operation",
    "mcp-call_operation",
    "mcp-preview_operation",
    "hosted-agent",
    "connector-list",
    "topology-refresh",
]


@pytest.mark.parametrize("entrance", _ENTRANCES)
@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
async def test_a_hidden_target_named_another_way_answers_like_no_target(
    entrance: str, form: tuple[str, str, str]
) -> None:
    await _seed_targets()
    hidden, none = await _values(form)

    for_hidden = await _answer(entrance, hidden)
    for_none = await _answer(entrance, none)

    assert _cut(for_hidden, hidden) == _cut(for_none, none), (for_hidden, for_none)
    _no_hidden_name(for_hidden, hidden)


@pytest.mark.parametrize("entrance", ["call_operation", "mcp-call_operation", "hosted-agent"])
async def test_the_visible_target_is_still_found_at_each_entrance(entrance: str) -> None:
    """The control: the target inside the view is found by its name and by its alias.

    A call names a target by name or alias only; a value in the form of an id is a name too.
    """
    await _seed_targets()
    for value in ("edge-seen", "seen-alias"):
        answer = await _answer(entrance, value)
        code = (answer.get("extras") or {}).get("error_code")
        assert code not in ("no_target", "ambiguous_target"), (value, answer)


# --- The near-miss names: hidden rows first, many of them ---


async def test_the_near_miss_names_hold_only_visible_targets_when_hidden_ones_come_first() -> None:
    """Twelve hidden targets sort before six visible ones; the names are the first 5 visible."""
    for index in range(12):
        await _seed(f"nm-a{index:02d}", _OUTSIDE)
    for index in range(6):
        await _seed(f"nm-z{index:02d}", _INSIDE)

    answer = await call_operation(_login(profile=_PROFILE), _args("nm-"))

    names = [match["name"] for match in answer["extras"]["matches"]]
    assert all(name.startswith("nm-z") for name in names), names
    assert len(names) == 5, names


async def test_past_the_read_bound_the_near_miss_names_are_empty_not_hidden(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """More hidden candidates than the read bound: no visible name is reached, none is hidden."""
    for index in range(8):
        await _seed(f"nb-a{index:02d}", _OUTSIDE)
    await _seed("nb-z00", _INSIDE)
    caller = _login(profile=_PROFILE)
    monkeypatch.setattr("meho_backplane.targets.resolver._NEAR_MISS_PAGE_ROWS", 2)
    monkeypatch.setattr("meho_backplane.targets.resolver._NEAR_MISS_PAGES", 2)

    answer = await call_operation(caller, _args("nb-"))

    assert answer["extras"]["matches"] == [], answer


# --- The audit rows of a call on a hidden target ---


@pytest.mark.parametrize("entrance", ["call_operation", "preview_operation", "hosted-agent"])
async def test_the_audit_rows_of_a_call_on_a_hidden_target_name_no_hidden_target(
    entrance: str,
) -> None:
    await _seed_targets()
    async with get_sessionmaker()() as s:
        hidden_rows = (
            (await s.execute(select(TargetORM).where(TargetORM.name.in_(_HIDDEN_NAMES))))
            .scalars()
            .all()
        )
    secrets = [str(row.id) for row in hidden_rows] + [str(row.host) for row in hidden_rows]
    secrets += ["edge-hidden-two", "other-hidden"]

    await _answer(entrance, "edge-hidden-one")

    async with get_sessionmaker()() as s:
        rows = (await s.execute(select(AuditLog))).scalars().all()
    text = json.dumps(
        [{c.name: getattr(row, c.name) for c in AuditLog.__table__.columns} for row in rows],
        default=str,
    )
    for secret in secrets:
        assert secret not in text, secret
