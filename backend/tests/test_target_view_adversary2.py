# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A hidden target named exactly answers like no target, at every entrance (adversary, round 2).

The world of ``tests/test_target_view_answers.py``. Round 1 named the hidden
target in ways that find nothing even with no view. These tests use the
forms that find a target when it is in view: its exact name, its exact
alias, the exact start of its name, and an alias that a visible and a
hidden target share. Each goes through one real entrance, also the hosted
agent's own tool function (``agent/toolset.py``), and the answer is compared
field by field with the one for a value no target has (for the shared
alias: with an alias only the visible target has).

The console resume and the re-run of an approved ``call_operation``
request whose target left the view answer like a deleted target.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock

import pytest
from pydantic_ai import RunContext
from sqlalchemy import select

from meho_backplane.agent.toolset import _make_meta_tool
from meho_backplane.agent.toolset_discovery import build_discovery_meta_tools
from meho_backplane.agent.toolset_operations import build_operation_meta_tools
from meho_backplane.auth.operator import Operator, PrincipalKind
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import register_typed_operation
from meho_backplane.operations._target_connector_limit import connector_id_of
from meho_backplane.operations.approval_queue import approve_request, resume_dispatch_after_approval
from meho_backplane.operations.approval_rerun import rerun_failed_request
from meho_backplane.operations.meta_tools import call_operation
from tests.test_target_view_adversary import _answer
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

_HIDDEN_NAMES = ("edge-hidden-one", "edge-hidden-two", "other-hidden", "pair-hidden")


async def _toolset(tool: str, target: str) -> Any:
    """The hosted agent's own tool function, with its connector list."""
    allowed = frozenset({connector_id_of(_FenceRest), TARGETS_REGISTRY_CONNECTOR_ID})
    specs = (*build_operation_meta_tools(), *build_discovery_meta_tools())
    spec = {meta.name: meta for meta in specs}[tool]
    wrapped = _make_meta_tool(spec, allowed_connectors=allowed)
    agent = _login(kind=PrincipalKind.AGENT)
    # The tool reads only ``deps`` of its context: a stand-in with the agent as deps.
    context = cast(RunContext[Operator], SimpleNamespace(deps=agent))
    run = cast(Callable[..., Awaitable[dict[str, Any]]], wrapped.function)
    return await run(context, **_args(target))


async def _at(entrance: str, target: str) -> Any:
    if entrance.startswith("toolset-"):
        return await _toolset(entrance.removeprefix("toolset-"), target)
    return await _answer(entrance, target)


_ENTRANCES = [
    "call_operation",
    "preview_operation",
    "mcp-call_operation",
    "mcp-preview_operation",
    "hosted-agent",
    "connector-list",
    "topology-refresh",
    "toolset-call_operation",
    "toolset-preview_operation",
]


def _no_hidden_name(answer: Any, value: str) -> None:
    shown = json.dumps(_cut(answer, value))
    for name in _HIDDEN_NAMES:
        assert name not in shown, shown


@pytest.mark.parametrize("entrance", _ENTRANCES)
@pytest.mark.parametrize(
    ("hidden", "none"),
    [
        ("edge-hidden-one", "edge-nothing-here"),
        ("hidden-alias", "unknown-alias"),
        ("edge-hid", "edge-zzz"),
    ],
    ids=["exact-name", "exact-alias", "exact-start"],
)
async def test_a_hidden_target_named_exactly_answers_like_no_target(
    entrance: str, hidden: str, none: str
) -> None:
    await _seed_targets()

    for_hidden = await _at(entrance, hidden)
    for_none = await _at(entrance, none)

    assert _cut(for_hidden, hidden) == _cut(for_none, none), (for_hidden, for_none)
    _no_hidden_name(for_hidden, hidden)


@pytest.mark.parametrize("entrance", _ENTRANCES)
async def test_an_alias_of_a_visible_and_a_hidden_target_answers_like_the_visible_ones_own(
    entrance: str,
) -> None:
    """``pair-alias``: a visible and a hidden target; ``pair-solo``: the visible one only."""
    await _seed("pair-seen", _INSIDE, "pair-alias", "pair-solo")
    await _seed("pair-hidden", _OUTSIDE, "pair-alias")

    shared = await _at(entrance, "pair-alias")
    solo = await _at(entrance, "pair-solo")

    assert _cut(shared, "pair-alias") == _cut(solo, "pair-solo"), (shared, solo)
    _no_hidden_name(shared, "pair-alias")


# --- An approved call_operation request whose target left the view ---

_OP = "fence.box.write"
_SENT: list[str] = []
_FAIL_NEXT: list[bool] = []


async def _handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del operator, params
    if _FAIL_NEXT:
        _FAIL_NEXT.clear()
        raise RuntimeError("the system failed")
    _SENT.append(str(getattr(target, "name", None)))
    return {"done": True}


async def _register() -> None:
    _SENT.clear()
    _FAIL_NEXT.clear()
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_typed_operation(
        product="fence",
        version="1.0",
        impl_id=_INSIDE,
        op_id=_OP,
        handler=_handler,
        summary="Write to a box.",
        description="Writes to one box.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=True,
        when_to_use=None,
        embedding_service=service,
        changes_rights=False,
    )


def _approver() -> Operator:
    return _login().model_copy(
        update={"sub": "p-approver", "web_session": True, "mcp_tool_profile": None}
    )


async def _approved(name: str, *, fail_first: bool) -> tuple[Any, Any]:
    """A session of the profile asks; another person approves; the first run may fail."""
    row = await _seed(name, _INSIDE)
    asker = _login(profile=_PROFILE)
    answer = await call_operation(
        asker,
        {"connector_id": f"{_INSIDE}-1.0", "op_id": _OP, "target": name, "params": {}},
    )
    assert answer["status"] == "awaiting_approval", answer
    request_id = uuid.UUID(str(answer["extras"]["approval_request_id"]))
    async with get_sessionmaker()() as s:
        await approve_request(s, request_id, operator=_approver())
        await s.commit()
    if fail_first:
        _FAIL_NEXT.append(True)
        await resume_dispatch_after_approval(
            operator=_approver(), request=await _request(request_id)
        )
        assert _SENT == []
    return row, request_id


async def _request(request_id: Any) -> ApprovalRequest:
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        return row


async def _change(row: Any, how: str) -> None:
    async with get_sessionmaker()() as s, s.begin():
        stored = await s.get(TargetORM, row.id)
        assert stored is not None
        if how == "left the view":
            stored.preferred_impl_id = _OUTSIDE
        else:
            stored.deleted_at = datetime.now(UTC)


def _cut_run(answer: Any, row: Any, request_id: Any) -> Any:
    shown = answer.model_dump(mode="json") if hasattr(answer, "model_dump") else answer
    if isinstance(shown, dict):
        shown = {k: v for k, v in shown.items() if k not in ("audit_id", "duration_ms")}
    text = json.dumps(shown, sort_keys=True, default=str)
    for value, label in ((request_id, "request"), (row.id, "target"), (row.name, "name")):
        text = text.replace(str(value), f"<{label}>")
    return json.loads(text)


@pytest.mark.parametrize("path", ["console", "rerun"])
async def test_an_approved_call_whose_target_left_the_view_answers_like_a_deleted_one(
    path: str,
) -> None:
    await _register()
    answers = {}
    for how in ("left the view", "deleted"):
        row, request_id = await _approved(f"run-{how.split()[0]}", fail_first=path == "rerun")
        await _change(row, how)
        if path == "console":
            answer: Any = await resume_dispatch_after_approval(
                operator=_approver(), request=await _request(request_id)
            )
        else:
            try:
                answer = await rerun_failed_request(
                    operator=_login(profile=_PROFILE), request_id=request_id, params={}
                )
            except Exception as error:  # the refusal of the re-run is its answer
                answer = {"refused": type(error).__name__, "text": str(error)}
        answers[how] = _cut_run(answer, row, request_id)
        assert row.host not in json.dumps(answers[how])
    assert _SENT == []
    assert answers["left the view"] == answers["deleted"], answers


@pytest.mark.parametrize("path", ["console", "rerun"])
async def test_an_approved_call_whose_target_stays_in_view_runs(path: str) -> None:
    """The control: no change, and the run sends the call once."""
    await _register()
    _row, request_id = await _approved("run-stays", fail_first=path == "rerun")
    if path == "console":
        await resume_dispatch_after_approval(
            operator=_approver(), request=await _request(request_id)
        )
    else:
        await rerun_failed_request(
            operator=_login(profile=_PROFILE), request_id=request_id, params={}
        )
    assert _SENT == ["run-stays"], _SENT


async def test_the_hidden_rows_stay_in_the_database() -> None:
    """The control of the world: the hidden targets exist, so a no-target answer hides them."""
    await _seed_targets()
    async with get_sessionmaker()() as s:
        names = set((await s.execute(select(TargetORM.name))).scalars().all())
    assert {"edge-hidden-one", "edge-hidden-two", "other-hidden"} <= names
