# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The probe and the approved run of a probe never tell about a hidden target (adversary pass).

The same world as ``tests/test_targets_probe_caller_view.py``: a session of
a profile that keeps the target registry and one fence connector. Each test
names a hidden target in ONE other way, or changes ONE thing while the probe
waits, and compares the answer field by field with the answer for a name
that no target has, or for a deleted target.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed
from meho_backplane.auth.operator import PrincipalKind
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.connectors.targets.probe import TARGETS_PROBE_OP_ID
from meho_backplane.operations import dispatch
from meho_backplane.operations._target_connector_limit import connector_limit
from tests._targets_helpers import _insert_target
from tests.test_targets_probe_caller_view import (
    _OUTSIDE,
    _PROBED,
    _REGISTRY_ONLY,
    _TENANT_ID,
    _WHILE_PROBING,
    _args,
    _asker,
    _cut,
    _env,
    _error_text,
    _login,
    _registered_op,
    _seed,
    _set,
    _stored_result,
    _wait,
)

# The fixtures this module takes from the module of the same world (autouse ones).
__all__ = ["_env", "_registered_op"]


async def _probe(name: str, *, agent: bool = False) -> Any:
    caller = _login("agent:prober", PrincipalKind.AGENT) if agent else _asker()

    async def run() -> Any:
        return await dispatch(
            operator=caller,
            connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
            op_id=TARGETS_PROBE_OP_ID,
            target=None,
            params={"name": name},
            _approved=True,
        )

    if agent:
        with connector_limit(_REGISTRY_ONLY):
            return await run()
    return await run()


async def _hidden_with_aliases() -> Any:
    row = await _insert_target(
        tenant_id=_TENANT_ID,
        name="probe-hidden",
        product="fence",
        host="probe-hidden.example.test",
        aliases=["hidden-alias", "shared-alias"],
        preferred_impl_id=_OUTSIDE,
    )
    await _insert_target(
        tenant_id=_TENANT_ID,
        name="probe-hidden-two",
        product="fence",
        host="probe-hidden-two.example.test",
        aliases=["shared-alias"],
        preferred_impl_id=_OUTSIDE,
    )
    return row


_FORMS = pytest.mark.parametrize(
    ("hidden", "none"),
    [
        ("PROBE-HIDDEN", "PROBE-NOTHING"),
        ("probe-hid", "probe-zzz"),
        ("hidden-alias", "unknown-alias"),
        ("shared-alias", "nobody-alias"),
        ("HIDDEN-ALIAS", "UNKNOWN-ALIAS"),
        ("probe-hiden", "probe-nothin"),
    ],
    ids=["upper-name", "start", "alias", "shared-alias", "upper-alias", "misspelled"],
)


@pytest.mark.parametrize("agent", [False, True], ids=["profile", "hosted-agent"])
@_FORMS
async def test_a_probe_of_a_hidden_target_named_another_way_answers_like_no_target(
    hidden: str, none: str, agent: bool
) -> None:
    row = await _hidden_with_aliases()

    for_hidden = await _probe(hidden, agent=agent)
    for_none = await _probe(none, agent=agent)

    assert _cut(for_hidden, value=hidden) == _cut(for_none, value=none)
    shown = json.dumps(_cut(for_hidden, value=hidden))
    assert "probe-hidden" not in shown and str(row.id) not in shown, shown
    assert _PROBED == []
    assert await _stored_result(row.id) is None


async def test_a_target_that_leaves_the_view_and_moves_host_during_the_probe_says_no_target() -> (
    None
):
    """Both change at once: the answer is the one of a name with no target, not 'probe again'."""
    row = await _seed("probe-both")
    twin = await _seed("probe-both-twin")

    async def leave_and_move() -> None:
        await _set(row.id, "preferred_impl_id", _OUTSIDE)
        await _set(row.id, "host", "moved-away.example.test")

    _WHILE_PROBING.append(leave_and_move)
    hidden = await _probe(row.name)
    _WHILE_PROBING.clear()
    asked_again = await _probe(row.name)

    assert hidden.status == "error", hidden
    assert "Probe the target again" not in _error_text(hidden)
    assert _cut(hidden, value=row.name) == _cut(asked_again, value=row.name)
    assert twin.name in str(hidden.extras["matches"])
    shown = json.dumps(hidden.model_dump(mode="json"))
    assert "moved-away" not in shown and row.host not in shown
    assert await _stored_result(row.id) is None


@pytest.mark.parametrize("field", ["host", "port"])
async def test_the_probe_again_answer_names_no_new_setting(field: str) -> None:
    """A setting changes during the probe: the answer names neither the old nor the new value."""
    row = await _seed("probe-moves")
    value: Any = "secret-new-host.example.test" if field == "host" else 61999

    async def move() -> None:
        await _set(row.id, field, value)

    _WHILE_PROBING.append(move)
    ran = await _probe(row.name)
    _WHILE_PROBING.clear()

    assert "Probe the target again" in _error_text(ran)
    shown = json.dumps(ran.model_dump(mode="json"))
    assert str(value) not in shown, shown
    assert await _stored_result(row.id) is None


async def test_the_agents_wait_on_an_approved_probe_answers_a_hidden_target_like_a_gone_one() -> (
    None
):
    """The agent asked; the target changes while the request waits; the agent's own wait runs it."""
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations.approval_queue import approve_request

    answers = {}
    for kind in ("outside the profile", "deleted"):
        row = await _seed(f"wait-{kind.split()[0]}")
        agent = _login(
            "agent:prober", PrincipalKind.AGENT, mcp_tool_profile="registry-and-fence-rest"
        )
        request_id = await _wait(agent, row.name)
        if kind == "outside the profile":
            await _set(row.id, "preferred_impl_id", _OUTSIDE)
        else:
            await _set(row.id, "deleted_at", datetime.now(UTC))
        async with get_sessionmaker()() as session:
            await approve_request(
                session, request_id, operator=_login("p-approver", web_session=True)
            )
            await session.commit()
        answer = await _resume_approved_or_already_resumed(
            operator=agent,
            call_arguments=_args(row.name),
            awaiting_envelope={"op_id": TARGETS_PROBE_OP_ID, "extras": {}},
            approval_request_id=request_id,
        )
        for key in ("audit_id", "duration_ms"):
            answer.pop(key, None)
        text = json.dumps(answer, sort_keys=True, default=str)
        for value, label in ((request_id, "request"), (row.id, "target"), (row.name, "name")):
            text = text.replace(str(value), f"<{label}>")
        answers[kind] = json.loads(text)
        assert row.host not in text
        assert await _stored_result(row.id) is None

    assert _PROBED == []
    assert answers["outside the profile"] == answers["deleted"], answers
