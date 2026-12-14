# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step whose imported row breaks the connector's rules in code refuses the whole call.

A multi-step operation sends a step either through a child call
(``dispatch_child``, which runs the checks of a direct call) or through its
own code after the gate of a governed step (``run_governed_subop``). Both
read the step's stored row. When that row is imported and

* its version label matches none of the known labels of its connector, or
* it is stored with a weaker rule than a fresh import under the matched
  known label gives,

the multi-step call is refused before it starts, with the reason of the row:
nothing is sent and no approval request is made. A step whose row is under a
known label runs as before.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, EndpointDescriptor
from meho_backplane.operations import DispatchChild, dispatch, register_composite_operation
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.composite import run_governed_subop
from meho_backplane.operations.governed_subops import register_governed_subops
from tests._confirmed_facts import confirmed_facts

from .test_step_imported_and_off_is_refused import _approve_and_resume
from .test_step_operation_not_available_is_not_sent import (
    _approval_requests,
    _caller,
    _embedding,
    _env,
    _facts,
    stored,
)

__all__ = ["_env", "stored"]

#: Every step the operations of this file sent, in order.
_SENT: list[str] = []

_UNKNOWN = ("offstep-2.0", "GET:/things")
_WEAKER = ("offstep-1.5", "POST:/things/{id}/action")
_KNOWN = ("offstep-1.x", "GET:/listed")


async def _store_row(version: str, method: str, path: str, *, deletes: bool) -> None:
    """An imported row, switched on, stored at ``caution`` with no approval."""
    async with get_sessionmaker()() as session:
        session.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=None,
                product="offstep",
                version=version,
                impl_id="offstep",
                op_id=f"{method}:{path}",
                source_kind="ingested",
                method=method,
                path=path,
                handler_ref=None,
                summary="Made-up imported operation.",
                description="Made-up imported operation.",
                tags=[],
                parameter_schema={"type": "object"},
                response_schema=None,
                llm_instructions=None,
                safety_level="caution" if method != "GET" else "safe",
                requires_approval=False,
                is_enabled=True,
                deletes_at_import=deletes,
                embedding=[0.1] * 384,
                custom_description=None,
                custom_notes=None,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
                **confirmed_facts(method),
            )
        )
        await session.commit()


async def _governed(operator: Any, target: Any, step: tuple[str, str]) -> Any:
    connector_id, op_id = step

    async def _send() -> dict[str, Any]:
        _SENT.append(f"{connector_id} {op_id}")
        return {"done": True}

    sent = await run_governed_subop(
        operator=operator,
        connector_id=connector_id,
        op_id=op_id,
        safety_level="caution",
        requires_approval=False,
        target=target,
        params={"op": op_id},
        call=_send,
    )
    return sent.stopped if sent.stopped is not None else {"done": True}


async def unknown_governed(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the step under an unknown label with the operation's own code."""
    del params, dispatch_child
    return await _governed(operator, target, _UNKNOWN)


async def weaker_governed(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the weaker step with the operation's own code."""
    del params, dispatch_child
    return await _governed(operator, target, _WEAKER)


async def known_governed(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send the step under the known label with the operation's own code."""
    del params, dispatch_child
    return await _governed(operator, target, _KNOWN)


async def unknown_child(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Call the step under an unknown label as a child call."""
    del operator, target, params
    return await dispatch_child(connector_id=_UNKNOWN[0], op_id=_UNKNOWN[1], params={})


async def weaker_child(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Call the weaker step as a child call."""
    del operator, target, params
    return await dispatch_child(connector_id=_WEAKER[0], op_id=_WEAKER[1], params={"id": "x"})


_MULTIS = {
    "offstep.rules.unknown_governed": (unknown_governed, _UNKNOWN),
    "offstep.rules.weaker_governed": (weaker_governed, _WEAKER),
    "offstep.rules.unknown_child": (unknown_child, _UNKNOWN),
    "offstep.rules.weaker_child": (weaker_child, _WEAKER),
    "offstep.rules.known_governed": (known_governed, _KNOWN),
}


@pytest.fixture
async def multis(stored: None) -> None:
    """The class of ``offstep`` knows the label ``1.x``; three imported rows."""
    del stored
    _SENT.clear()
    await _store_row("2.0", "GET", "/things", deletes=False)
    # A delete that only the operationId names; the rule gives dangerous with approval.
    await _store_row("1.5", "POST", "/things/{id}/action", deletes=True)
    await _store_row("1.x", "GET", "/listed", deletes=False)
    for op_id, (handler, (connector_id, step)) in _MULTIS.items():
        await register_composite_operation(
            product="offstep",
            version="1.x",
            impl_id="offstep",
            op_id=op_id,
            handler=handler,
            summary="Made-up multi-step operation.",
            description="Made-up multi-step operation.",
            parameter_schema={"type": "object"},
            when_to_use=None,
            safety_level="safe",
            requires_approval=False,
            embedding_service=_embedding(),
            **_facts("read"),
        )
        register_governed_subops(
            composite_op_id=op_id, connector_id=connector_id, sub_op_ids=(step,)
        )


async def _call(op_id: str) -> Any:
    return await dispatch(
        operator=_caller("operator"),
        connector_id="offstep-1.x",
        op_id=op_id,
        target=None,
        params={},
    )


async def _denied_rows(op_id: str) -> int:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog).where(AuditLog.path == op_id))).scalars()
        return sum(1 for row in rows.all() if (row.payload or {}).get("result_status") == "denied")


@pytest.mark.parametrize(
    ("op_id", "code"),
    [
        ("offstep.rules.unknown_governed", "unknown_version_label"),
        ("offstep.rules.unknown_child", "unknown_version_label"),
        ("offstep.rules.weaker_governed", "stored_weaker_than_rule"),
        ("offstep.rules.weaker_child", "stored_weaker_than_rule"),
    ],
)
@pytest.mark.usefixtures("multis")
async def test_a_step_whose_imported_row_breaks_the_rules_refuses_the_call(
    op_id: str, code: str
) -> None:
    step = _MULTIS[op_id][1][1]

    result = await _call(op_id)

    assert result.status == "denied", result
    assert f"because its step {step!r} is not available: {code}: " in str(result.error)
    assert _SENT == []
    assert await _approval_requests() == 0
    assert await _denied_rows(op_id) == 1


@pytest.mark.usefixtures("multis")
async def test_a_step_whose_imported_row_is_under_a_known_label_runs_as_before() -> None:
    waiting = await _call("offstep.rules.known_governed")
    result = await _approve_and_resume(waiting)

    assert result.status == "ok", result
    assert [f"{_KNOWN[0]} {_KNOWN[1]}"] == _SENT


@pytest.mark.parametrize(
    ("op_id", "code"),
    [
        ("offstep.rules.unknown_governed", "unknown_version_label"),
        ("offstep.rules.weaker_child", "stored_weaker_than_rule"),
    ],
)
@pytest.mark.usefixtures("multis")
async def test_the_preview_of_the_multi_step_call_gives_the_same_refusal(
    op_id: str, code: str
) -> None:
    step = _MULTIS[op_id][1][1]

    envelope = await preview_dispatch(
        operator=_caller("operator"),
        connector_id="offstep-1.x",
        op_id=op_id,
        target=None,
        params={},
    )

    assert envelope["status"] == "error", envelope
    assert f"because its step {step!r} is not available: {code}: " in envelope["error"]
    assert _SENT == []
    assert await _approval_requests() == 0
