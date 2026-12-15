# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""One cell for each other caller of the policy gate (release 0.50).

A direct call and a preview ask the gate through the routes
(``test_policy_switch_cells_routes.py``). Five more places ask it. Each has a
cell here, with made-up operations that declare all their facts, and each
cell checks the rule the gate kept:

* the step pre-check of a preview (``operations/_preview_steps.py``);
* the step gate of a multi-step operation (``operations/composite.py``);
* the write on a second target (``operations/secondary_target_policy.py``);
* a command for a satellite runner (``operations/gateway_commands.py``);
* a read over several Azure subscriptions (``connectors/azure/_subscription_set.py``).

``tests/cross/test_policy_level_callers.py`` names the cell of every caller
and fails when a caller has none.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.azure._subscription_set import _permission_check
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    PermissionVerdict,
    Target,
)
from meho_backplane.operations._lookup import lookup_descriptor
from meho_backplane.operations._preview_steps import _step_verdict
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.gateway_commands import MintRefusalCode, mint_gateway_command
from meho_backplane.operations.secondary_target_policy import (
    SecondaryTargetWrite,
    secondary_target_refusal,
)
from meho_backplane.operations.write_steps import WriteStep
from meho_backplane.policy.stamp import take_rule
from tests._hard_to_undo_helpers import TENANT, add_connector, finish, seed_target, start
from tests.test_policy_switch_cells import (
    _CONNECTOR,
    _FACTS,
    _PRODUCT,
    _caller,
    _op_id,
    _register,
)


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    add_connector(_PRODUCT["product"], _PRODUCT["version"], _PRODUCT["impl_id"])
    yield
    finish()


@pytest.fixture
async def target() -> AsyncIterator[Target]:
    """The made-up operations, one for each level, and a target that is not high risk."""
    for level, facts in _FACTS.items():
        await _register(_op_id(level), level, **facts)
    target_id = await seed_target("cell-box-01", product="cellbox", version="1.x")
    async with get_sessionmaker()() as session:
        found = await session.get(Target, target_id)
        session.expunge_all()
    assert found is not None
    yield found


def _kept() -> str | None:
    stamp = take_rule()
    return None if stamp is None else stamp.label()


def _service() -> Operator:
    return _caller("service_agent", "Operator")


async def _row(op_id: str) -> EndpointDescriptor:
    descriptor = await lookup_descriptor(tenant_id=TENANT, **_PRODUCT, op_id=op_id)
    assert descriptor is not None
    return descriptor


@pytest.mark.asyncio
async def test_the_step_pre_check_cell(target: Target) -> None:
    """The preview asks the gate for each write step: the step waits for a service login."""
    verdict, reason = await _step_verdict(
        operator=_service(),
        step=WriteStep(_CONNECTOR, _op_id("caution")),
        target=target,
    )
    assert verdict is PermissionVerdict.NEEDS_APPROVAL, reason
    assert _kept() == "model:waits_for_person"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("level", "refused", "rule"),
    [("safe", False, "model:safe_runs"), ("dangerous", True, "model:waits_for_person")],
)
async def test_the_second_target_cell(target: Target, level: str, refused: bool, rule: str) -> None:
    """A write on a second target: a ``safe`` one is allowed, a ``dangerous`` one needs approval."""
    write = SecondaryTargetWrite(
        connector_id=_CONNECTOR, op_ids=(_op_id(level),), target_label="box target"
    )
    refusal = await secondary_target_refusal(_service(), write, target)
    assert (refusal is not None) is refused, refusal
    if refused:
        assert refusal is not None and "needs approval" in refusal
    assert _kept() == rule


@pytest.mark.asyncio
async def test_the_gateway_command_cell(target: Target) -> None:
    """A command for a runner asks the gate: a ``safe`` read passes it and keeps its rule."""
    async with get_sessionmaker()() as session:
        result = await mint_gateway_command(
            session,
            operator=_service(),
            connector_id=_CONNECTOR,
            op_id=_op_id("safe"),
            target=None,
            params={},
            runner_id="runner-cells",
        )
        await session.commit()
    assert result.refusal_code not in (
        MintRefusalCode.NEEDS_APPROVAL,
        MintRefusalCode.POLICY_DENIED,
    ), result
    assert _kept() == "model:safe_runs"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("level", "allowed", "rule"),
    [("safe", True, "model:safe_runs"), ("caution", False, "model:waits_for_person")],
)
async def test_the_azure_subscription_set_cell(
    target: Target, level: str, allowed: bool, rule: str
) -> None:
    """A read over several subscriptions asks the gate for each other target."""
    op_id = _op_id(level)
    answer = await _permission_check(_service(), await _row(op_id), target, _CONNECTOR, op_id)
    assert (answer is None) is allowed, answer
    assert _kept() == rule


@pytest.mark.asyncio
async def test_the_step_gate_cell(target: Target) -> None:
    """A step of a multi-step operation asks the gate: a ``caution`` step waits.

    The audit row of the step's request names the rule and the kind of caller.
    """
    op_id = _op_id("caution")
    result = await enforce_subop_policy(
        operator=_service(),
        connector_id=_CONNECTOR,
        op_id=op_id,
        safety_level="caution",
        requires_approval=False,
        target=target,
        params={},
    )
    assert result is not None and result.status == "awaiting_approval", result
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog))).all()
    (row,) = [r for r in rows if (r.payload or {}).get("op_id") == op_id]
    assert (row.policy_rule, row.caller_kind) == ("model:waits_for_person", "service_agent")


async def _all_rows() -> list[Any]:
    async with get_sessionmaker()() as session:
        return list((await session.scalars(select(EndpointDescriptor.op_id))).all())


@pytest.mark.asyncio
async def test_the_cells_use_registered_operations(target: Target) -> None:
    """A control: the made-up operations of the cells are stored rows with their facts."""
    assert {_op_id(level) for level in _FACTS} <= set(await _all_rows())
