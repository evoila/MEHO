# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every declared step list counts.

* **Two connectors, one operation id.** When two connectors declare steps
  for the same operation id, the stricter answer counts
  (:mod:`~meho_backplane.operations.governed_subops`):
  the steps of every list count for a call on either connector, in both
  orders of registration.
* **One list for two versions.** An operation is registered on two versions
  of one product, and its list only under one of them. A call on the other
  version gets the steps on its card, waits once, and every step runs after
  one approval. When a step is stricter on one of the two connectors, the
  card shows the higher level.
* **No steps never cancels a list.** A declaration that an operation has no
  steps counts only when no connector declared a list for it.

The operations are made up. They are registered with the registration
functions a connector package calls; the handlers are in this test file,
outside MEHO's own code, as for a connector package. All names and values
are made up.
"""

from __future__ import annotations

import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations import dispatch, governed_subops, register_typed_operation
from meho_backplane.operations._lookup import parse_connector_id
from meho_backplane.operations.approval_queue import ApprovalError
from meho_backplane.operations.approved_run_rights import card_steps_of
from meho_backplane.operations.call_level import call_level
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.governed_subops import (
    declare_no_governed_subops,
    governed_subops_for,
    register_governed_subops,
    steps_declared,
)
from meho_backplane.operations.typed_register import register_composite_operation
from meho_backplane.operations.write_steps import WRITE_STEP_LEVEL, WriteStep, declared_write_steps
from tests import test_card_level_is_the_step_gate_level as g
from tests._people_behind_helpers import give_service_a_known_person
from tests.test_card_level_is_the_step_gate_level import (
    _env,
    _packs,
    _reset_state,
    stub_embedding_service,
)
from tests.test_operations_dispatcher import _NoOpVaultConnector

#: The fixtures of the shared module, used here by name.
__all__ = ["_env", "_packs", "_reset_state", "stub_embedding_service"]

_RUN = "pack.composite.tidy"
_STEP = "pack.disk.trim"
_OTHER_STEP = "pack.disk.wipe"
#: One product on two versions; the list is registered only under the newer one.
_NEW = "verpack-rest-9.0"
_OLD = "verpack-rest-8.0"
#: Every step that ran, with the connector it ran on.
_RUNS: list[tuple[str, str]] = []


class _VersionedPack(_NoOpVaultConnector):
    product = "verpack"
    version = ""
    impl_id = ""


@pytest.fixture(autouse=True)
def _no_runs() -> None:
    _RUNS.clear()
    register_connector_v2(product="verpack", version="", impl_id="", cls=_VersionedPack)


async def _run_step(operator: Operator, target: Any, connector_id: str, step: str) -> Any:
    """One write step on *connector_id*, checked at the level a connector package passes."""
    gated = await enforce_subop_policy(
        operator=operator,
        connector_id=connector_id,
        op_id=step,
        safety_level=WRITE_STEP_LEVEL,
        requires_approval=False,
        target=target,
        params={"name": "disk-1"},
    )
    if gated is not None:
        return gated
    _RUNS.append((connector_id, step))
    return {"done": True}


async def _tidy_on_old(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: Any
) -> Any:
    """The run on the old version: its step runs on the connector of the call."""
    del params, dispatch_child
    return await _run_step(operator, target, _OLD, _STEP)


async def _tidy_on_new(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: Any
) -> Any:
    del params, dispatch_child
    return await _run_step(operator, target, _NEW, _STEP)


_HANDLERS = {_OLD: _tidy_on_old, _NEW: _tidy_on_new}


async def _write(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"done": True}


async def _register_run(stub: AsyncMock, connector_id: str, **facts: Any) -> None:
    """The run at ``caution`` on *connector_id*, registered as a connector package does."""
    product, version, impl_id = parse_connector_id(connector_id)
    await register_composite_operation(
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=_RUN,
        handler=_HANDLERS.get(connector_id, _tidy_on_new),
        summary="Made-up multi-step operation.",
        description="Runs one step.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="caution",
        requires_approval=False,
        embedding_service=stub,
        **{**g._FACTS, **facts},
    )


async def _register_step(
    stub: AsyncMock, connector_id: str, op_id: str, level: str, *, effect: str = "change"
) -> None:
    """A stored row for a write step, registered as a connector package does."""
    product, version, impl_id = parse_connector_id(connector_id)
    await register_typed_operation(
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
        handler=_write,
        summary="Made-up step.",
        description="Changes something.",
        parameter_schema={"type": "object"},
        safety_level=level,
        # MEHO registers a ``destructive`` operation only with the approval mark.
        requires_approval=level == "destructive",
        when_to_use=None,
        embedding_service=stub,
        **{**g._FACTS, "effect": effect},
    )


async def _run_row(connector_id: str) -> EndpointDescriptor:
    from sqlalchemy import select

    product, version, impl_id = parse_connector_id(connector_id)
    async with get_sessionmaker()() as session:
        row = await session.scalar(
            select(EndpointDescriptor).where(
                EndpointDescriptor.op_id == _RUN,
                EndpointDescriptor.product == product,
                EndpointDescriptor.version == version,
                EndpointDescriptor.impl_id == impl_id,
                EndpointDescriptor.tenant_id.is_(None),
            )
        )
        assert row is not None
        session.expunge(row)
        return row


# ---------------------------------------------------------------------------
# Two connectors declare steps for the same operation id
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("order", [(_NEW, _OLD), (_OLD, _NEW)], ids=["new-first", "old-first"])
async def test_the_steps_of_every_list_count_for_a_call_on_either_connector(
    stub_embedding_service: AsyncMock, order: tuple[str, str]
) -> None:
    """One connector lists a write step, the other a step of its own: both count on each."""
    lists = {_NEW: (_STEP,), _OLD: (_OTHER_STEP,)}
    for connector_id in order:
        register_governed_subops(
            composite_op_id=_RUN, connector_id=connector_id, sub_op_ids=lists[connector_id]
        )
    for connector_id in (_NEW, _OLD):
        await _register_run(stub_embedding_service, connector_id)
        await _register_step(stub_embedding_service, connector_id, _STEP, "caution")
        await _register_step(stub_embedding_service, connector_id, _OTHER_STEP, "caution")

    assert [s.connector_id for s in governed_subops_for(_RUN)] == list(order)
    assert sorted(await declared_write_steps(g._TENANT, _RUN)) == sorted(
        [WriteStep(_NEW, _STEP), WriteStep(_OLD, _OTHER_STEP)]
    )
    for connector_id in (_NEW, _OLD):
        level = await call_level(g._TENANT, await _run_row(connector_id), None)
        assert level.level == "dangerous", (connector_id, level)
        card = card_steps_of(_RUN, connector_id)
        # Each step under the connector of its list and under the connector of the call.
        assert [_NEW, _STEP] in card and [_OLD, _OTHER_STEP] in card
        assert [connector_id, _STEP] in card and [connector_id, _OTHER_STEP] in card


# ---------------------------------------------------------------------------
# One list for two versions of one product
# ---------------------------------------------------------------------------


async def _two_versions(stub: AsyncMock, *, new_step_level: str = "caution") -> None:
    """The run on both versions; the list only under the new one, as a package registers it."""
    register_governed_subops(composite_op_id=_RUN, connector_id=_NEW, sub_op_ids=(_STEP,))
    for connector_id in (_NEW, _OLD):
        await _register_run(stub, connector_id)
    await _register_step(stub, _NEW, _STEP, new_step_level)
    await _register_step(stub, _OLD, _STEP, "caution")


async def _start_on_old() -> uuid.UUID:
    """A service login starts the run on the old version; the whole run waits once."""
    await give_service_a_known_person(g._TENANT, g._SERVICE)
    first = await dispatch(
        operator=g._service(), connector_id=_OLD, op_id=_RUN, target=None, params={}
    )
    assert first.status == "awaiting_approval", first.error
    return uuid.UUID(first.extras["approval_request_id"])


async def test_a_call_on_the_other_version_waits_once_and_its_step_runs(
    stub_embedding_service: AsyncMock,
) -> None:
    await _two_versions(stub_embedding_service)

    run_id = await _start_on_old()

    card = (await g._request(run_id)).proposed_effect
    assert card["safety_level"] == "dangerous"
    assert card["card_steps"] == [[_NEW, _STEP], [_OLD, _STEP]]
    await g._approve(run_id, TenantRole.OPERATOR)

    second = await g._resume(run_id)

    assert second.status == "ok", second.error
    assert _RUNS == [(_OLD, _STEP)]
    # No step waited for a second approval.
    assert [r.id for r in await g._requests()] == [run_id]


async def test_the_card_shows_the_higher_level_when_a_step_is_stricter_on_one_connector(
    stub_embedding_service: AsyncMock,
) -> None:
    """The step's row says ``destructive`` on the new version and ``caution`` on the old one."""
    await _two_versions(stub_embedding_service, new_step_level="destructive")

    run_id = await _start_on_old()

    card = (await g._request(run_id)).proposed_effect
    assert card["safety_level"] == "destructive"
    # An Operator may not approve what the step is checked at.
    with pytest.raises(ApprovalError):
        await g._approve(run_id, TenantRole.OPERATOR)
    assert _RUNS == []


# ---------------------------------------------------------------------------
# A declaration of no steps never cancels a list
# ---------------------------------------------------------------------------


async def test_no_steps_of_one_connector_does_not_cancel_the_list_of_another(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    # The declaration of no steps is kept for the whole process; this test keeps its own.
    monkeypatch.setattr(governed_subops, "_NO_STEPS", set(governed_subops._NO_STEPS))
    declare_no_governed_subops([_RUN])
    register_governed_subops(composite_op_id=_RUN, connector_id=_NEW, sub_op_ids=(_STEP,))
    for connector_id in (_NEW, _OLD):
        await _register_run(stub_embedding_service, connector_id)
    await _register_step(stub_embedding_service, _NEW, _STEP, "caution")
    await _register_step(stub_embedding_service, _OLD, _STEP, "caution")

    assert steps_declared(_RUN)
    assert await declared_write_steps(g._TENANT, _RUN) == [WriteStep(_NEW, _STEP)]
    for connector_id in (_NEW, _OLD):
        level = await call_level(g._TENANT, await _run_row(connector_id), None)
        assert level.level == "dangerous", (connector_id, level)


# ---------------------------------------------------------------------------
# Each connector gives its own answer (the rule in governed_subops)
# ---------------------------------------------------------------------------


async def test_a_missing_row_on_the_call_s_connector_counts_for_a_built_in_operation(
    stub_embedding_service: AsyncMock,
) -> None:
    """The step is stored at ``dangerous`` on the list's connector and has no row on the call's.

    The operation is MEHO's own code, so a step with no stored row counts as
    ``destructive``: the stored row on the other connector does not hide it.
    """
    register_governed_subops(composite_op_id=_RUN, connector_id=_NEW, sub_op_ids=(_STEP,))
    await _register_step(stub_embedding_service, _NEW, _STEP, "dangerous")
    product, version, impl_id = parse_connector_id(_OLD)
    built_in = EndpointDescriptor(
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=_RUN,
        source_kind="composite",
        handler_ref="meho_backplane.operations.composite:enforce_subop_policy",
        safety_level="caution",
        requires_approval=False,
        parameter_schema={},
        **g._FACTS,
    )

    level = await call_level(g._TENANT, built_in, None)

    assert level.level == "destructive", level


async def _change_then_tidy_on_old(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: Any
) -> Any:
    """The run makes a change of its own first, then runs its step on the old version."""
    del params, dispatch_child
    _RUNS.append((_OLD, "first change"))
    return await _run_step(operator, target, _OLD, _STEP)


async def test_an_agent_s_call_is_refused_before_its_first_change_when_one_connector_says_write(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """The step is a read on the list's connector and a write on the call's connector."""
    from tests.test_agent_grant_required import _grant, _operator

    register_governed_subops(composite_op_id=_RUN, connector_id=_NEW, sub_op_ids=(_STEP,))
    monkeypatch.setitem(_HANDLERS, _OLD, _change_then_tidy_on_old)
    await _register_run(stub_embedding_service, _OLD)
    await _register_step(stub_embedding_service, _NEW, _STEP, "caution", effect="read")
    await _register_step(stub_embedding_service, _OLD, _STEP, "caution")
    agent = _operator()
    await _grant(_RUN, "auto-execute")

    result = await dispatch(operator=agent, connector_id=_OLD, op_id=_RUN, target=None, params={})

    assert result.status == "denied", result
    assert result.extras["reason_code"] == "agent_no_grant"
    assert _STEP in result.error
    assert _RUNS == []


async def test_a_missing_row_on_a_built_in_connector_counts_for_a_package_call(
    stub_embedding_service: AsyncMock,
) -> None:
    """A package and MEHO's own code both list the step; only the package stores its row.

    The call runs on the package. The check on the built-in connector, where
    the step has no stored row, follows the rule of that connector:
    ``destructive``. So the card says ``destructive``, and only an Admin
    approves it.
    """
    from meho_backplane.connectors.inventory.source_register import SOURCE_ADAPTERS

    built_in = "corepack-1.x"
    register_governed_subops(composite_op_id=_RUN, connector_id=_NEW, sub_op_ids=(_STEP,))
    register_governed_subops(composite_op_id=_RUN, connector_id=built_in, sub_op_ids=(_STEP,))
    await _register_run(stub_embedding_service, _NEW)
    await _register_step(stub_embedding_service, _NEW, _STEP, "dangerous")
    product, version, impl_id = parse_connector_id(built_in)
    await register_composite_operation(
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=_RUN,
        handler=SOURCE_ADAPTERS[0].handler,
        summary="Made-up multi-step operation of MEHO's own code.",
        description="Runs one step.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="caution",
        requires_approval=False,
        embedding_service=stub_embedding_service,
        **g._FACTS,
    )
    await give_service_a_known_person(g._TENANT, g._SERVICE)

    first = await dispatch(
        operator=g._service(), connector_id=_NEW, op_id=_RUN, target=None, params={}
    )

    assert first.status == "awaiting_approval", first.error
    run_id = uuid.UUID(first.extras["approval_request_id"])
    assert (await g._request(run_id)).proposed_effect["safety_level"] == "destructive"
    with pytest.raises(ApprovalError):
        await g._approve(run_id, TenantRole.OPERATOR)
    await g._approve(run_id, TenantRole.TENANT_ADMIN)
    assert (await g._request(run_id)).status == "approved"
