# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A read that a resume sends again is judged as the one who asked for the run.

In a run after a person's approval, every step is judged as the one who
asked (:func:`~meho_backplane.operations.secondary_target_policy.run_step_caller`),
whoever pressed the button. A credential read that a resume may send again
is judged the same way, with the asker's MCP profile.

The test drives ``dispatch`` and the real resume after an approval. A
session with a read-only profile runs a multi-step operation: a credential
read stored as a read, then a read that waits for a person. The stored row
of the credential read goes away while the run waits. A person with no
profile approves. The read now has no stored row, so it counts as a change,
and the asker's read-only profile refuses the run before any step is sent
again: the read is sent once.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from sqlalchemy import delete

from meho_backplane import op_classes
from meho_backplane.auth.principal_block import reset_block_cache
from meho_backplane.broadcast import reset_broadcast_client_for_testing
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor
from meho_backplane.operations import (
    DispatchChild,
    dispatch,
    register_composite_operation,
    register_typed_operation,
    reset_dispatcher_caches,
)
from meho_backplane.operations._preview import AGENT_REQUESTER_RECORD_KEY, REQUESTER_RECORD_KEY
from meho_backplane.operations.approval_queue import resume_dispatch_after_approval
from meho_backplane.operations.composite import run_governed_subop
from meho_backplane.operations.governed_subops import register_governed_subops
from meho_backplane.settings import get_settings

from . import _composite_wait_audit_helpers as h

_READ = "vault.kv.read"
_WAITING_READ = "vault.things.peek"
_MULTI_STEP = "vault.composite.read_then_wait"

#: Every step a run sent, in order.
_SENT: list[str] = []


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BROADCAST_REDIS_URL", "redis://broadcast.test:6379")
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    # A configured profile is read-only unless it says otherwise.
    profiles = {"watch": {"tools": "operate", "connectors": ["vault"]}}
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps(profiles))
    # A call of the waiting read that sets ``hold`` waits for a person.
    monkeypatch.setitem(op_classes._WAIT_WHEN_SET, _WAITING_READ, frozenset({"hold"}))
    get_settings.cache_clear()
    reset_broadcast_client_for_testing()
    reset_dispatcher_caches()
    reset_block_cache()
    clear_registry()
    _SENT.clear()
    yield
    get_settings.cache_clear()
    reset_broadcast_client_for_testing()
    reset_dispatcher_caches()
    reset_block_cache()
    clear_registry()


def _facts() -> dict[str, Any]:
    """The nine facts of a plain read."""
    return {
        "effect": "read",
        "credential": "none",
        "caller_address": False,
        "deletes": False,
        "cannot_be_undone": False,
        "runs_caller_code": False,
        "turns_off_safeguard": False,
        "interrupts_service": False,
        "changes_rights": False,
    }


def _embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = h.EMBEDDING
    service.encode.return_value = [h.EMBEDDING]
    service.dimension = 384
    return service


async def _never_called(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    raise AssertionError("the steps are sent by the multi-step operation")


async def _store_read(op_id: str) -> None:
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=op_id,
        handler=_never_called,
        summary="A made-up read.",
        description="A made-up read.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="safe",
        requires_approval=False,
        embedding_service=_embedding(),
        **_facts(),
    )


async def read_then_wait(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """A credential read, then a read whose ``hold`` param makes it wait for a person."""
    del dispatch_child
    for op_id, step_params in ((_READ, {"path": "app"}), (_WAITING_READ, {"hold": True})):

        async def _send(sent_op: str = op_id) -> dict[str, Any]:
            _SENT.append(sent_op)
            return {"data": {"value": "made-up"}, "version": 1}

        step = await run_governed_subop(
            operator=operator,
            connector_id=h.CONNECTOR_ID,
            op_id=op_id,
            safety_level="safe",
            requires_approval=False,
            target=target,
            params=step_params,
            call=_send,
        )
        if step.stopped is not None:
            return step.stopped
    return {"done": True}


@pytest.fixture
async def stored() -> None:
    await h.register_child(_embedding())
    await _store_read(_READ)
    await _store_read(_WAITING_READ)
    await register_composite_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=_MULTI_STEP,
        handler=read_then_wait,
        summary="A made-up multi-step read.",
        description="A made-up multi-step read.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="safe",
        requires_approval=False,
        embedding_service=_embedding(),
        **_facts(),
    )
    register_governed_subops(
        composite_op_id=_MULTI_STEP, connector_id=h.CONNECTOR_ID, sub_op_ids=(_READ, _WAITING_READ)
    )


async def _remove_stored_row(op_id: str) -> None:
    async with get_sessionmaker()() as session:
        await session.execute(delete(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id))
        await session.commit()


@pytest.mark.usefixtures("stored")
async def test_a_read_sent_again_is_judged_with_the_askers_profile() -> None:
    asker = h.operator(sub="op-asker").model_copy(update={"mcp_tool_profile": "watch"})
    first = await dispatch(
        operator=asker, connector_id=h.CONNECTOR_ID, op_id=_MULTI_STEP, target=None, params={}
    )
    assert first.status == "awaiting_approval", first
    assert _SENT == [_READ]
    await _remove_stored_row(_READ)
    request = await h.approve(UUID(first.extras["approval_request_id"]))

    resumed = await resume_dispatch_after_approval(
        operator=h.operator(sub="op-approver"), request=request, params=None
    )

    assert resumed.status == "denied", resumed
    assert resumed.extras["reason_code"] == "policy_denied", resumed
    assert "MCP profile of the session that asked" in resumed.extras["reason"]
    assert _SENT == [_READ], "the read is sent once"


@pytest.mark.usefixtures("stored")
async def test_a_read_sent_again_with_its_stored_row_runs_to_the_end() -> None:
    """The control: the stored row stays, so the read is a read and the run finishes."""
    asker = h.operator(sub="op-asker").model_copy(update={"mcp_tool_profile": "watch"})
    first = await dispatch(
        operator=asker, connector_id=h.CONNECTOR_ID, op_id=_MULTI_STEP, target=None, params={}
    )
    assert first.status == "awaiting_approval", first
    request = await h.approve(UUID(first.extras["approval_request_id"]))

    resumed = await resume_dispatch_after_approval(
        operator=h.operator(sub="op-approver"), request=request, params=None
    )

    assert resumed.status == "ok", resumed
    assert _SENT == [_READ, _READ, _WAITING_READ]


async def _forget_who_asked(request_id: UUID) -> None:
    """The stored request loses its record of who asked."""
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        request.proposed_effect = {
            key: value
            for key, value in (request.proposed_effect or {}).items()
            if key not in (REQUESTER_RECORD_KEY, AGENT_REQUESTER_RECORD_KEY)
        }
        await session.commit()


@pytest.mark.usefixtures("stored")
async def test_a_read_sent_again_with_no_record_of_the_asker_is_not_sent() -> None:
    asker = h.operator(sub="op-asker").model_copy(update={"mcp_tool_profile": "watch"})
    first = await dispatch(
        operator=asker, connector_id=h.CONNECTOR_ID, op_id=_MULTI_STEP, target=None, params={}
    )
    assert first.status == "awaiting_approval", first
    request_id = UUID(first.extras["approval_request_id"])
    await h.approve(request_id)
    await _forget_who_asked(request_id)
    async with get_sessionmaker()() as session:
        forgotten = await session.get(ApprovalRequest, request_id)
        assert forgotten is not None

    resumed = await resume_dispatch_after_approval(
        operator=h.operator(sub="op-approver"), request=forgotten, params=None
    )

    assert resumed.status == "denied", resumed
    assert _SENT == [_READ], "the read is sent once"
