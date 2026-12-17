# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A Reader's agent or hosted run that starts a multi-step operation with a step list is refused.

The multi-step operation is ``safe``, with no approval flag and no class.
Its one step is sent through ``run_governed_subop`` without the approval
flag, at ``safe`` or ``caution``. The step is a plain write (class
``write``), a credential write, a credential mint, or a read. Each case
runs through the real ``dispatch``, and the agent login also through the
REST and MCP call doors:

* The operation registers a step list: a Reader's agent login and a
  Reader's hosted run are refused with ``insufficient_role`` and the Reader
  sentence. This holds for a write step, a credential step and a list with
  only read steps. No approval request is stored and the step is not sent.
* The operation registers no step list: it is ``safe``, so the call of a
  Reader's agent runs at once. When it reaches a change step, the step is
  refused with the Reader sentence and is not sent. A step whose operation
  has no stored row counts as a change, also when its handler names a read:
  it is refused the same way. A read step with its stored row is sent once.
  No approval request is stored.
* An Operator's agent login and hosted run: a list with a declared read
  step runs at once; a listed plain write step makes the operation
  ``dangerous``, so the whole call waits once; a credential step does not
  raise the operation and waits for its own approval.
* A guard: no operation the core registers with a step list loses a read
  by that list. An operation that is a read by its own class and level
  still counts as a read with its list, because it is a declared read and
  every step on the list is a declared read. So a step list never takes a
  read away from a Reader without anyone seeing it.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator, Callable, Iterator
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from meho_backplane.auth.delegation import actor_delegation, delegated_operator
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.broadcast import reset_broadcast_client_for_testing
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor
from meho_backplane.op_classes import _DECLARED, declare_op_classes
from meho_backplane.operations import dispatch, governed_subops
from meho_backplane.operations.governed_subops import (
    governed_subops_for,
    register_governed_subops,
)
from meho_backplane.operations.role_floors import READER_CHANGE_CODE, asks_for_change
from meho_backplane.operations.typed_register import (
    clear_typed_op_snapshot,
    run_typed_op_registrars,
)
from meho_backplane.settings import get_settings
from tests import _composite_wait_audit_helpers as h
from tests import _credential_step_always_waits_helpers as s
from tests._agent_grants import give_read_everything
from tests._composite_wait_audit_helpers import NoOpVaultConnector
from tests._declared_rows import store_step_row
from tests.test_agent_grant_required import _AGENT, _TENANT, _reset_state, stub_embedding_service
from tests.test_approved_run_rights import _required_settings_env, _token
from tests.test_reader_change_refused import _ANSWER, _REST_BODY, _mcp_call, client, mcp_as

__all__ = ["_required_settings_env", "_reset_state", "client", "mcp_as", "stub_embedding_service"]

pytestmark = pytest.mark.asyncio

_CLASS_STEP = "vault.standin.step.plain"
_CHANGE_STEPS = {"plain_write": _CLASS_STEP, "credential_write": s.WRITE_STEP}
_CHANGE_STEPS["credential_mint"] = s.MINT_STEP
_READ_STEPS = {"get_path": "GET:/standin/config", "list_name": "vault.standin.step.config.list"}
_READ_STEPS["plain_name"] = "vault.standin.step.config"
_LISTED_STEPS = {**_CHANGE_STEPS, **_READ_STEPS}
_LEVELS = ["safe", "caution"]
_LOGINS = ["agent", "hosted"]


@pytest.fixture(autouse=True)
async def _stand_ins(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[None]:
    monkeypatch.setenv("BROADCAST_REDIS_URL", "redis://broadcast.test:6379")
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", Fernet.generate_key().decode())
    get_settings.cache_clear()
    reset_broadcast_client_for_testing()
    s.sent.clear()
    declare_op_classes(
        write=(_CLASS_STEP,), credential_write=(s.WRITE_STEP,), credential_mint=(s.MINT_STEP,)
    )
    register_connector_v2(product="vault", version="", impl_id="", cls=NoOpVaultConnector)
    async with get_sessionmaker()() as session:
        await h.register_composite(
            session, s.COMPOSITE_OP_ID, "one_step_composite", module=s.__name__
        )
    # The agent has a grant: the rules for a Reader are what these tests check.
    await give_read_everything(_TENANT, _AGENT)
    yield
    for op_id in (_CLASS_STEP, s.WRITE_STEP, s.MINT_STEP):
        _DECLARED.pop(op_id, None)
    s.sent.clear()
    reset_broadcast_client_for_testing()
    get_settings.cache_clear()


async def _list(step: str) -> None:
    """Declare *step* as the one step of the stand-in operation, and store its row."""
    register_governed_subops(
        composite_op_id=s.COMPOSITE_OP_ID, connector_id=s.CONNECTOR_ID, sub_op_ids=(step,)
    )
    await h.store_step_rows(s.CONNECTOR_ID, (step,))


def _login(login: str, role: TenantRole) -> Operator:
    agent = login == "agent"
    return Operator(
        sub=f"{login}-{role.value}",
        name="A Caller",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=role,
        principal_kind=PrincipalKind.AGENT if agent else PrincipalKind.USER,
        client_id=_AGENT if agent else None,
    )


async def _run(login: str, role: TenantRole, step: str, level: str) -> OperationResult:
    who = _login(login, role)
    hosted = login == "hosted"
    with actor_delegation(_AGENT) if hosted else contextlib.nullcontext():
        return await dispatch(
            operator=delegated_operator(who) if hosted else who,
            connector_id=s.CONNECTOR_ID,
            op_id=s.COMPOSITE_OP_ID,
            target=None,
            params={"step": step, "level": level},
        )


async def _requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        stmt = select(ApprovalRequest).order_by(ApprovalRequest.created_at)
        return list((await session.execute(stmt)).scalars().all())


async def _assert_refused_row(path: str) -> None:
    """The newest audit row on *path* refuses by the Reader rule, for an agent caller."""
    async with get_sessionmaker()() as session:
        stmt = select(AuditLog).where(AuditLog.path == path).order_by(AuditLog.occurred_at)
        found = list((await session.execute(stmt)).scalars().all())
    assert found, path
    assert found[-1].policy_rule == "gate:reader_change"
    assert found[-1].caller_kind == "service_agent"
    assert found[-1].payload["result_status"] == "denied"


def _assert_reader_refused(result: OperationResult) -> None:
    assert result.status == "denied", result
    assert result.extras["error_code"] == READER_CHANGE_CODE
    assert result.extras["reason"] == _ANSWER


# --- A Reader's agent login and hosted run ---------------------------------------------


@pytest.mark.parametrize("step", list(_LISTED_STEPS.values()), ids=list(_LISTED_STEPS))
@pytest.mark.parametrize("level", _LEVELS)
@pytest.mark.parametrize("login", _LOGINS)
async def test_a_reader_multi_step_operation_with_a_step_list_is_refused_before_the_call_waits(
    step: str, level: str, login: str
) -> None:
    await _list(step)

    result = await _run(login, TenantRole.READ_ONLY, step, level)

    _assert_reader_refused(result)
    assert await _requests() == []
    assert s.sent == []
    await _assert_refused_row(s.COMPOSITE_OP_ID)


@pytest.mark.parametrize("step", list(_CHANGE_STEPS.values()), ids=list(_CHANGE_STEPS))
@pytest.mark.parametrize("login", _LOGINS)
async def test_a_reader_change_step_not_on_a_list_is_refused_when_the_call_reaches_it(
    step: str, login: str
) -> None:
    """The ``safe`` operation runs at once for a Reader's agent; its change step is refused."""
    result = await _run(login, TenantRole.READ_ONLY, step, "safe")

    assert s.sent == [], "the change step is not sent"
    assert await _requests() == []
    assert result.status != "ok", result
    assert _ANSWER in str(result.error), result
    await _assert_refused_row(step)


@pytest.mark.parametrize("step", list(_READ_STEPS.values()), ids=list(_READ_STEPS))
@pytest.mark.parametrize("login", _LOGINS)
async def test_a_reader_read_step_with_no_stored_row_is_refused_when_the_call_reaches_it(
    step: str, login: str
) -> None:
    """The handler names a read, but the step's operation has no stored row: it is a change."""
    result = await _run(login, TenantRole.READ_ONLY, step, "safe")

    assert s.sent == [], "the step is not sent"
    assert await _requests() == []
    assert result.status != "ok", result
    assert _ANSWER in str(result.error), result
    await _assert_refused_row(step)


@pytest.mark.parametrize("login", _LOGINS)
async def test_a_reader_multi_step_read_runs_at_once_when_its_step_is_stored(login: str) -> None:
    """A read step whose operation is stored at ``safe``: a Reader's agent runs it at once."""
    step = _READ_STEPS["list_name"]
    await h.store_step_rows(s.CONNECTOR_ID, (step,))

    result = await _run(login, TenantRole.READ_ONLY, step, "safe")

    assert result.status == "ok", result.error
    assert s.sent == [step]
    assert await _requests() == []


# --- An Operator's agent login and hosted run -------------------------------------------


@pytest.mark.parametrize("login", _LOGINS)
async def test_an_operator_run_with_a_listed_read_step_runs_at_once(
    monkeypatch: pytest.MonkeyPatch, login: str
) -> None:
    step = _READ_STEPS["list_name"]
    # A declared read, as a real read step is: the operation has no write step.
    await _list(step)
    await store_step_row(s.CONNECTOR_ID, step, "read")

    result = await _run(login, TenantRole.OPERATOR, step, "safe")

    assert result.status == "ok", result.error
    assert s.sent == [step]
    assert await _requests() == []


@pytest.mark.parametrize("level", _LEVELS)
@pytest.mark.parametrize("login", _LOGINS)
async def test_an_operator_run_with_a_listed_plain_write_step_waits_as_a_whole(
    login: str, level: str
) -> None:
    """A listed write step makes the operation ``dangerous``: the whole call waits once."""
    await _list(_CLASS_STEP)

    result = await _run(login, TenantRole.OPERATOR, _CLASS_STEP, level)

    assert result.status == "awaiting_approval", result.error
    assert s.sent == []
    (request,) = await _requests()
    assert request.op_id == s.COMPOSITE_OP_ID
    assert request.proposed_effect["safety_level"] == "dangerous"


@pytest.mark.parametrize(
    ("step", "level"),
    [(s.WRITE_STEP, "safe"), (s.MINT_STEP, "caution")],
    ids=["credential_write-safe", "credential_mint-caution"],
)
@pytest.mark.parametrize("login", _LOGINS)
async def test_an_operator_credential_step_waits_for_its_own_approval(
    step: str, level: str, login: str
) -> None:
    """No card covers a credential step, so it does not raise the operation: only it waits."""
    await _list(step)

    result = await _run(login, TenantRole.OPERATOR, step, level)

    assert result.status == "awaiting_approval", result.error
    assert s.sent == []
    (request,) = await _requests()
    assert request.op_id == step


# --- The REST and MCP call doors of a Reader's agent login ---------------------------------


@pytest.mark.parametrize("step", list(_LISTED_STEPS.values()), ids=list(_LISTED_STEPS))
async def test_a_reader_agent_rest_call_gets_the_code_and_the_sentence(
    client: tuple[httpx.AsyncClient, Any], step: str
) -> None:
    ac, key = client
    await _list(step)
    headers = _token(key, "reader-agent", role=TenantRole.READ_ONLY, kind="agent", client_id=_AGENT)

    response = await ac.post(
        "/api/v1/operations/call",
        json={
            "connector_id": s.CONNECTOR_ID,
            "op_id": s.COMPOSITE_OP_ID,
            "params": {"step": step, "level": "safe"},
        },
        headers=headers,
    )

    assert response.status_code == 403, response.text
    assert response.json() == _REST_BODY
    assert await _requests() == []
    assert s.sent == []


async def test_a_reader_agent_rest_call_with_no_step_list_refuses_the_change_step(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    """The ``safe`` operation passes the door; the call refuses its change step."""
    ac, key = client
    headers = _token(key, "reader-agent", role=TenantRole.READ_ONLY, kind="agent", client_id=_AGENT)

    response = await ac.post(
        "/api/v1/operations/call",
        json={
            "connector_id": s.CONNECTOR_ID,
            "op_id": s.COMPOSITE_OP_ID,
            "params": {"step": _CLASS_STEP, "level": "safe"},
        },
        headers=headers,
    )

    assert response.status_code == 200, response.text
    assert response.json()["status"] != "ok", response.text
    assert _ANSWER in str(response.json()["error"]), response.text
    assert await _requests() == []
    assert s.sent == []


def _reader_agent() -> Operator:
    return _login("agent", TenantRole.READ_ONLY)


@pytest.mark.parametrize("step", list(_LISTED_STEPS.values()), ids=list(_LISTED_STEPS))
async def test_a_reader_agent_mcp_call_gets_the_code_and_the_sentence(
    client: tuple[httpx.AsyncClient, Any], mcp_as: Callable[[Operator], None], step: str
) -> None:
    ac, _ = client
    await _list(step)
    mcp_as(_reader_agent())

    body = await _mcp_call(
        ac,
        "call_operation",
        {
            "connector_id": s.CONNECTOR_ID,
            "op_id": s.COMPOSITE_OP_ID,
            "params": {"step": step, "level": "safe"},
        },
    )

    assert body["error"]["message"] == _ANSWER, body
    assert await _requests() == []
    assert s.sent == []


async def test_a_reader_agent_mcp_call_with_no_step_list_refuses_the_change_step(
    client: tuple[httpx.AsyncClient, Any], mcp_as: Callable[[Operator], None]
) -> None:
    """The ``safe`` operation passes the door; the call refuses its change step."""
    ac, _ = client
    mcp_as(_reader_agent())

    body = await _mcp_call(
        ac,
        "call_operation",
        {
            "connector_id": s.CONNECTOR_ID,
            "op_id": s.COMPOSITE_OP_ID,
            "params": {"step": _CLASS_STEP, "level": "safe"},
        },
    )

    content = body["result"]["structuredContent"]
    assert content["status"] != "ok", body
    assert _ANSWER in str(content["error"]), body
    assert await _requests() == []
    assert s.sent == []


# --- The guard over the operations the core registers -------------------------------------


@pytest.fixture
def _own_catalog_snapshot() -> Iterator[None]:
    """Drop the catalog snapshot after the test, so the stand-in operation is not kept in it."""
    yield
    clear_typed_op_snapshot()


async def _register_the_core(embedding_service: AsyncMock) -> None:
    """Run every registrar for real, so each one registers its step lists again."""
    clear_typed_op_snapshot()
    await run_typed_op_registrars(embedding_service=embedding_service)


async def _reads_lost_to_a_step_list() -> list[str]:
    """Every registered operation that is a read by itself, but not with its step list."""
    async with get_sessionmaker()() as session:
        stmt = select(EndpointDescriptor).where(EndpointDescriptor.tenant_id.is_(None))
        rows = (await session.execute(stmt)).scalars().all()
    assert rows, "the core registered no operation"
    listed = [row for row in rows if governed_subops_for(row.op_id)]
    lost = [
        row.op_id
        for row in listed
        if not await _asks_for_change_without_its_list(row) and await asks_for_change(None, row, {})
    ]
    return sorted(lost)


async def _asks_for_change_without_its_list(row: EndpointDescriptor) -> bool:
    """Judge *row* by its own class and level, as if it had no step list.

    With a step list, a multi-step row counts as a change unless the row
    and each step are declared reads. So the guard hides the list to see
    what the row is by itself.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(governed_subops, "governed_subops_for", lambda _op_id: ())
        return await asks_for_change(None, row, {})


@pytest.mark.usefixtures("_own_catalog_snapshot")
async def test_no_operation_of_the_core_loses_a_read_by_its_step_list(
    stub_embedding_service: AsyncMock,
) -> None:
    await _register_the_core(stub_embedding_service)

    assert await _reads_lost_to_a_step_list() == []


@pytest.mark.usefixtures("_own_catalog_snapshot")
async def test_the_guard_names_a_read_with_a_step_list(stub_embedding_service: AsyncMock) -> None:
    await _register_the_core(stub_embedding_service)
    async with get_sessionmaker()() as session:
        stmt = select(EndpointDescriptor).where(EndpointDescriptor.tenant_id.is_(None))
        rows = (await session.execute(stmt)).scalars().all()
    reads = [row for row in rows if not governed_subops_for(row.op_id)]
    reads = [row for row in reads if not await asks_for_change(None, row, {})]
    single = next(row for row in reads if row.source_kind != "composite")
    multi_step = next(row for row in reads if row.source_kind == "composite")

    for read in (single, multi_step):
        register_governed_subops(
            composite_op_id=read.op_id, connector_id=s.CONNECTOR_ID, sub_op_ids=(_CLASS_STEP,)
        )

    # The step is a plain write, so the multi-step read loses its read; a single
    # operation is judged by itself, not by a list.
    assert await _reads_lost_to_a_step_list() == [multi_step.op_id]
