# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A package operation with a fault of its facts keeps its answer, through the dispatcher.

The handler of each made-up operation lives in this test module, outside
MEHO's own package, so registration treats it like a connector package
operation (:mod:`meho_backplane.operations.level_fit`). Two leave out a
fact, two declare all nine facts and sit below the rule table, and one is a
control with all nine facts at the table.

Each is called by a person in the web console (``dispatch``), a person's
token and an agent's token (REST ``/api/v1/operations/call``). A plain
read runs; a write with the approval mark waits: the caller gets
``awaiting_approval``, one approval request is stored, and the handler
does not run. The answers are the
answers of the same calls without the level check.
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Iterator
from typing import Any, NamedTuple
from unittest.mock import AsyncMock

import httpx
import pytest
from sqlalchemy import select
from structlog.testing import capture_logs

from meho_backplane import op_classes
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor
from meho_backplane.operations import dispatch, register_typed_operation
from meho_backplane.operations.ingest.schemas import SafetyLevel
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.targets.resolver import resolve_target
from tests._agent_grants import give_read_everything
from tests._hard_to_undo_helpers import (
    RUNS,
    TENANT,
    _StubConnector,
    finish,
    seed_target,
    service_client,
    start,
)
from tests._oidc_jwt_helpers import mint_token

_PRODUCT, _VERSION, _IMPL = "pkgdemo", "1.0", "pkgdemo-api"
_CONNECTOR = "pkgdemo-api-1.0"
_TARGET = "pkgdemo-widget-01"

_ALL_NINE: dict[str, Any] = {
    "effect": "read",
    "credential": "none",
    "changes_rights": False,
    "caller_address": False,
    "deletes": False,
    "cannot_be_undone": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
}
_CHANGE: dict[str, Any] = {**_ALL_NINE, "effect": "change"}


def _without(facts: dict[str, Any], name: str) -> dict[str, Any]:
    return {key: value for key, value in facts.items() if key != name}


class _Op(NamedTuple):
    op_id: str
    level: SafetyLevel
    mark: bool
    facts: dict[str, Any]
    answer: str
    warning: str | None


_OPS: dict[str, _Op] = {
    "read-leaves-out-a-fact": _Op(
        "pkgdemo.widget.list",
        "safe",
        False,
        _without(_ALL_NINE, "interrupts_service"),
        "runs",
        "leaves out interrupts_service",
    ),
    "write-with-mark-leaves-out-a-fact": _Op(
        "pkgdemo.widget.tune",
        "caution",
        True,
        _without(_CHANGE, "interrupts_service"),
        "waits",
        "leaves out interrupts_service",
    ),
    "change-below-the-table": _Op(
        "pkgdemo.widget.paint",
        "safe",
        False,
        _CHANGE,
        "runs",
        "level 'safe' is below the table",
    ),
    "delete-with-mark-below-the-table": _Op(
        "pkgdemo.widget.scrap",
        "caution",
        True,
        {**_CHANGE, "deletes": True, "cannot_be_undone": True},
        "waits",
        "level 'caution' is below the table",
    ),
    "read-with-all-nine": _Op("pkgdemo.widget.show", "safe", False, dict(_ALL_NINE), "runs", None),
}

_CALLERS = ("person-console", "person-token", "agent-token")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    monkeypatch.setattr(op_classes, "_PER_CALL_APPROVAL", set(op_classes._PER_CALL_APPROVAL))
    monkeypatch.setattr(op_classes, "_WAIT_WHEN_SET", dict(op_classes._WAIT_WHEN_SET))
    cls = type(
        "_PkgDemoConnector",
        (_StubConnector,),
        {"product": _PRODUCT, "version": _VERSION, "impl_id": _IMPL},
    )
    register_connector_v2(product=_PRODUCT, version=_VERSION, impl_id=_IMPL, cls=cls)
    yield
    finish()


@pytest.fixture
async def client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    async with service_client() as c:
        yield c


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target
    RUNS.append(params)
    return {"done": True}


async def _register(op: _Op) -> EndpointDescriptor | None:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await register_typed_operation(
        product=_PRODUCT,
        version=_VERSION,
        impl_id=_IMPL,
        op_id=op.op_id,
        handler=_handler,
        summary="Work on a widget.",
        description="Works on one widget of a made-up product.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level=op.level,
        requires_approval=op.mark,
        embedding_service=embedding,
        **op.facts,
    )
    async with get_sessionmaker()() as session:
        return (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.product == _PRODUCT, EndpointDescriptor.op_id == op.op_id
                )
            )
        ).scalar_one_or_none()


async def _by_token(client: Any, *, kind: str | None, sub: str, op_id: str) -> str:
    ac, key = client
    token = mint_token(
        key,
        sub=sub,
        tenant_role=TenantRole.OPERATOR.value,
        tenant_id=str(TENANT),
        principal_kind=kind,
        extra_claims={"client_id": f"{sub}-client"} if kind else None,
    )
    response = await ac.post(
        "/api/v1/operations/call",
        json={"connector_id": _CONNECTOR, "op_id": op_id, "target": _TARGET, "params": {}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200, response.text
    return str(response.json()["status"])


async def _in_the_console(op_id: str) -> str:
    operator = Operator(
        sub="person-console",
        raw_jwt="header.payload.signature",
        tenant_id=TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
        acr="1",
        auth_time=int(time.time()),
        web_session=True,
    )
    async with get_sessionmaker()() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, TENANT, _TARGET)
    result = await dispatch(
        operator=operator, connector_id=_CONNECTOR, op_id=op_id, target=target, params={}
    )
    return str(result.status)


async def _requests() -> int:
    async with get_sessionmaker()() as session:
        return len(list((await session.execute(select(ApprovalRequest))).scalars()))


@pytest.mark.asyncio
@pytest.mark.parametrize("caller", _CALLERS)
@pytest.mark.parametrize("name", list(_OPS))
async def test_a_call_gets_the_answer_of_the_declared_level(
    client: Any, name: str, caller: str
) -> None:
    op = _OPS[name]
    row = await _register(op)
    assert row is not None
    assert (row.safety_level, row.requires_approval) == (op.level, op.mark)
    await seed_target(_TARGET, _PRODUCT, _VERSION)

    if caller == "person-console":
        status = await _in_the_console(op.op_id)
    elif caller == "person-token":
        status = await _by_token(client, kind=None, sub="person-token", op_id=op.op_id)
    else:
        # An agent needs a grant. With it, its call gets the answer of the level.
        await give_read_everything(TENANT, "agent-token")
        status = await _by_token(client, kind="agent", sub="agent-token", op_id=op.op_id)

    if op.answer == "runs":
        assert status == "ok"
        assert len(RUNS) == 1
        assert await _requests() == 0
    else:
        assert status == "awaiting_approval"
        assert RUNS == []
        assert await _requests() == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("name", list(_OPS))
async def test_registration_writes_one_warning_and_keeps_the_level_and_the_mark(
    name: str,
) -> None:
    op = _OPS[name]
    with capture_logs() as logs:
        row = await _register(op)
    assert row is not None
    assert (row.safety_level, row.requires_approval) == (op.level, op.mark)
    warnings = [entry for entry in logs if entry.get("event") == "operation_facts_warning"]
    expected = [] if op.warning is None else [(op.op_id, op.warning)]
    assert [(w["op_id"], w["reason"]) for w in warnings] == expected
    assert not [entry for entry in logs if entry.get("event") == "operation_left_out"]
