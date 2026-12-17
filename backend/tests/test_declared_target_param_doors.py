# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``targets.probe`` names its target in a param: the same answers through every door (#8039).

Through the real REST, MCP and web console routes:

* an agent login whose grant names exactly one target waits for a person
  on that target, in the preview and the call, and the request records the
  target; for another target it is refused;
* a name that only another tenant's target has gets the answer of a
  missing target, and nothing is probed;
* a person's probe in the web console runs, and its audit row names the
  target.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.connectors.targets.probe import (
    TARGETS_PROBE_OP_ID,
    register_targets_probe_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission, ApprovalRequest, AuditLog, Tenant
from tests._hard_to_undo_helpers import TENANT
from tests._people_behind_helpers import GRANT_GIVER
from tests._policy_doors_helpers import Doors, doors_env
from tests._targets_helpers import _insert_target
from tests.test_policy_switch_cells_routes import _AGENT

_OTHER_TENANT = uuid.UUID("00000000-0000-4000-8000-0000000080d0")
_PRODUCT = "doorbox"
_GRANTED = "doorbox-granted"
_NOT_GRANTED = "doorbox-not-granted"
_ONLY_IN_B = "doorbox-of-tenant-b"

#: The names of the targets the made-up connector was asked about.
_ASKED: list[str] = []


class _DoorBoxConnector(Connector):
    product = _PRODUCT
    version = "1.0"
    impl_id = f"{_PRODUCT}-rest"

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        _ASKED.append(str(target.name))
        return FingerprintResult(
            vendor="example-vendor",
            product=_PRODUCT,
            version="1.2",
            reachable=True,
            probed_at=datetime(2026, 12, 16, 12, 0, tzinfo=UTC),
            probe_method="version-endpoint",
        )

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:
        raise NotImplementedError


async def _seed() -> dict[str, uuid.UUID]:
    """The tenant, its targets, one target of another tenant, and one agent grant."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_targets_probe_operation(embedding_service=service)
    async with get_sessionmaker()() as session, session.begin():
        if await session.get(Tenant, TENANT) is None:
            session.add(Tenant(id=TENANT, slug="cells", name="Tenant cells"))
    ids = {
        name: (await _insert_target(tenant_id=TENANT, name=name, product=_PRODUCT)).id
        for name in (_GRANTED, _NOT_GRANTED)
    }
    other = await _insert_target(tenant_id=_OTHER_TENANT, name=_ONLY_IN_B, product=_PRODUCT)
    ids[_ONLY_IN_B] = other.id
    async with get_sessionmaker()() as session, session.begin():
        # The agent's only grant names one target: the call on it waits for a person.
        session.add(
            AgentPermission(
                tenant_id=TENANT,
                principal_sub=_AGENT,
                op_pattern=TARGETS_PROBE_OP_ID,
                verdict="needs-approval",
                target_scope=str(ids[_GRANTED]),
                created_by_sub=GRANT_GIVER,
            )
        )
    return ids


@pytest.fixture
def targets(monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, uuid.UUID]]:
    with doors_env(monkeypatch):
        register_connector_v2(
            product=_PRODUCT, version="1.0", impl_id=f"{_PRODUCT}-rest", cls=_DoorBoxConnector
        )
        _ASKED.clear()
        yield asyncio.run(_seed())


def _call(name: str) -> dict[str, Any]:
    return {
        "connector_id": TARGETS_REGISTRY_CONNECTOR_ID,
        "op_id": TARGETS_PROBE_OP_ID,
        "params": {"name": name},
    }


def _requests() -> list[ApprovalRequest]:
    async def _read() -> list[ApprovalRequest]:
        async with get_sessionmaker()() as session:
            return list((await session.scalars(select(ApprovalRequest))).all())

    return asyncio.run(_read())


def _probe_rows() -> list[AuditLog]:
    async def _read() -> list[AuditLog]:
        async with get_sessionmaker()() as session:
            rows = (await session.scalars(select(AuditLog))).all()
        return [
            r
            for r in rows
            if r.method == "DISPATCH" and (r.payload or {}).get("op_id") == TARGETS_PROBE_OP_ID
        ]

    return asyncio.run(_read())


@pytest.mark.parametrize(
    ("preview_door", "call_door"), [("rest_preview", "rest_call"), ("mcp_preview", "mcp_call")]
)
def test_an_agent_grant_for_one_target_lets_the_call_wait(
    targets: dict[str, uuid.UUID], preview_door: str, call_door: str
) -> None:
    doors = Doors("agent_login", "Operator")

    preview = doors.ask(preview_door, _call(_GRANTED))
    call = doors.ask(call_door, _call(_GRANTED))
    other = doors.ask(call_door, _call(_NOT_GRANTED))

    assert (preview.answer, call.answer) == ("wait", "wait"), (preview, call)
    assert other.answer == "refuse", other
    (request,) = _requests()
    assert request.target_id == targets[_GRANTED]
    assert _ASKED == []


@pytest.mark.parametrize("door", ["rest_call", "mcp_call", "rest_preview", "mcp_preview"])
def test_a_name_only_another_tenant_has_is_a_missing_target(
    targets: dict[str, uuid.UUID], door: str
) -> None:
    got = Doors("agent_login", "Operator").ask(door, _call(_ONLY_IN_B))

    assert isinstance(got.body, dict), got
    assert (got.body.get("extras") or {}).get("error_code") == "no_target", got
    assert _ONLY_IN_B not in str(got.body["extras"]["matches"])
    assert _requests() == []
    assert _ASKED == []


def test_a_persons_probe_in_the_web_console_runs_and_its_audit_row_names_the_target(
    targets: dict[str, uuid.UUID],
) -> None:
    got = Doors("person", "Operator").ask("console_call", _call(_NOT_GRANTED))

    assert got.answer == "run", got
    assert _ASKED == [_NOT_GRANTED]
    assert [r.target_id for r in _probe_rows()] == [targets[_NOT_GRANTED]]


def test_a_persons_call_in_the_web_console_for_another_tenants_name_probes_nothing(
    targets: dict[str, uuid.UUID],
) -> None:
    got = Doors("person", "Operator").ask("console_call", _call(_ONLY_IN_B))

    assert got.answer != "run", got
    assert "no_target" in str(got.body)
    assert _ASKED == []
    assert _probe_rows() == []
