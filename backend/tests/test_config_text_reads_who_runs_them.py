# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Who runs a read of config text, and who waits.

``pfsense.config.show``, ``pfsense.config.history`` and
``rke2.node.config.get`` are ``dangerous`` reads that declare all nine facts.
With the shipped policy:

* a person waits (``model:waits_for_person``);
* a service login with no cover gets ``awaiting_approval``, and the handler
  runs no command (``model:waits_for_person``);
* a service login with a live, matching standing grant runs the call
  (``model:standing_grant_runs``);
* a service login whose run has a run approval for the operation runs the
  call (``model:run_approval_runs``);
* an agent login with a grant waits (``model:waits_for_person``);
* an agent login with no grant is refused (``agent_no_grant``), and the
  handler runs no command.

Each call goes through ``call_operation``, so the real gate decides.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    AuditLog,
    RunApproval,
    ServicePrincipalGrant,
)
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations.meta_tools import call_operation
from tests._agent_grants import give_read_everything
from tests._config_text_reads import (
    AGENT,
    READS,
    SERVICE,
    TENANT,
    agent_login,
    arguments,
    finish,
    person,
    seed,
    service_login,
    start,
)
from tests._grant_rows import grant_use_rows, seed_grant_row

_WORK_REF = "run:config-text-read"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    yield
    finish()


@pytest.fixture
async def commands(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[AsyncMock]:
    """Every command a handler runs."""
    yield await seed(monkeypatch)


async def _call(operator: Operator, op_id: str) -> dict[str, Any]:
    return await call_operation(operator, arguments(op_id))


async def _rule_of_the_call(result: dict[str, Any]) -> str | None:
    """The policy rule on the audit row of the call."""
    async with get_sessionmaker()() as session:
        row = await session.get(AuditLog, uuid.UUID(result["audit_id"]))
    assert row is not None
    return row.policy_rule


async def _rule_of_the_request(result: dict[str, Any]) -> str:
    """The policy rule on the approval request the call made."""
    request_id = uuid.UUID(result["extras"]["approval_request_id"])
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None and row.policy_rule is not None
    return f"{row.policy_rule['source']}:{row.policy_rule['rule_id']}"


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", sorted(READS))
async def test_a_service_login_with_no_grant_waits_and_no_command_runs(
    commands: AsyncMock, op_id: str
) -> None:
    result = await _call(service_login(), op_id)
    assert result["status"] == "awaiting_approval", result
    assert result["extras"]["approval_request_id"]
    assert result.get("result") is None
    assert await _rule_of_the_request(result) == "model:waits_for_person"
    commands.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", sorted(READS))
async def test_a_service_login_with_a_matching_standing_grant_runs_the_read(
    commands: AsyncMock, op_id: str
) -> None:
    connector_id, product, _version, _target = READS[op_id]
    grant_id = await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=TENANT,
        principal_sub=SERVICE,
        op_id=op_id,
        connector_id=connector_id,
        target_product=product,
    )
    result = await _call(service_login(), op_id)
    assert result["status"] == "ok", result
    assert result["result"]
    commands.assert_called()
    assert await _rule_of_the_call(result) == "model:standing_grant_runs"
    assert len(await grant_use_rows(grant_id)) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", sorted(READS))
async def test_a_standing_grant_for_another_read_does_not_cover_the_call(
    commands: AsyncMock, op_id: str
) -> None:
    other = next(other for other in sorted(READS) if other != op_id)
    await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=TENANT,
        principal_sub=SERVICE,
        op_id=other,
        connector_id=READS[other][0],
        target_product=READS[other][1],
    )
    result = await _call(service_login(), op_id)
    assert result["status"] == "awaiting_approval", result
    assert await _rule_of_the_request(result) == "model:waits_for_person"
    commands.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", sorted(READS))
async def test_an_agent_login_with_no_grant_is_refused_and_no_command_runs(
    commands: AsyncMock, op_id: str
) -> None:
    result = await _call(agent_login(), op_id)
    assert result["status"] == "denied", result
    assert result["extras"]["error_code"] == "agent_no_grant", result
    assert result.get("result") is None
    commands.assert_not_called()


async def _target_id(op_id: str) -> uuid.UUID:
    async with get_sessionmaker()() as session:
        found = await session.scalar(
            select(TargetORM.id).where(
                TargetORM.tenant_id == TENANT, TargetORM.name == READS[op_id][3]
            )
        )
    assert found is not None
    return found


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", sorted(READS))
async def test_a_service_login_with_a_run_approval_for_the_read_runs_it(
    commands: AsyncMock, op_id: str
) -> None:
    """A run approval that a person gave for this operation covers the call of its run."""
    now = datetime.now(UTC)
    entry = {
        "connector_id": READS[op_id][0],
        "op_id": op_id,
        "target_id": str(await _target_id(op_id)),
    }
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            RunApproval(
                id=uuid.uuid4(),
                tenant_id=TENANT,
                principal_sub=SERVICE,
                work_ref=_WORK_REF,
                entries=[entry],
                reason="test: read the config in this run",
                requested_at=now,
                expires_at=now + timedelta(hours=1),
                approved_at=now,
                approved_by_sub="person-approver",
                approver_role="Platform Admin",
                approver_relation="any_agent",
            )
        )

    in_the_run = await call_operation(service_login(), {**arguments(op_id), "work_ref": _WORK_REF})
    assert in_the_run["status"] == "ok", in_the_run
    assert await _rule_of_the_call(in_the_run) == "model:run_approval_runs"
    commands.assert_called()

    commands.reset_mock()
    outside_the_run = await _call(service_login(), op_id)
    assert outside_the_run["status"] == "awaiting_approval", outside_the_run
    commands.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", sorted(READS))
async def test_an_agent_login_with_a_grant_waits_and_no_command_runs(
    commands: AsyncMock, op_id: str
) -> None:
    await give_read_everything(TENANT, AGENT)
    result = await _call(agent_login(), op_id)
    assert result["status"] == "awaiting_approval", result
    assert await _rule_of_the_request(result) == "model:waits_for_person"
    commands.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", sorted(READS))
async def test_a_person_waits_and_no_command_runs(commands: AsyncMock, op_id: str) -> None:
    result = await _call(person(), op_id)
    assert result["status"] == "awaiting_approval", result
    assert await _rule_of_the_request(result) == "model:waits_for_person"
    commands.assert_not_called()
