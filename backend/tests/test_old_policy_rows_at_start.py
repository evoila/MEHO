# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every start converts the rows of the old policy model that migration 0206 missed.

With your own PostgreSQL, the 0.49 server keeps serving while Helm runs the
database step. An edit with "approval on" that 0.49 stores in that time
keeps its flag and gets no raise: under 0.50 the flag makes no call of an
operation with all nine facts wait. A delete grant made in that time stays
live. The start step (``operations/old_policy_rows.py``):

* turns such an edit into the risk level ``destructive``; an agent's or a
  service login's call of the operation is then refused, as a
  ``destructive`` call with no preview of what else is affected;
* clears an "approval off" flag and keeps the risk level;
* ends a live sandbox delete grant;
* leaves an edit made on 0.50 and an ended delete grant as they are;
* changes nothing on a second start, also when two starts run at once;
* stops the start when it fails.
"""

from __future__ import annotations

import asyncio
import inspect
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

import meho_backplane.main as main_module
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import OperationPolicyOverride, SandboxDeleteGrant
from meho_backplane.operations import old_policy_rows
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.operations.old_policy_rows import OldPolicyRowsError, convert_old_policy_rows
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything
from tests._install_limits_helpers import DECLARED_FACTS

_TENANT = uuid.UUID("00000000-0000-0000-0000-000000021400")
_FIX = {"product": "oldrows", "version": "1.x", "impl_id": "oldrows"}
_CONNECTOR = "oldrows-1.x"
_OP = "oldrows.vm.list"
_CALL: dict[str, Any] = {"connector_id": _CONNECTOR, "op_id": _OP, "params": {}}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.25] * 384
    service.encode.return_value = [[0.25] * 384]
    service.dimension = 384
    return service


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"ran": True}


async def _register(embedding: AsyncMock) -> None:
    """A ``safe`` read with all nine facts: an agent with the read grant runs it at once."""
    await give_read_everything(_TENANT, "agent:oldrows")
    await register_typed_operation(
        **_FIX,
        op_id=_OP,
        handler=_handler,
        summary="Fixture operation.",
        description="Fixture operation.",
        parameter_schema={"type": "object", "properties": {}},
        group_key="compute",
        when_to_use="Fixture group.",
        safety_level="safe",
        effect="read",
        embedding_service=embedding,
        **DECLARED_FACTS,
    )


def _operator(caller: str) -> Operator:
    kind = {"agent": PrincipalKind.AGENT, "service": PrincipalKind.SERVICE}[caller]
    return Operator(
        sub=f"{caller}:oldrows",
        raw_jwt="header.payload.signature",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=kind,
    )


async def _edit(op_id: str = _OP, *, tenant_id: uuid.UUID | None = None, **fields: Any) -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            OperationPolicyOverride(
                tenant_id=tenant_id, op_id=op_id, set_by_sub="admin-a", **_FIX, **fields
            )
        )


async def _delete_grant(**fields: Any) -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            SandboxDeleteGrant(
                tenant_id=_TENANT,
                principal_sub="service:oldrows",
                op_id="oldrows.vm.delete",
                connector_id=_CONNECTOR,
                reason="made on 0.49",
                created_by_sub="admin-a",
                **fields,
            )
        )


async def _state() -> list[tuple[Any, ...]]:
    """Every edit and delete grant, with the columns the step may change."""
    async with get_sessionmaker()() as session:
        edits = (await session.execute(select(OperationPolicyOverride))).scalars().all()
        grants = (await session.execute(select(SandboxDeleteGrant))).scalars().all()
        return sorted(
            [
                ("edit", r.op_id, str(r.tenant_id), r.safety_level, r.requires_approval, r.reason)
                for r in edits
            ]
            + [
                ("grant", str(g.id), g.revoked_at, g.revoked_by_sub, g.revoked_reason)
                for g in grants
            ],
            key=repr,
        )


async def _old_and_new_rows() -> None:
    """Rows as 0.49 stores them after the migration, and rows made on 0.50."""
    await _edit("oldrows.vm.on", requires_approval=True)
    await _edit(
        "oldrows.vm.on", tenant_id=_TENANT, safety_level="dangerous", requires_approval=True
    )
    await _edit("oldrows.vm.off", safety_level="caution", requires_approval=False)
    await _edit("oldrows.vm.raised", safety_level="caution", reason="made on 0.50")
    await _edit("oldrows.vm.destructive", safety_level="destructive", reason="made on 0.50")
    await _edit("oldrows.vm.labels", category="compute", labels={"team": "a"})
    await _delete_grant()
    await _delete_grant(
        revoked_at=datetime(2026, 12, 1, tzinfo=UTC),
        revoked_by_sub="admin-a",
        revoked_reason="ended by hand",
    )


async def _edit_of(op_id: str, tenant_id: uuid.UUID | None = None) -> OperationPolicyOverride:
    async with get_sessionmaker()() as session:
        column = OperationPolicyOverride.tenant_id
        where = column.is_(None) if tenant_id is None else column == tenant_id
        return (
            await session.execute(
                select(OperationPolicyOverride).where(OperationPolicyOverride.op_id == op_id, where)
            )
        ).scalar_one()


@pytest.mark.parametrize("caller", ["agent", "service"])
@pytest.mark.parametrize("scope", ["install", "tenant"])
@pytest.mark.asyncio
async def test_an_approval_on_edit_of_0_49_is_raised_and_the_call_is_refused(
    embedding: AsyncMock, caller: str, scope: str
) -> None:
    await _register(embedding)
    await _edit(tenant_id=None if scope == "install" else _TENANT, requires_approval=True)
    missed = await call_operation(_operator(caller), _CALL)

    await convert_old_policy_rows()

    row = await _edit_of(_OP, None if scope == "install" else _TENANT)
    assert (row.safety_level, row.requires_approval) == ("destructive", None)
    assert missed["status"] == "ok"
    assert (await call_operation(_operator(caller), _CALL))["status"] == "denied"


@pytest.mark.asyncio
async def test_old_rows_are_converted_and_rows_of_0_50_stay() -> None:
    await _old_and_new_rows()
    before = await _state()

    await convert_old_policy_rows()

    on = await _edit_of("oldrows.vm.on")
    on_tenant = await _edit_of("oldrows.vm.on", _TENANT)
    off = await _edit_of("oldrows.vm.off")
    assert (on.safety_level, on.requires_approval) == ("destructive", None)
    assert (on_tenant.safety_level, on_tenant.requires_approval) == ("destructive", None)
    assert (off.safety_level, off.requires_approval) == ("caution", None)
    after = await _state()
    stays = [
        r for r in before if r[0] == "edit" and r[1] not in ("oldrows.vm.on", "oldrows.vm.off")
    ]
    assert len(stays) == 3
    assert all(r in after for r in stays)
    grants = [r for r in after if r[0] == "grant"]
    assert sorted(r[3] for r in grants) == ["admin-a", "system:policy-0.50"]
    ended = next(r for r in grants if r[3] == "system:policy-0.50")
    assert ended[2] is not None
    assert ended[4] == "policy model of release 0.50: make it again"
    kept = next(r for r in grants if r[3] == "admin-a")
    assert kept in before


@pytest.mark.asyncio
async def test_a_second_start_changes_nothing() -> None:
    await _old_and_new_rows()
    await convert_old_policy_rows()
    first = await _state()

    await convert_old_policy_rows()

    assert await _state() == first


@pytest.mark.asyncio
async def test_two_starts_at_once_end_in_the_same_state() -> None:
    await _old_and_new_rows()
    await asyncio.gather(convert_old_policy_rows(), convert_old_policy_rows())
    both = await _state()

    await convert_old_policy_rows()

    assert await _state() == both
    assert (await _edit_of("oldrows.vm.on")).safety_level == "destructive"
    assert all(r[2] is not None for r in both if r[0] == "grant")


@pytest.mark.asyncio
async def test_a_failure_stops_the_start(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> Any:
        raise RuntimeError("made-up failure")

    monkeypatch.setattr(old_policy_rows, "get_sessionmaker", broken)

    with pytest.raises(OldPolicyRowsError, match="MEHO stops its start"):
        await convert_old_policy_rows()


def test_the_start_runs_the_step() -> None:
    assert "await convert_old_policy_rows()" in inspect.getsource(main_module._run_lifespan_startup)
