# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A request that decides many operations reads the policy files and each level once.

The policy gate reads the install's and the tenant's stored policy file, and
works out the level in force of the operation, for each decision. Inside
``one_request()`` a request that decides many operations reads each of them
once:

* the policy files once per tenant, for any number of operations and callers;
* the level once per operation and kind of caller, for a call with no target
  and no params; a call with params works its level out every time;

Nothing is kept after the request: the next request sees a changed policy.
Each tenant gets its own files and its own levels, also in one request. The
answers are the ones of single calls.

DB is the autouse per-test SQLite + ``alembic upgrade head``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import delete

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict, TenantPolicy
from meho_backplane.operations._validate import gate_decision
from meho_backplane.operations.card_reads import one_request, remembered
from meho_backplane.operations.decide_call import CallDecision, CallFacts
from meho_backplane.settings import get_settings

from . import test_policy_agent_rules_plan_perf as perf

TENANT = perf.TENANT
OTHER = perf.OTHER
#: An approvals part that names a level MEHO does not know: it cannot be read.
NOT_READABLE: dict[str, Any] = {"approvals": {"levels": {"no-such-level": "Admin"}}}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _person(tenant_id: uuid.UUID, sub: str = "person") -> Operator:
    """A person in the web console: a ``caution`` call runs at once."""
    return Operator(
        sub=sub,
        raw_jwt="header.payload.signature",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
        web_session=True,
    )


def _waits_for(op_id: str) -> dict[str, Any]:
    """A policy file whose operation rule makes *op_id* wait for an Operator."""
    return {"approvals": {"operations": [{"op_id": op_id, "approver": "Operator"}]}}


async def _store(tenant_id: uuid.UUID | None, document: dict[str, Any]) -> None:
    """Store *document* as the policy of *tenant_id* (``None``: the install)."""
    async with get_sessionmaker()() as session, session.begin():
        scope = (
            TenantPolicy.tenant_id.is_(None)
            if tenant_id is None
            else TenantPolicy.tenant_id == tenant_id
        )
        await session.execute(delete(TenantPolicy).where(scope))
        session.add(TenantPolicy(tenant_id=tenant_id, document=document, set_by_sub="fixture"))


async def _rows(count: int, tenant_id: uuid.UUID | None = None) -> list[EndpointDescriptor]:
    rows = [perf._row("perfa", f"perfa.op.{i}", "typed", tenant_id=tenant_id) for i in range(count)]
    await perf._add(rows)
    return rows


async def _decide(
    row: EndpointDescriptor, operator: Operator, params: dict[str, Any] | None = None
) -> CallDecision:
    return await gate_decision(
        CallFacts(
            operator=operator,
            descriptor=row,
            target=None,
            connector_id="perfa-1.x",
            params=params,
            decide_only=True,
        )
    )


def _reads_of(statements: list[str], table: str) -> int:
    return sum(1 for statement in statements if f"FROM {table}" in statement)


async def _decide_all(rows: list[EndpointDescriptor], callers: list[Operator]) -> list[str]:
    """Every decision of *rows* for *callers* in one request; the policy file reads made."""
    with perf._count_reads() as statements, one_request():
        for row in rows:
            for caller in callers:
                await _decide(row, caller)
    return statements


@pytest.mark.asyncio
async def test_one_request_reads_the_policy_files_once_for_many_operations() -> None:
    await _store(None, {"classifications": []})
    await _store(TENANT, {"classifications": []})
    rows = await _rows(40)
    callers = [_person(TENANT, sub=f"person-{i}") for i in range(3)]

    few = await _decide_all(rows[:1], callers[:1])
    many = await _decide_all(rows, callers)

    # One read gets both files, the install's and the tenant's.
    assert _reads_of(few, "tenant_policy") == 1
    assert _reads_of(many, "tenant_policy") == 1


@pytest.mark.asyncio
async def test_one_request_works_out_each_level_once_per_kind_of_caller() -> None:
    rows = await _rows(10)
    callers = [_person(TENANT, sub=f"person-{i}") for i in range(3)]

    statements = await _decide_all(rows, callers)

    # The level reads the operator overrides of the operation: once per operation.
    assert _reads_of(statements, "operation_policy_override") == len(rows)


@pytest.mark.asyncio
async def test_a_call_with_params_works_out_its_level_every_time() -> None:
    (row,) = await _rows(1)
    with perf._count_reads() as statements, one_request():
        for _ in range(3):
            await _decide(row, _person(TENANT), params={"name": "x"})
    assert _reads_of(statements, "operation_policy_override") == 3
    assert _reads_of(statements, "tenant_policy") == 1


@pytest.mark.asyncio
async def test_without_a_request_every_decision_reads_again() -> None:
    (row,) = await _rows(1)
    with perf._count_reads() as statements:
        for _ in range(3):
            await _decide(row, _person(TENANT))
    assert _reads_of(statements, "tenant_policy") == 3
    assert _reads_of(statements, "operation_policy_override") == 3


@pytest.mark.asyncio
async def test_the_next_request_sees_a_changed_policy() -> None:
    (row,) = await _rows(1)
    with one_request():
        before = await _decide(row, _person(TENANT))
    assert before.verdict is PermissionVerdict.AUTO_EXECUTE

    await _store(TENANT, _waits_for(row.op_id))
    with one_request():
        after = await _decide(row, _person(TENANT))
    assert after.verdict is PermissionVerdict.NEEDS_APPROVAL
    assert after.rule == "model:operation_waits"


@pytest.mark.asyncio
async def test_the_next_request_sees_a_changed_level() -> None:
    (row,) = await _rows(1)
    with one_request():
        before = await _decide(row, _person(TENANT))
    assert before.level is not None and before.level.level == "caution"

    await perf._add([perf._override(TENANT, row.op_id, "destructive")])
    with one_request():
        after = await _decide(row, _person(TENANT))
    assert after.level is not None and after.level.level == "destructive"
    assert after.verdict is PermissionVerdict.NEEDS_APPROVAL


@pytest.mark.asyncio
async def test_each_tenant_gets_its_own_files_and_levels_in_one_request() -> None:
    rows = await _rows(3)
    other_rows = await _rows(3, tenant_id=OTHER)
    await _store(OTHER, _waits_for("perfa.op.1"))
    await perf._add([perf._override(OTHER, "perfa.op.2", "destructive")])

    alone = [await _decide(row, _person(TENANT)) for row in rows]
    other_alone = [await _decide(row, _person(OTHER)) for row in rows + other_rows]
    with one_request():
        together = [await _decide(row, _person(TENANT)) for row in rows]
        other_together = [await _decide(row, _person(OTHER)) for row in rows + other_rows]

    assert together == alone
    assert other_together == other_alone
    assert [d.verdict for d in together] == [PermissionVerdict.AUTO_EXECUTE] * 3
    # The other tenant's operation rule and override count only for it, on its own rows too.
    assert [d.rule for d in other_together[3:]] == [
        "model:person_runs_caution",
        "model:operation_waits",
        "model:destructive_waits",
    ]


@pytest.mark.asyncio
async def test_a_policy_that_cannot_be_read_makes_every_call_wait_in_one_request() -> None:
    rows = await _rows(3)
    await _store(TENANT, NOT_READABLE)
    with one_request():
        decisions = [await _decide(row, _person(TENANT)) for row in rows]
    assert {d.verdict for d in decisions} == {PermissionVerdict.NEEDS_APPROVAL}
    assert {d.rule for d in decisions} == {"model:policy_not_readable_waits"}


@pytest.mark.asyncio
async def test_a_failed_read_is_not_kept() -> None:
    calls = 0

    async def load() -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("database not reachable")
        return "read"

    with one_request():
        with pytest.raises(RuntimeError):
            await remembered(("k",), load)
        assert await remembered(("k",), load) == "read"
        assert await remembered(("k",), load) == "read"
    assert calls == 2


@pytest.mark.asyncio
async def test_an_inner_request_keeps_the_answers_of_the_outer_one() -> None:
    calls = 0

    async def load() -> int:
        nonlocal calls
        calls += 1
        return calls

    with one_request():
        assert await remembered(("k",), load) == 1
        with one_request():
            assert await remembered(("k",), load) == 1
        assert await remembered(("k",), load) == 1
    assert await remembered(("k",), load) == 2
