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
from typing import Any, cast

import pytest
from sqlalchemy import delete

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict, Target, TenantPolicy
from meho_backplane.operations._validate import gate_decision
from meho_backplane.operations.card_reads import one_request, remembered
from meho_backplane.operations.credential_read import raise_descriptor_for_reveal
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


def _service(tenant_id: uuid.UUID, sub: str = "svc") -> Operator:
    """A machine caller (service login): an open root-shell row gets a higher level."""
    return Operator(
        sub=sub,
        raw_jwt="header.payload.signature",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
        web_session=False,
    )


async def _decide(
    row: EndpointDescriptor,
    operator: Operator,
    params: dict[str, Any] | None = None,
    target: Target | None = None,
) -> CallDecision:
    return await gate_decision(
        CallFacts(
            operator=operator,
            descriptor=row,
            target=target,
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


@pytest.mark.asyncio
async def test_an_in_memory_raise_on_a_stored_row_does_not_reuse_the_unraised_level() -> None:
    row = perf._row("vault", "vault.kv.read", "typed")
    row.safety_level = "safe"
    row.code_safety_level = "safe"
    row.requires_approval = False
    row.code_requires_approval = False
    await perf._add([row])

    raised = EndpointDescriptor(
        id=row.id,
        tenant_id=row.tenant_id,
        product=row.product,
        version=row.version,
        impl_id=row.impl_id,
        op_id=row.op_id,
        source_kind=row.source_kind,
        safety_level=row.safety_level,
        code_safety_level=row.code_safety_level,
        requires_approval=row.requires_approval,
        code_requires_approval=row.code_requires_approval,
        op_class=row.op_class,
        is_enabled=True,
    )
    raise_descriptor_for_reveal(raised, reveal_secret=True)

    with one_request():
        plain = await _decide(row, _person(TENANT))
        secret = await _decide(raised, _person(TENANT))

    assert plain.level is not None and plain.level.level == "safe"
    assert secret.level is not None and secret.level.level == "dangerous"
    assert secret.verdict is PermissionVerdict.NEEDS_APPROVAL

    # A detached copy marked with credential_call also bypasses the unraised cache entry.
    cred_copy = EndpointDescriptor(
        id=row.id,
        tenant_id=row.tenant_id,
        product=row.product,
        version=row.version,
        impl_id=row.impl_id,
        op_id=row.op_id,
        source_kind=row.source_kind,
        safety_level=row.safety_level,
        code_safety_level=row.code_safety_level,
        requires_approval=row.requires_approval,
        code_requires_approval=row.code_requires_approval,
        op_class=row.op_class,
        is_enabled=True,
    )
    cast("Any", cred_copy).credential_call = True
    with perf._count_reads() as statements, one_request():
        await _decide(row, _person(TENANT))
        await _decide(cred_copy, _person(TENANT))
    assert _reads_of(statements, "operation_policy_override") == 2


@pytest.mark.asyncio
async def test_person_and_machine_callers_get_distinct_levels_on_an_open_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from meho_backplane.operations import call_level as call_level_mod

    open_row = perf._row("perfa", "perfa.open.shell", "typed")
    open_row.safety_level = "caution"
    open_row.code_safety_level = "caution"
    open_row.effect = None
    open_row.writes = True
    await perf._add([open_row])
    monkeypatch.setattr(call_level_mod, "is_root_shell", lambda op_id: op_id == "perfa.open.shell")

    with perf._count_reads() as statements, one_request():
        human_decision = await _decide(open_row, _person(TENANT, sub="person-1"))
        human_again = await _decide(open_row, _person(TENANT, sub="person-2"))
        svc_decision = await _decide(open_row, _service(TENANT, sub="svc-1"))
        svc_again = await _decide(open_row, _service(TENANT, sub="svc-2"))

    assert human_decision.level is not None and human_decision.level.level == "caution"
    assert human_again.level == human_decision.level
    assert svc_decision.level is not None and svc_decision.level.level == "dangerous"
    assert svc_again.level == svc_decision.level
    assert _reads_of(statements, "operation_policy_override") == 2


@pytest.mark.asyncio
async def test_a_high_risk_target_does_not_reuse_a_targetless_cached_level() -> None:
    row = perf._row("perfa", "perfa.rights.0", "typed")
    row.effect = "change"
    row.changes_rights = True
    row.safety_level = "caution"
    row.code_safety_level = "caution"
    await perf._add([row])
    high_risk_target = Target(
        id=uuid.uuid4(),
        tenant_id=TENANT,
        name="prod-core",
        product="perfa",
        host="prod.example.invalid",
        high_risk=True,
        high_risk_source="admin",
    )

    with perf._count_reads() as statements, one_request():
        without_target = await _decide(row, _person(TENANT))
        with_target = await _decide(row, _person(TENANT), target=high_risk_target)

    assert without_target.level is not None and without_target.level.level == "caution"
    assert with_target.level is not None and with_target.level.level == "destructive"
    assert _reads_of(statements, "operation_policy_override") == 2


@pytest.mark.asyncio
async def test_an_in_memory_row_without_id_is_not_cached() -> None:
    in_memory = perf._row("perfa", "perfa.step.0", "typed")
    in_memory.id = None

    with perf._count_reads() as statements, one_request():
        for _ in range(3):
            await _decide(in_memory, _person(TENANT))

    assert _reads_of(statements, "operation_policy_override") == 3
    assert _reads_of(statements, "tenant_policy") == 1


@pytest.mark.asyncio
async def test_an_unreadable_install_policy_makes_every_call_wait_in_one_request() -> None:
    rows = await _rows(3)
    await _store(None, NOT_READABLE)
    with one_request():
        decisions = [await _decide(row, _person(TENANT)) for row in rows]
    assert {d.verdict for d in decisions} == {PermissionVerdict.NEEDS_APPROVAL}
    assert {d.rule for d in decisions} == {"model:policy_not_readable_waits"}
