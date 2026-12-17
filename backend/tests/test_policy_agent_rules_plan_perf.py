# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The import card of a policy file reads the database a fixed number of times.

The card asks the policy gate about every operation a tenant can see. Before,
each question read the database: the overrides, the steps of a multi-step
operation, the grants and the read scope of a service login, the code of a
connector. With 10,000 operations a check of a 20-line file took minutes.

* A preview of a file reads the database the same number of times for 500
  operations and for twice as many, also under a change ticket
  (``Meho-Work-Ref``). The tests count reads, not seconds. The stored
  policy files are read at most twice, for any number of operations.
* The answers are the same as with one read per question, for two tenants
  with their own overrides, their own copy of a connector and a read scope.
* ``POST /api/v1/policy/validate`` and ``POST /api/v1/policy/explain`` with
  a file do not work out the run lists; their answers stay the same.
* The gate's info lines are left out of the log while the card runs; a
  single call still logs its line.
* The card gives the event loop a turn every 250 operations.
* A file with a mistake works out no card.

DB is the autouse per-test SQLite + ``alembic upgrade head``.
"""

from __future__ import annotations

import asyncio
import dataclasses
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
import structlog
from fastapi.testclient import TestClient
from sqlalchemy import delete, event

from meho_backplane.db.engine import get_engine, get_sessionmaker
from meho_backplane.db.models import (
    EndpointDescriptor,
    OperationPolicyOverride,
    PermissionVerdict,
    RunApproval,
    ServicePrincipalReadScope,
    TenantPolicy,
)
from meho_backplane.logging import drop_quiet_info_lines, quiet_info_lines
from meho_backplane.operations import card_reads as card_reads_module
from meho_backplane.operations import decide_call
from meho_backplane.operations._audit import work_ref_var
from meho_backplane.operations._validate import gate_decision
from meho_backplane.operations.call_level import call_level
from meho_backplane.operations.card_reads import (
    NOT_LOADED,
    card_overrides,
    card_reads,
    card_usable_row,
    remembered,
)
from meho_backplane.operations.decide_call import CallFacts, PolicyDocuments
from meho_backplane.operations.governed_subops import _REGISTRY, register_governed_subops
from meho_backplane.operations.op_policy import OpKey, load_overrides
from meho_backplane.policy import agent_rules_plan
from meho_backplane.policy.explain_asker import WHAT_IF_SUB
from meho_backplane.policy.service import build_plan, builtin_install_document

from . import _agent_rules_helpers as a
from . import _install_limits_helpers as h
from ._install_limits_helpers import (
    client_fixture,  # noqa: F401
    embedding_fixture,  # noqa: F401
    switch_on_fixture,  # noqa: F401
)
from ._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)

TENANT = h.TENANT
OTHER = uuid.UUID("00000000-0000-4000-8000-00000000b004")
HANDLER = "tests._install_limits_helpers._handler"
#: Personal and service agent rules.
FILE = (
    a.FILE_A + "  - name: svc\n"
    "    caller: service_agent\n"
    "    roles: [Admin, Operator, Reader]\n"
    "    up_to: dangerous\n"
)
#: The most reads one preview may make, for any number of operations.
MAX_READS = 15
_FACTS: dict[str, Any] = {
    "credential": "none",
    "changes_rights": False,
    "caller_address": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
    "deletes": False,
    "cannot_be_undone": False,
}


def _row(
    product: str,
    op_id: str,
    kind: str,
    *,
    level: str = "caution",
    handler: str = HANDLER,
    tenant_id: uuid.UUID | None = None,
) -> EndpointDescriptor:
    now = datetime.now(UTC)
    ingested = kind == "ingested"
    return EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        product=product,
        version="1.x",
        impl_id=product,
        op_id=op_id,
        summary="Made-up operation.",
        description="Made-up operation.",
        tags=[],
        parameter_schema={"type": "object"},
        response_schema=None,
        llm_instructions=None,
        is_enabled=True,
        embedding=[0.1] * 384,
        custom_description=None,
        custom_notes=None,
        created_at=now,
        updated_at=now,
        source_kind=kind,
        handler_ref=None if ingested else handler,
        method="GET" if ingested else None,
        path="/thing" if ingested else None,
        safety_level=level,
        requires_approval=False,
        # An imported operation that nobody confirmed leaves its facts out.
        effect=None if ingested else "change",
        **({} if ingested else _FACTS),
    )


def _override(tenant_id: uuid.UUID | None, op_id: str, level: str) -> OperationPolicyOverride:
    return OperationPolicyOverride(
        tenant_id=tenant_id,
        product="perfa",
        version="1.x",
        impl_id="perfa",
        op_id=op_id,
        safety_level=level,
        set_by_sub="fixture",
    )


async def _add(rows: list[Any]) -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add_all(rows)


async def _ops(start: int, count: int) -> None:
    """*count* operations of each kind, from number *start*."""
    rows: list[Any] = []
    for i in range(start, start + count):
        rows.append(_row("perfa", f"perfa.op.{i}", "typed"))
        rows.append(_row("perfb", f"perfb.op.{i}", "ingested", level="safe"))
        rows.append(_row("perfdead", f"perfdead.op.{i}", "typed", handler="nowhere.gone.fn"))
    await _add(rows)


@pytest.fixture(name="catalog")
def catalog_fixture() -> Iterator[None]:
    """The step lists of the made-up multi-step operations, removed after the test."""
    names: list[str] = []
    for i in range(30):
        name = f"perfa.multi.{i}"
        names.append(name)
        steps: tuple[str, ...] = (f"perfa.op.{i}", f"perfa.op.{i + 1}")
        if i == 0:
            steps += ("perfx.step",)  # a step another connector declares too
        register_governed_subops(composite_op_id=name, connector_id="perfa-1.x", sub_op_ids=steps)
    register_governed_subops(
        composite_op_id="perfa.multi.0", connector_id="perfx-1.x", sub_op_ids=("perfx.step",)
    )
    # A step whose code is missing: the multi-step operation runs nothing.
    register_governed_subops(
        composite_op_id="perfa.multi.1", connector_id="perfdead-1.x", sub_op_ids=("perfdead.op.0",)
    )
    yield
    for name in names:
        _REGISTRY.pop(name, None)


async def _seed(embedding: AsyncMock) -> None:
    """Over 500 operations the tenant can use, of four kinds, and a second tenant."""
    await h.setup_ops(embedding)
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(delete(TenantPolicy))
    await h.store_install(
        {
            "classifications": [],
            "limits": {"personal_agent": "dangerous", "service_agent": "dangerous"},
        }
    )
    await _ops(0, 250)
    multi = [_row("perfa", f"perfa.multi.{i}", "composite") for i in range(30)]
    await _add(
        [
            *multi,
            _row("perfx", "perfx.step", "typed"),
            # The second tenant's own copy of connector perfa: only 20 operations.
            *(_row("perfa", f"perfa.op.{i}", "typed", tenant_id=OTHER) for i in range(20)),
            _override(TENANT, "perfa.op.3", "destructive"),
            _override(OTHER, "perfa.op.4", "destructive"),
            _override(None, "perfa.op.5", "dangerous"),
            # The what-if login of the second tenant has a read scope with no "no target".
            ServicePrincipalReadScope(
                tenant_id=OTHER,
                principal_sub=WHAT_IF_SUB,
                entries=[{"target_name_pattern": "some-other-system"}],
                set_by_sub="fixture",
                set_at=datetime.now(UTC),
            ),
        ]
    )


@contextmanager
def _count_reads() -> Iterator[list[str]]:
    statements: list[str] = []

    def record(*args: Any) -> None:
        statements.append(args[2])

    engine = get_engine().sync_engine
    event.listen(engine, "before_cursor_execute", record)
    try:
        yield statements
    finally:
        event.remove(engine, "before_cursor_execute", record)


async def _preview(tenant_id: uuid.UUID, content: str = FILE, **kwargs: Any) -> Any:
    async with get_sessionmaker()() as session:
        return await build_plan(
            session,
            scope="tenant",
            tenant_id=tenant_id,
            content=content.encode(),
            custom_policy=True,
            **kwargs,
        )


def _ops_of(items: list[dict[str, str]], connector: str) -> set[str]:
    return {item["op_id"] for item in items if item["connector_id"] == connector}


@pytest.mark.asyncio
@pytest.mark.usefixtures("catalog")
async def test_a_preview_reads_the_same_number_of_times_for_twice_the_operations(
    embedding: AsyncMock,
) -> None:
    await _seed(embedding)
    # A step the tenant may not use adds the reads that say why, once per step.
    unusable = _REGISTRY["perfa.multi.1"].pop("perfdead-1.x")
    with _count_reads() as reads:
        plan = await _preview(TENANT)
    assert plan.mistakes == []
    assert len(plan.diff["runs_at_once"]["Admin"]) > 250
    assert len(reads) <= MAX_READS, "\n".join(r[:150] for r in reads)

    _REGISTRY["perfa.multi.1"]["perfdead-1.x"] = unusable
    with _count_reads() as with_step:
        await _preview(TENANT)
    await _ops(250, 250)
    with _count_reads() as more:
        bigger = await _preview(TENANT)
    assert len(bigger.diff["runs_at_once"]["Admin"]) > 500
    assert len(more) == len(with_step)


@pytest.mark.asyncio
@pytest.mark.usefixtures("catalog")
async def test_a_preview_reads_each_policy_file_once(embedding: AsyncMock) -> None:
    await _seed(embedding)
    async with get_sessionmaker()() as session, session.begin():
        session.add(TenantPolicy(tenant_id=TENANT, document={}, set_by_sub="fixture"))
    with _count_reads() as reads:
        plan = await _preview(TENANT)
    await _ops(250, 250)
    with _count_reads() as more:
        bigger = await _preview(TENANT)
    assert plan.mistakes == [] and bigger.mistakes == []
    policy_reads = [r for r in reads if "FROM tenant_policy" in r]
    # The card's own read of the two files, and the read of the gate's approve rule.
    assert len(policy_reads) <= 2, "\n".join(r[:150] for r in policy_reads)
    assert len([r for r in more if "FROM tenant_policy" in r]) == len(policy_reads)


@pytest.mark.asyncio
@pytest.mark.usefixtures("catalog")
async def test_the_answers_are_the_same_as_with_one_read_per_question(
    embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _seed(embedding)
    batched = {tenant: (await _preview(tenant)).diff for tenant in (TENANT, OTHER)}

    @asynccontextmanager
    async def one_read_per_question(*_args: Any) -> AsyncIterator[None]:
        yield

    monkeypatch.setattr(agent_rules_plan, "card_reads", one_read_per_question)
    with _count_reads() as reads:
        single = {tenant: (await _preview(tenant)).diff for tenant in (TENANT, OTHER)}
    assert len(reads) > 1000  # the old way: one read per question
    assert batched == single


@pytest.mark.asyncio
@pytest.mark.usefixtures("catalog")
async def test_each_tenant_gets_its_own_overrides_rows_and_read_scope(
    embedding: AsyncMock,
) -> None:
    await _seed(embedding)
    mine = (await _preview(TENANT)).diff
    other = (await _preview(OTHER)).diff

    admin = _ops_of(mine["runs_at_once"]["Admin"], "perfa-1.x")
    assert "perfa.op.3" not in admin  # this tenant's override: destructive waits
    assert {"perfa.op.4", "perfa.op.150"} <= admin
    raised = [i for i in mine["runs_at_once"]["Admin"] if i["op_id"] == "perfa.op.5"]
    assert [i["risk"] for i in raised] == ["dangerous"]  # the install's override
    # A step whose code is missing: the multi-step operation runs nothing.
    assert "perfa.multi.1" not in admin and "perfa.multi.10" in admin
    assert not _ops_of(mine["runs_at_once"]["Admin"], "perfdead-1.x")
    assert _ops_of(mine["service_agent_runs_at_once"]["Admin"], "perfa-1.x")

    other_admin = _ops_of(other["runs_at_once"]["Admin"], "perfa-1.x")
    assert "perfa.op.4" not in other_admin and "perfa.op.3" in other_admin
    # Its own copy of the connector has 20 operations; no built-in one counts.
    assert {op for op in other_admin if op.startswith("perfa.op.")} == {
        f"perfa.op.{i}" for i in range(20) if i != 4
    }
    # Its read scope has no "no target" entry: no service login call runs at once.
    assert other["service_agent_runs_at_once"] == {"Reader": [], "Operator": [], "Admin": []}


@pytest.mark.asyncio
@pytest.mark.usefixtures("catalog")
async def test_the_card_gives_the_answer_of_a_single_call(embedding: AsyncMock) -> None:
    await _seed(embedding)
    plan = await _preview(TENANT)
    async with get_sessionmaker()() as session:
        for op_id, listed in (("perfa.op.7", True), ("perfa.op.3", False)):
            row = await session.get(
                EndpointDescriptor,
                next(
                    r.id
                    for r in await agent_rules_plan._visible_rows(session, TENANT)
                    if r.op_id == op_id
                ),
            )
            assert row is not None
            level = await call_level(TENANT, row, None, machine=False, session=session)
            decision = await gate_decision(
                CallFacts(
                    operator=agent_rules_plan._personal_agent(TENANT, "Admin"),
                    descriptor=row,
                    target=None,
                    connector_id="perfa-1.x",
                    decide_only=True,
                    documents=PolicyDocuments(
                        await h.stored_install() or builtin_install_document(),
                        plan.document,
                    ),
                    level=level,
                )
            )
            runs = decision.verdict is PermissionVerdict.AUTO_EXECUTE
            assert runs is listed
            assert (op_id in _ops_of(plan.diff["runs_at_once"]["Admin"], "perfa-1.x")) is listed


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_validate_works_out_no_run_lists_and_keeps_its_answer(
    client: TestClient, embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    key = make_rsa_keypair("kid-agents-plan-perf")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        preview = h.post(client, "import", a.tenant_admin(key), a.FILE_A, preview="true")

        async def not_asked(*_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("validate worked out the run lists")

        monkeypatch.setattr(agent_rules_plan, "_runs_at_once", not_asked)
        checked = h.post(client, "validate", a.tenant_admin(key), a.FILE_A)
        bad = h.post(client, "validate", a.tenant_admin(key), "policy: v1\nagents: [1\n")
    assert preview.status_code == 200, preview.text
    assert "runs_at_once" in preview.json()["diff"]
    assert checked.status_code == 200, checked.text
    body = checked.json()
    assert (body["ok"], body["mistakes"]) == (preview.json()["ok"], preview.json()["mistakes"])
    assert body["warnings"] == preview.json()["warnings"]
    assert bad.status_code == 200, bad.text
    assert bad.json()["ok"] is False and bad.json()["mistakes"]


@pytest.mark.asyncio
async def test_a_plan_without_the_run_lists_keeps_the_install_warnings(
    embedding: AsyncMock,
) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(
                tenant_id=OTHER,
                document={
                    "agents": [
                        {
                            "name": "x",
                            "caller": "personal_agent",
                            "roles": ["Admin"],
                            "up_to": "dangerous",
                        }
                    ]
                },
                set_by_sub="fixture",
            )
        )
    lowered = "policy: v1\nclassifications: []\nlimits: {personal_agent: safe}\n"
    plans = []
    for runs in (True, False):
        async with get_sessionmaker()() as session:
            plans.append(
                await build_plan(
                    session,
                    scope="install",
                    tenant_id=None,
                    content=lowered.encode(),
                    custom_policy=True,
                    runs_at_once=runs,
                )
            )
    assert plans[0].warnings and plans[0].warnings == plans[1].warnings
    assert plans[0].mistakes == plans[1].mistakes


@pytest.mark.asyncio
@pytest.mark.usefixtures("catalog")
async def test_a_file_with_a_mistake_works_out_no_card(embedding: AsyncMock) -> None:
    await _seed(embedding)
    with _count_reads() as reads:
        plan = await _preview(TENANT, content="policy: v1\nagents:\n  - name: [\n")
    assert plan.mistakes
    assert plan.diff is None
    assert len(reads) <= 3


@pytest.mark.asyncio
@pytest.mark.usefixtures("catalog")
async def test_the_card_logs_no_line_per_question(
    embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _seed(embedding)
    recorder = structlog.testing.CapturingLogger()
    monkeypatch.setattr(
        decide_call,
        "_log",
        structlog.wrap_logger(recorder, processors=[drop_quiet_info_lines, lambda *a: a[2]]),
    )
    plan = await _preview(TENANT)
    assert plan.diff["runs_at_once"]["Admin"]
    assert [c for c in recorder.calls if c.args == ("policy_gate_decided",)] == []

    async with get_sessionmaker()() as session:
        rows = await agent_rules_plan._visible_rows(session, TENANT)
    (row,) = [r for r in rows if r.op_id == "perfa.op.7"]
    await gate_decision(
        CallFacts(
            operator=agent_rules_plan._personal_agent(TENANT, "Admin"),
            descriptor=row,
            target=None,
            connector_id="perfa-1.x",
            decide_only=True,
        )
    )
    assert len([c for c in recorder.calls if c.kwargs.get("op_id") == "perfa.op.7"]) == 1


def test_quiet_lines_drop_info_and_keep_warnings() -> None:
    recorder = structlog.testing.CapturingLogger()
    log = structlog.wrap_logger(recorder, processors=[drop_quiet_info_lines, lambda *a: a[2]])
    with quiet_info_lines():
        log.debug("dropped")
        log.info("dropped")
        log.warning("kept")
        log.error("kept too")
    log.info("kept after")
    assert [c.method_name for c in recorder.calls] == ["warning", "error", "info"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("catalog")
async def test_the_card_gives_the_event_loop_a_turn(
    embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _seed(embedding)
    async with get_sessionmaker()() as session:
        rows = await agent_rules_plan._visible_rows(session, TENANT)
    assert len(rows) >= 500
    turns: list[float] = []

    async def sleep(delay: float) -> None:
        turns.append(delay)
        await asyncio.sleep(delay)

    monkeypatch.setattr(agent_rules_plan, "asyncio", SimpleNamespace(sleep=sleep))
    await _preview(TENANT)
    assert turns == [0] * ((len(rows) - 1) // agent_rules_plan._ROWS_PER_TURN)


@pytest.mark.asyncio
async def test_the_loaded_reads_answer_only_their_own_tenant() -> None:
    row = _row("perfa", "perfa.op.1", "typed")
    twice = [_row("perfa", "perfa.op.2", "typed"), _row("perfa", "perfa.op.2", "typed")]
    await _add(
        [_override(TENANT, "perfa.op.1", "dangerous"), _override(OTHER, "perfa.op.1", "safe")]
    )
    loads = 0

    async def load() -> int:
        nonlocal loads
        loads += 1
        return loads

    assert await remembered(("k",), load) == 1
    assert await remembered(("k",), load) == 2  # no card open: read every time
    async with get_sessionmaker()() as session, card_reads(session, TENANT, [row, *twice]):
        loaded = card_overrides(TENANT) or {}
        assert [o.tenant_id for o in loaded[("perfa", "1.x", "perfa", "perfa.op.1")]] == [TENANT]
        assert card_overrides(OTHER) is None
        assert card_usable_row(TENANT, "perfa", "1.x", "perfa", "perfa.op.1") is row
        assert card_usable_row(TENANT, "perfa", "1.x", "perfa", "perfa.op.9") is None
        assert card_usable_row(OTHER, "perfa", "1.x", "perfa", "perfa.op.1") is NOT_LOADED
        # Two rows for one operation: the database answers, as before.
        assert card_usable_row(TENANT, "perfa", "1.x", "perfa", "perfa.op.2") is NOT_LOADED
        assert await remembered(("k",), load) == 3
        assert await remembered(("k",), load) == 3
    assert card_reads_module._CURRENT.get() is None
    assert card_overrides(TENANT) is None


@contextmanager
def _change_ticket(work_ref: str) -> Iterator[None]:
    token = work_ref_var.set(work_ref)
    try:
        yield
    finally:
        work_ref_var.reset(token)


async def _revoked_run_approval(tenant_id: uuid.UUID, work_ref: str) -> None:
    """A run approval of the what-if login that lists an operation but covers no call."""
    now = datetime.now(UTC)
    await _add(
        [
            RunApproval(
                tenant_id=tenant_id,
                principal_sub=WHAT_IF_SUB,
                work_ref=work_ref,
                entries=[{"connector_id": "perfb-1.x", "op_id": "perfb.op.1"}],
                reason="test: a run approval of another tenant",
                requested_at=now,
                expires_at=now + timedelta(hours=1),
                approved_at=now,
                approved_by_sub="person-approver",
                approver_role="Admin",
                approver_relation="any_agent",
                revoked_at=now,
                revoked_by_sub="person-approver",
                revoked_reason="test",
            )
        ]
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("catalog")
async def test_a_preview_under_a_change_ticket_reads_a_fixed_number_of_times(
    embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _seed(embedding)
    # The second tenant has a run approval under the same ticket; this tenant has none.
    await _revoked_run_approval(OTHER, "CHG-1")
    with _count_reads() as no_ticket:
        await _preview(TENANT)
    with _change_ticket("CHG-1"):
        with _count_reads() as reads:
            plan = await _preview(TENANT)
        assert len(plan.diff["service_agent_runs_at_once"]["Admin"]) > 250
        # One more read: does the what-if login have a run approval under the ticket?
        assert len(reads) == len(no_ticket) + 1, "\n".join(r[:150] for r in reads)
        unusable = _REGISTRY["perfa.multi.1"].pop("perfdead-1.x")
        with _count_reads() as fewer:
            await _preview(TENANT)
        _REGISTRY["perfa.multi.1"]["perfdead-1.x"] = unusable
        assert len(fewer) <= MAX_READS, "\n".join(r[:150] for r in fewer)
        batched = {tenant: (await _preview(tenant)).diff for tenant in (TENANT, OTHER)}

        @asynccontextmanager
        async def one_read_per_question(*_args: Any) -> AsyncIterator[None]:
            yield

        with monkeypatch.context() as patch:
            patch.setattr(agent_rules_plan, "card_reads", one_read_per_question)
            single = {tenant: (await _preview(tenant)).diff for tenant in (TENANT, OTHER)}
        assert batched == single

        await _ops(250, 250)
        with _count_reads() as more:
            await _preview(TENANT)
    assert len(more) == len(reads)


@pytest.mark.asyncio
async def test_a_tenant_with_no_operations_gets_empty_lists() -> None:
    await h.store_install(
        {
            "classifications": [],
            "limits": {"personal_agent": "dangerous", "service_agent": "dangerous"},
        }
    )
    async with get_sessionmaker()() as session:
        assert await agent_rules_plan._visible_rows(session, TENANT) == []
    with _count_reads() as reads:
        plan = await _preview(TENANT)
    assert plan.mistakes == []
    empty = {"Reader": [], "Operator": [], "Admin": []}
    assert plan.diff["runs_at_once"] == empty
    assert plan.diff["service_agent_runs_at_once"] == empty
    assert len(reads) <= MAX_READS


@pytest.mark.asyncio
@pytest.mark.usefixtures("catalog")
async def test_each_listed_operation_runs_by_the_gate_alone(embedding: AsyncMock) -> None:
    await _seed(embedding)
    plan = await _preview(TENANT)
    before = PolicyDocuments(await h.stored_install() or builtin_install_document(), None)
    after = before._replace(tenant=plan.document)
    expected: set[tuple[str, str]] = set()
    async with get_sessionmaker()() as session:
        rows = await agent_rules_plan._visible_rows(session, TENANT)
        for row in rows:
            level = await call_level(TENANT, row, None, machine=False, session=session)
            facts = CallFacts(
                operator=agent_rules_plan._personal_agent(TENANT, "Admin"),
                descriptor=row,
                target=None,
                connector_id=agent_rules_plan.connector_id_of(row),
                decide_only=True,
                documents=after,
                level=level,
            )
            runs = (await gate_decision(facts)).verdict is PermissionVerdict.AUTO_EXECUTE
            ran = (
                await gate_decision(dataclasses.replace(facts, documents=before))
            ).verdict is PermissionVerdict.AUTO_EXECUTE
            if runs and not ran:
                expected.add((facts.connector_id, row.op_id))
    listed = {(i["connector_id"], i["op_id"]) for i in plan.diff["runs_at_once"]["Admin"]}
    assert listed == expected
    assert len(listed) > 250


@pytest.mark.asyncio
async def test_overrides_for_many_connectors_load_in_parts() -> None:
    keys = [OpKey(f"many{i}", "1.x", f"many{i}", f"many{i}.op") for i in range(600)]
    await _add(
        [
            OperationPolicyOverride(
                tenant_id=tenant,
                product=key.product,
                version=key.version,
                impl_id=key.impl_id,
                op_id=key.op_id,
                safety_level="dangerous",
                set_by_sub="fixture",
            )
            for i, key in enumerate(keys)
            for tenant in ((TENANT,) if i % 2 else (OTHER,))
        ]
    )
    async with get_sessionmaker()() as session:
        with _count_reads() as reads:
            found = await load_overrides(session, tenant_id=TENANT, keys=keys)
    assert len(reads) == 3  # 600 connectors, 250 in each read
    assert set(found) == {key for i, key in enumerate(keys) if i % 2}
    assert all(row.tenant_id == TENANT for rows in found.values() for row in rows)


@pytest.mark.asyncio
async def test_a_loaded_row_of_another_tenant_is_never_used() -> None:
    mine = _row("perfa", "perfa.op.1", "typed", tenant_id=TENANT)
    foreign = _row("perfa", "perfa.op.2", "typed", tenant_id=OTHER)
    await _add([_override(OTHER, "perfa.op.1", "safe")])
    async with get_sessionmaker()() as session, card_reads(session, TENANT, [mine, foreign]):
        assert card_usable_row(TENANT, "perfa", "1.x", "perfa", "perfa.op.1") is mine
        assert card_usable_row(TENANT, "perfa", "1.x", "perfa", "perfa.op.2") is NOT_LOADED
        assert card_overrides(TENANT) == {}
        found = await load_overrides(
            session, tenant_id=TENANT, keys=[OpKey("perfa", "1.x", "perfa", "perfa.op.1")]
        )
        assert found == {}


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_explain_with_a_file_works_out_no_run_lists(
    client: TestClient, embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    await h.setup_ops(embedding)
    await a.set_limit("dangerous")
    key = make_rsa_keypair("kid-agents-plan-perf-explain")

    async def not_asked(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("explain worked out the run lists")

    monkeypatch.setattr(agent_rules_plan, "_runs_at_once", not_asked)
    body = {
        "connector_id": "inslim-1.x",
        "op_id": "inslim.vm.restart",
        "me": True,
        "file": a.FILE_A,
    }
    headers = {"Authorization": f"Bearer {a.tenant_admin(key)}"}
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        answer = client.post("/api/v1/policy/explain", json=body, headers=headers)
        bad = client.post(
            "/api/v1/policy/explain",
            json={**body, "file": "policy: v1\nagents: [1\n"},
            headers=headers,
        )
    assert answer.status_code == 200, answer.text
    assert bad.status_code == 422, bad.text
    assert bad.json()["detail"]["mistakes"]
