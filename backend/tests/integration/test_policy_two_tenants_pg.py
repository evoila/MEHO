# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Real-Postgres check: the policy of one tenant never reaches the other.

Two tenants live in one database, under one install policy file.

* Tenant A has agent rules (one of them names a connector), an operation
  whose risk level the tenant raised, a standing grant and a run approval
  for its service login. Its calls follow these rules.
* Tenant B has a stored ``approvals`` part that MEHO cannot read. That part
  counts as the strictest part there could be, so every call of tenant B
  waits for a person, also a ``safe`` read.

The tests ask the policy gate (``gate_decision``), the one place every call
asks. They check that nothing of tenant A changes an answer of tenant B,
and that tenant B makes tenant A no stricter. Only the install file's
outer limits count for both. The last two tests check the install plan:
when the install file lowers the limits, the plan names exactly the tenant
whose stored rules are above the new limit.

Without Docker the ``async_pg_url`` fixture skips the tests; CI runs them.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import delete, select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    EndpointDescriptor,
    OperationPolicyOverride,
    PermissionVerdict,
    RunApproval,
    ServicePrincipalGrant,
    TenantPolicy,
)
from meho_backplane.operations import register_typed_operation
from meho_backplane.operations._audit import work_ref_var
from meho_backplane.operations._validate import gate_decision
from meho_backplane.operations.decide_call import CallDecision, CallFacts
from meho_backplane.policy.model import POLICY_NOT_READABLE_WAITS
from meho_backplane.policy.service import build_plan
from tests._grant_rows import seed_grant_row
from tests._hard_to_undo_helpers import add_connector, finish, start

# ``pg_engine`` points the sessionmaker at the Postgres container and
# seeds the two tenant rows below.
from .conftest import pg_engine  # noqa: F401 — pytest-discovered fixture

pytestmark = pytest.mark.asyncio

#: The two tenants the ``pg_engine`` fixture seeds.
TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")

_PRODUCT = {"product": "twoten", "version": "1.x", "impl_id": "twoten"}
_CONNECTOR = "twoten-1.x"

#: One service login name in both tenants, so only the tenant tells them apart.
_SERVICE = "svc:two-tenant-bot"
_WORK_REF = "run-two-tenants"

_READ = "twoten.box.read"  # safe
_PEEK = "twoten.box.peek"  # safe; tenant A raises it to dangerous
_RESTART = "twoten.box.restart"  # caution
_STOP = "twoten.box.stop"  # dangerous; tenant A has a standing grant for it
_DRAIN = "twoten.box.drain"  # dangerous; tenant A has a run approval for it

#: The nine facts, all said, so the level is the registered level.
_NONE: dict[str, Any] = {
    "credential": "none",
    "changes_rights": False,
    "caller_address": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
    "deletes": False,
    "cannot_be_undone": False,
}
_OPS: dict[str, tuple[str, dict[str, Any]]] = {
    _READ: ("safe", {**_NONE, "effect": "read"}),
    _PEEK: ("safe", {**_NONE, "effect": "read"}),
    _RESTART: ("caution", {**_NONE, "effect": "change"}),
    _STOP: ("dangerous", {**_NONE, "effect": "change", "interrupts_service": True}),
    _DRAIN: ("dangerous", {**_NONE, "effect": "change", "interrupts_service": True}),
}

#: The install file: personal agents may go up to dangerous, service agents up to caution.
_INSTALL: dict[str, Any] = {
    "classifications": [],
    "limits": {"personal_agent": "dangerous", "service_agent": "caution"},
}
#: The same install file with lower limits.
_INSTALL_LOWERED: dict[str, Any] = {
    "classifications": [],
    "limits": {"personal_agent": "caution", "service_agent": "safe"},
}
_INSTALL_LOWERED_FILE = (
    "policy: v1\nclassifications: []\nlimits: {personal_agent: caution, service_agent: safe}\n"
)
_INSTALL_SAME_FILE = (
    "policy: v1\nclassifications: []\nlimits: {personal_agent: dangerous, service_agent: caution}\n"
)

_TENANT_A_POLICY: dict[str, Any] = {
    "classifications": [],
    "agents": [
        {
            "name": "admins-on-twoten",
            "caller": "personal_agent",
            "roles": ["Admin"],
            "up_to": "dangerous",
            "connectors": [_CONNECTOR],
        },
        {
            "name": "operators",
            "caller": "personal_agent",
            "roles": ["Operator"],
            "up_to": "caution",
        },
        {"name": "bots", "caller": "service_agent", "roles": ["Operator"], "up_to": "caution"},
    ],
}
#: Tenant B's own rule stays inside every limit used here.
_TENANT_B_AGENTS: list[dict[str, Any]] = [
    {"name": "b-operators", "caller": "personal_agent", "roles": ["Operator"], "up_to": "caution"},
]
#: ``Chief`` is no role, so MEHO cannot read the part.
_TENANT_B_POLICY: dict[str, Any] = {
    "classifications": [],
    "agents": _TENANT_B_AGENTS,
    "approvals": {"levels": {"caution": "Chief"}},
}
_TENANT_B_READABLE: dict[str, Any] = {"classifications": [], "agents": _TENANT_B_AGENTS}

#: The start of the reason of a call that waits because tenant B's part cannot be read.
_NOT_READABLE_TEXT = (
    "the stored policy of this tenant cannot be read, so every call waits until a "
    "Platform Admin has stored the policy again (level in force: "
)


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    return {"done": True}


async def _register_ops() -> None:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    for op_id, (level, facts) in _OPS.items():
        await register_typed_operation(
            **_PRODUCT,
            op_id=op_id,
            handler=_handler,
            summary="Work on a box.",
            description="Works on one box of a made-up product.",
            parameter_schema={"type": "object"},
            when_to_use=None,
            safety_level=level,  # type: ignore[arg-type]
            embedding_service=embedding,
            **facts,
        )


async def _store_policy(tenant_id: uuid.UUID | None, document: dict[str, Any]) -> None:
    """Store *document* as the policy of *tenant_id*, in place of the old one.

    ``None`` is the install.
    """
    scope = (
        TenantPolicy.tenant_id.is_(None)
        if tenant_id is None
        else TenantPolicy.tenant_id == tenant_id
    )
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(delete(TenantPolicy).where(scope))
        session.add(TenantPolicy(tenant_id=tenant_id, document=document, set_by_sub="fixture"))


async def _seed_run_approval(tenant_id: uuid.UUID, op_id: str) -> uuid.UUID:
    """A live run approval of the service login that lists *op_id*, with no target."""
    approval_id = uuid.uuid4()
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            RunApproval(
                id=approval_id,
                tenant_id=tenant_id,
                principal_sub=_SERVICE,
                work_ref=_WORK_REF,
                entries=[{"connector_id": _CONNECTOR, "op_id": op_id}],
                reason="test: drain the box in this run",
                requested_at=now,
                expires_at=now + timedelta(hours=1),
                approved_at=now,
                approved_by_sub="person-approver",
                approver_role="Platform Admin",
                approver_relation="any_agent",
            )
        )
    return approval_id


async def _seed_grant(tenant_id: uuid.UUID, op_id: str) -> uuid.UUID:
    """A standing grant of the service login for *op_id*, with no target."""
    return await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=tenant_id,
        principal_sub=_SERVICE,
        op_id=op_id,
        connector_id=_CONNECTOR,
    )


async def _rows() -> dict[str, EndpointDescriptor]:
    async with get_sessionmaker()() as session:
        found = (
            await session.scalars(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.impl_id == _PRODUCT["impl_id"],
                    EndpointDescriptor.tenant_id.is_(None),
                )
            )
        ).all()
        session.expunge_all()
    return {row.op_id: row for row in found}


class _World:
    """What the fixture seeded: the stored operation rows, by operation id."""

    def __init__(self, rows: dict[str, EndpointDescriptor]) -> None:
        self.rows = rows


@pytest.fixture
async def world(
    pg_engine: None,  # noqa: F811 — fixture
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[_World]:
    """Seed both tenants: the stored policies, A's override, A's grant and A's run approval."""
    start(monkeypatch)
    add_connector(_PRODUCT["product"], _PRODUCT["version"], _PRODUCT["impl_id"])
    await _register_ops()
    # The container lives for the whole module, and these tables are not
    # emptied between tests: start each test from the same rows.
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(delete(TenantPolicy))
        await session.execute(
            delete(OperationPolicyOverride).where(
                OperationPolicyOverride.impl_id == _PRODUCT["impl_id"]
            )
        )
        session.add(
            OperationPolicyOverride(
                tenant_id=TENANT_A,
                **_PRODUCT,
                op_id=_PEEK,
                safety_level="dangerous",
                set_by_sub="tenant-a-admin",
            )
        )
    await _store_policy(None, _INSTALL)
    await _store_policy(TENANT_A, _TENANT_A_POLICY)
    await _store_policy(TENANT_B, _TENANT_B_POLICY)
    await _seed_grant(TENANT_A, _STOP)
    await _seed_run_approval(TENANT_A, _DRAIN)
    yield _World(await _rows())
    finish()


_ROLES = {"Operator": TenantRole.OPERATOR, "Admin": TenantRole.TENANT_ADMIN}


def _personal_agent(tenant_id: uuid.UUID, role: str) -> Operator:
    """A person's own login, used by a tool with a token: the ``personal_agent`` column."""
    return Operator(
        sub=f"person-{role.lower()}-{tenant_id.hex[:4]}",
        raw_jwt="header.payload.signature",
        tenant_id=tenant_id,
        tenant_role=_ROLES[role],
        token_checked=True,
    )


def _service_login(tenant_id: uuid.UUID) -> Operator:
    """The service login of a tenant, with the Operator role: the ``service_agent`` column."""
    return Operator(
        sub=_SERVICE,
        raw_jwt="header.payload.signature",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
        client_id=f"{_SERVICE}-client",
        token_checked=True,
    )


@contextmanager
def _in_run(work_ref: str | None) -> Iterator[None]:
    """Make the calls inside the block with this run reference (``Meho-Work-Ref``)."""
    token = work_ref_var.set(work_ref)
    try:
        yield
    finally:
        work_ref_var.reset(token)


async def _ask(world: _World, operator: Operator, op_id: str) -> CallDecision:
    return await gate_decision(
        CallFacts(
            operator=operator,
            descriptor=world.rows[op_id],
            target=None,
            connector_id=_CONNECTOR,
            params={},
        )
    )


def _answer(decision: CallDecision) -> tuple[str, str]:
    """The verdict in one word, and the rule that decided."""
    words = {
        PermissionVerdict.AUTO_EXECUTE: "run",
        PermissionVerdict.NEEDS_APPROVAL: "wait",
        PermissionVerdict.DENY: "refuse",
    }
    return words[decision.verdict], decision.rule


# --- Tenant A follows its own rules -------------------------------------------


async def test_tenant_a_personal_agents_follow_the_tenants_agent_rules(world: _World) -> None:
    """The connector rule lets an Admin run dangerous; the Operator rule stops at caution."""
    admin, operator = _personal_agent(TENANT_A, "Admin"), _personal_agent(TENANT_A, "Operator")

    assert _answer(await _ask(world, admin, _STOP)) == ("run", "model:agent_cell_runs")
    assert _answer(await _ask(world, operator, _RESTART)) == ("run", "model:agent_cell_runs")
    assert _answer(await _ask(world, operator, _STOP)) == ("wait", "model:waits_for_person")
    assert _answer(await _ask(world, operator, _READ)) == ("run", "model:safe_runs")


async def test_tenant_a_override_raises_the_level_of_its_own_call(world: _World) -> None:
    """Tenant A raised a safe read to dangerous: its Operator's agent now waits."""
    decision = await _ask(world, _personal_agent(TENANT_A, "Operator"), _PEEK)

    assert _answer(decision) == ("wait", "model:waits_for_person")
    assert decision.level is not None
    assert decision.level.level == "dangerous"
    assert "raised_by_tenant" in decision.level.reasons


async def test_tenant_a_service_login_runs_under_its_grant_and_its_run_approval(
    world: _World,
) -> None:
    """A dangerous call waits; the standing grant or the run approval lets it run."""
    service = _service_login(TENANT_A)

    with _in_run(_WORK_REF):
        assert _answer(await _ask(world, service, _STOP)) == ("run", "model:standing_grant_runs")
        assert _answer(await _ask(world, service, _DRAIN)) == ("run", "model:run_approval_runs")
    # Outside the run, nothing covers the drain: the run approval made the difference.
    with _in_run(None):
        assert _answer(await _ask(world, service, _DRAIN)) == ("wait", "model:waits_for_person")
    assert _answer(await _ask(world, service, _RESTART)) == ("run", "model:agent_cell_runs")


# --- Tenant B fails closed ----------------------------------------------------


async def test_tenant_b_waits_on_every_call_while_its_approvals_part_cannot_be_read(
    world: _World,
) -> None:
    """Even a safe read waits, and Tenant B's own rule, grant and run approval let nothing run."""
    await _seed_grant(TENANT_B, _STOP)
    await _seed_run_approval(TENANT_B, _DRAIN)
    operator, service = _personal_agent(TENANT_B, "Operator"), _service_login(TENANT_B)

    with _in_run(_WORK_REF):
        decisions = [
            await _ask(world, operator, _READ),
            await _ask(world, operator, _RESTART),
            await _ask(world, service, _STOP),
            await _ask(world, service, _DRAIN),
        ]

    assert [_answer(d) for d in decisions] == [("wait", POLICY_NOT_READABLE_WAITS)] * 4
    for decision in decisions:
        assert decision.reason is not None
        assert decision.reason.startswith(_NOT_READABLE_TEXT), decision.reason


async def test_tenant_b_does_not_make_tenant_a_wait(world: _World) -> None:
    """Tenant A reads only its own stored file: B's broken part is not part of A's answer."""
    decisions = [
        await _ask(world, _personal_agent(TENANT_A, "Operator"), _READ),
        await _ask(world, _personal_agent(TENANT_A, "Admin"), _STOP),
        await _ask(world, _service_login(TENANT_A), _RESTART),
    ]

    assert [_answer(d) for d in decisions] == [
        ("run", "model:safe_runs"),
        ("run", "model:agent_cell_runs"),
        ("run", "model:agent_cell_runs"),
    ]


# --- Nothing of tenant A reaches tenant B -------------------------------------


async def test_tenant_a_rules_override_grant_and_run_approval_do_not_reach_tenant_b(
    world: _World,
) -> None:
    """With B's file readable again, B gets only its own answers.

    B's service login has the same name and the same run reference as A's,
    and A's grant and run approval name no target. So only the tenant keeps
    them away from B.
    """
    await _store_policy(TENANT_B, _TENANT_B_READABLE)
    admin, operator = _personal_agent(TENANT_B, "Admin"), _personal_agent(TENANT_B, "Operator")
    service = _service_login(TENANT_B)

    with _in_run(_WORK_REF):
        stop = await _ask(world, service, _STOP)
        drain = await _ask(world, service, _DRAIN)
    peek = await _ask(world, operator, _PEEK)

    # A's connector rule for Admins is not B's rule.
    assert _answer(await _ask(world, admin, _STOP)) == ("wait", "model:waits_for_person")
    # A's grant and run approval cover no call of B.
    assert _answer(stop) == ("wait", "model:waits_for_person")
    assert _answer(drain) == ("wait", "model:waits_for_person")
    # A's raise of the read is not B's: B's call stays safe and runs.
    assert _answer(peek) == ("run", "model:safe_runs")
    assert peek.level is not None
    assert (peek.level.level, "raised_by_tenant" in peek.level.reasons) == ("safe", False)
    # B's own rule counts: the readable file is what B's calls read.
    assert _answer(await _ask(world, operator, _RESTART)) == ("run", "model:agent_cell_runs")


async def test_tenant_a_raise_does_not_change_the_level_of_tenant_b(world: _World) -> None:
    """While B waits for its broken part, B's call still has the level B registered."""
    decision = await _ask(world, _personal_agent(TENANT_B, "Operator"), _PEEK)

    assert _answer(decision) == ("wait", POLICY_NOT_READABLE_WAITS)
    assert decision.level is not None
    assert decision.level.level == "safe"
    assert "raised_by_tenant" not in decision.level.reasons


# --- Lowered install limits ---------------------------------------------------


async def test_lowered_install_limits_cap_tenant_a_and_keep_tenant_b_waiting(
    world: _World,
) -> None:
    """A's rules count only up to the new limits; B still waits for its broken part."""
    await _store_policy(None, _INSTALL_LOWERED)
    admin, operator = _personal_agent(TENANT_A, "Admin"), _personal_agent(TENANT_A, "Operator")
    service = _service_login(TENANT_A)

    assert _answer(await _ask(world, admin, _STOP)) == ("wait", "model:above_limit_waits")
    assert _answer(await _ask(world, operator, _RESTART)) == ("run", "model:agent_cell_runs")
    assert _answer(await _ask(world, service, _RESTART)) == ("wait", "model:above_limit_waits")
    # A standing grant is no agent rule: the outer limit does not cap it.
    assert _answer(await _ask(world, service, _STOP)) == ("run", "model:standing_grant_runs")
    assert _answer(await _ask(world, _personal_agent(TENANT_B, "Operator"), _READ)) == (
        "wait",
        POLICY_NOT_READABLE_WAITS,
    )


async def test_install_plan_that_lowers_the_limits_names_only_tenant_a(world: _World) -> None:
    """Tenant A has two stored rules above the new limits; B's rule fits inside them."""
    del world
    async with get_sessionmaker()() as session:
        plan = await build_plan(
            session,
            scope="install",
            tenant_id=None,
            content=_INSTALL_LOWERED_FILE.encode(),
            custom_policy=True,
        )

    sentences = [
        "`agents[0]` (`admins-on-twoten`) allows dangerous, above the new limit caution. "
        "The rule counts only up to the new limit.",
        "`agents[2]` (`bots`) allows caution, above the new limit safe. "
        "The rule counts only up to the new limit.",
    ]
    assert plan.mistakes == []
    assert plan.diff is not None
    assert plan.diff["agents_above_limit"] == [{"tenant_id": str(TENANT_A), "entries": sentences}]
    assert plan.warnings == [f"Tenant {TENANT_A}: {sentence}" for sentence in sentences]


async def test_install_plan_that_keeps_the_limits_names_no_tenant(world: _World) -> None:
    """The same limits again: no tenant is above them, so the plan has no such part."""
    del world
    async with get_sessionmaker()() as session:
        plan = await build_plan(
            session,
            scope="install",
            tenant_id=None,
            content=_INSTALL_SAME_FILE.encode(),
            custom_policy=True,
        )

    assert plan.mistakes == []
    assert plan.diff is not None
    assert "agents_above_limit" not in plan.diff
    assert plan.warnings == []
