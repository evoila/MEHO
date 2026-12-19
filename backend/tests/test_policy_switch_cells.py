# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The cells of the policy model at the real call gate (release 0.50).

The cases come from the plan's data file (``tests/policy_plan/plan_tables.yaml``,
``default_policy``): four risk levels times the three caller columns. Each
case runs through ``policy_gate``, as a direct call and as a preview
(``decide_only``), for the roles Operator, Admin and Platform Admin. A
Reader runs a ``safe`` read and is refused every change. The ``system``
caller and a hosted agent run are cells of their own. Each case also checks
the rule that decided (``model:*``).

The operations are made up and declare all nine facts, one for each level.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
import structlog
import yaml
from sqlalchemy import select

from meho_backplane.auth.delegation import ACTOR_SUB_KEY
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    PermissionVerdict,
    ServicePrincipalGrant,
    Target,
)
from meho_backplane.operations import register_typed_operation
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.call_level import call_level
from meho_backplane.operations.service_grant_schemas import ServiceGrantCreate
from meho_backplane.operations.service_grants import (
    GrantRoleFloorError,
    GrantValidationError,
    ServicePrincipalGrantService,
)
from meho_backplane.policy.fixed_rules import FIXED_RULES
from meho_backplane.policy.level import Step
from meho_backplane.policy.stamp import take_rule
from tests._agent_grants import give_read_everything
from tests._grant_rows import seed_grant_row
from tests._hard_to_undo_helpers import (
    TENANT,
    add_connector,
    finish,
    seed_target,
    service_client,
    start,
)
from tests._oidc_jwt_helpers import mint_token
from tests.approval_table import register_all_descriptors

_PLAN = yaml.safe_load((Path(__file__).parent / "policy_plan" / "plan_tables.yaml").read_text())
_PRODUCT = {"product": "cellbox", "version": "1.x", "impl_id": "cellbox"}
_CONNECTOR = "cellbox-1.x"
_SERVICE = "svc:cell-bot"

#: The facts of one made-up operation for each level. Each declares all nine.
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
_FACTS: dict[str, dict[str, Any]] = {
    "safe": {**_NONE, "effect": "read"},
    "caution": {**_NONE, "effect": "change"},
    "dangerous": {**_NONE, "effect": "change", "deletes": True},
    "destructive": {**_NONE, "effect": "change", "deletes": True, "cannot_be_undone": True},
}
#: A ``dangerous`` operation that reads a credential.
_CREDENTIAL_READ = "cellbox.secret.read"
#: A ``dangerous`` operation that connects to an address the caller gives.
_CALLER_ADDRESS = "cellbox.box.ping"
_ADDRESS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"host": {"type": "string", "x-meho-caller-address": True}},
}


def _op_id(level: str) -> str:
    return f"cellbox.box.{level}"


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    return {"done": True}


async def _register(
    op_id: str, level: str, *, parameter_schema: dict[str, Any] | None = None, **facts: Any
) -> None:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await register_typed_operation(
        **_PRODUCT,
        op_id=op_id,
        handler=_handler,
        summary="Work on a box.",
        description="Works on one box of a made-up product.",
        parameter_schema=parameter_schema or {"type": "object"},
        when_to_use=None,
        safety_level=level,
        requires_approval=level == "destructive",
        embedding_service=embedding,
        **facts,
    )


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    add_connector(_PRODUCT["product"], _PRODUCT["version"], _PRODUCT["impl_id"])
    yield
    finish()


@pytest.fixture(autouse=True)
async def _agents_have_a_grant(_env: None) -> None:
    """The agents of these tests have a grant: an agent with no grant is refused."""
    await give_read_everything(TENANT, "agent:cell-helper")


@pytest.fixture
async def box() -> AsyncIterator[tuple[dict[str, EndpointDescriptor], Target]]:
    for level, facts in _FACTS.items():
        await _register(_op_id(level), level, **facts)
    await _register(
        _CREDENTIAL_READ, "dangerous", **{**_NONE, "effect": "read", "credential": "read"}
    )
    target_id = await seed_target("cell-box-01", product="cellbox", version="1.x")
    async with get_sessionmaker()() as session:
        rows = {
            row.op_id: row
            for row in (
                await session.scalars(
                    select(EndpointDescriptor).where(EndpointDescriptor.impl_id == "cellbox")
                )
            ).all()
        }
        target = await session.get(Target, target_id)
        session.expunge_all()
    assert target is not None
    yield rows, target


_ROLES: dict[str, tuple[TenantRole, bool]] = {
    "Reader": (TenantRole.READ_ONLY, False),
    "Operator": (TenantRole.OPERATOR, False),
    "Admin": (TenantRole.TENANT_ADMIN, False),
    "Platform Admin": (TenantRole.TENANT_ADMIN, True),
}


def _caller(column: str, role: str) -> Operator:
    tenant_role, platform_admin = _ROLES[role]
    base: dict[str, Any] = {
        "sub": f"{column}-{role}".replace(" ", "-").lower(),
        "raw_jwt": "header.payload.signature",
        "tenant_id": TENANT,
        "tenant_role": tenant_role,
        "platform_admin": platform_admin,
    }
    if column == "person":
        return Operator(**base, web_session=True, token_checked=True)
    if column == "personal_agent":
        return Operator(**base, token_checked=True)
    if column == "system":
        return Operator(**base)
    return Operator(
        **{**base, "sub": _SERVICE},
        principal_kind=PrincipalKind.SERVICE,
        client_id=f"{_SERVICE}-client",
        token_checked=True,
    )


_VERDICT = {
    PermissionVerdict.AUTO_EXECUTE: "run",
    PermissionVerdict.NEEDS_APPROVAL: "wait",
    PermissionVerdict.DENY: "refuse",
}


async def _ask(
    operator: Operator, row: EndpointDescriptor, target: Target, *, decide_only: bool
) -> tuple[str, str | None]:
    verdict, _ = await policy_gate(
        operator=operator,
        descriptor=row,
        target=target,
        connector_id=_CONNECTOR,
        params={},
        decide_only=decide_only,
    )
    stamp = take_rule()
    return _VERDICT[verdict], stamp.label() if stamp is not None else None


_CELLS = [
    (row["level"], column, role, row[column]["answer"])
    for row in _PLAN["default_policy"]
    for column in ("person", "personal_agent", "service_agent")
    for role in ("Operator", "Admin", "Platform Admin")
]


@pytest.mark.asyncio
@pytest.mark.parametrize("decide_only", [False, True], ids=["call", "preview"])
@pytest.mark.parametrize(("level", "column", "role", "answer"), _CELLS)
async def test_each_cell_of_the_default_policy(
    box: tuple[dict[str, EndpointDescriptor], Target],
    level: str,
    column: str,
    role: str,
    answer: str,
    decide_only: bool,
) -> None:
    rows, target = box
    got, rule = await _ask(
        _caller(column, role), rows[_op_id(level)], target, decide_only=decide_only
    )
    assert got == answer
    assert rule is not None and rule.startswith("model:")
    if level == "destructive":
        assert rule == "model:destructive_waits"


@pytest.mark.asyncio
@pytest.mark.parametrize("column", ["person", "personal_agent", "service_agent"])
@pytest.mark.parametrize("level", ["safe", "caution", "dangerous", "destructive"])
async def test_a_reader_runs_a_safe_read_and_is_refused_every_change(
    box: tuple[dict[str, EndpointDescriptor], Target], column: str, level: str
) -> None:
    rows, target = box
    got, _ = await _ask(_caller(column, "Reader"), rows[_op_id(level)], target, decide_only=False)
    assert got == ("run" if level == "safe" else "refuse")


@pytest.mark.asyncio
@pytest.mark.parametrize("level", ["safe", "caution", "dangerous", "destructive"])
async def test_the_system_caller_reads_the_personal_agent_column(
    box: tuple[dict[str, EndpointDescriptor], Target], level: str
) -> None:
    rows, target = box
    expected = next(r for r in _PLAN["default_policy"] if r["level"] == level)
    got, _ = await _ask(
        _caller("system", "Operator"), rows[_op_id(level)], target, decide_only=False
    )
    assert got == expected["personal_agent"]["answer"]


@pytest.mark.asyncio
@pytest.mark.parametrize("level", ["safe", "caution", "dangerous", "destructive"])
async def test_a_hosted_agent_run_takes_the_stricter_answer(
    box: tuple[dict[str, EndpointDescriptor], Target], level: str
) -> None:
    rows, target = box
    expected = next(r for r in _PLAN["default_policy"] if r["level"] == level)
    with structlog.contextvars.bound_contextvars(**{ACTOR_SUB_KEY: "agent:cell-helper"}):
        got, _ = await _ask(
            _caller("person", "Operator"), rows[_op_id(level)], target, decide_only=False
        )
    assert got == expected["service_agent"]["answer"]


async def _grant(op_id: str) -> uuid.UUID:
    """A standing grant of the service login on the one target of the box."""
    async with get_sessionmaker()() as session:
        target_id = (
            await session.execute(select(Target.id).where(Target.name == "cell-box-01"))
        ).scalar_one()
    return await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=TENANT,
        principal_sub=_SERVICE,
        op_id=op_id,
        connector_id=_CONNECTOR,
        target_id=target_id,
    )


@pytest.mark.asyncio
async def test_a_standing_grant_runs_a_dangerous_credential_read(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    rows, target = box
    await _grant(_CREDENTIAL_READ)
    got, rule = await _ask(
        _caller("service_agent", "Operator"), rows[_CREDENTIAL_READ], target, decide_only=False
    )
    assert (got, rule) == ("run", "model:standing_grant_runs")


@pytest.mark.asyncio
async def test_a_standing_grant_runs_a_dangerous_call_to_an_address_from_the_caller(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    """A declared operation with an address from the caller is covered by its level.

    It waits for a person with no grant, and a matching standing grant runs it.
    """
    _, target = box
    await _register(
        _CALLER_ADDRESS,
        "dangerous",
        parameter_schema=_ADDRESS_SCHEMA,
        **{**_NONE, "effect": "read", "caller_address": True},
    )
    async with get_sessionmaker()() as session:
        row = (
            await session.scalars(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == _CALLER_ADDRESS)
            )
        ).one()
        session.expunge_all()
    service = _caller("service_agent", "Operator")

    assert await _ask(service, row, target, decide_only=False) == (
        "wait",
        "model:waits_for_person",
    )
    await _grant(_CALLER_ADDRESS)
    assert await _ask(service, row, target, decide_only=False) == (
        "run",
        "model:standing_grant_runs",
    )


@pytest.mark.asyncio
async def test_a_standing_grant_never_covers_a_destructive_call(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    rows, target = box
    await _grant(_op_id("destructive"))
    got, rule = await _ask(
        _caller("service_agent", "Admin"), rows[_op_id("destructive")], target, decide_only=False
    )
    assert (got, rule) == ("wait", "model:destructive_waits")


@pytest.mark.asyncio
async def test_a_high_risk_target_raises_a_change_of_rights_to_destructive(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    _, target = box
    await _register(
        "cellbox.member.add", "dangerous", **{**_NONE, "effect": "change", "changes_rights": True}
    )
    async with get_sessionmaker()() as session:
        row = (
            await session.scalars(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == "cellbox.member.add")
            )
        ).one()
        session.expunge_all()
    await _grant("cellbox.member.add")
    target.high_risk = True
    got, rule = await _ask(_caller("service_agent", "Admin"), row, target, decide_only=False)
    assert (got, rule) == ("wait", "model:destructive_waits")
    target.high_risk = False
    got, rule = await _ask(_caller("service_agent", "Admin"), row, target, decide_only=False)
    assert (got, rule) == ("run", "model:standing_grant_runs")


def _imported(effect: str | None) -> EndpointDescriptor:
    return EndpointDescriptor(
        **_PRODUCT,
        op_id="GET:/boxes/{id}",
        source_kind="ingested",
        method="GET",
        path="/boxes/{id}",
        safety_level="safe",
        requires_approval=False,
        parameter_schema={},
        effect=effect,
    )


@pytest.mark.asyncio
async def test_an_unconfirmed_import_on_a_high_risk_target_is_refused(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    _, target = box
    target.high_risk = True
    got, rule = await _ask(_caller("person", "Admin"), _imported(None), target, decide_only=False)
    assert (got, rule) == ("refuse", "model:unconfirmed_on_high_risk")


@pytest.mark.asyncio
async def test_an_unconfirmed_import_waits_also_for_a_person_in_the_console(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    _, target = box
    got, rule = await _ask(_caller("person", "Admin"), _imported(None), target, decide_only=False)
    # Its facts give destructive, and it has no preview: it is dangerous, and every call waits.
    assert (got, rule) == ("wait", "model:always_waits")


@pytest.mark.asyncio
async def test_a_package_operation_without_its_facts_keeps_its_approval_mark(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    _, target = box
    await _register("cellbox.pack.tune", "caution")
    await _register("cellbox.pack.mark", "safe")
    async with get_sessionmaker()() as session:
        row = (
            await session.scalars(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == "cellbox.pack.tune")
            )
        ).one()
        session.expunge_all()
    row.requires_approval = True
    got, _ = await _ask(_caller("person", "Admin"), row, target, decide_only=False)
    assert got == "wait"
    await _grant("cellbox.pack.tune")
    got, rule = await _ask(_caller("service_agent", "Admin"), row, target, decide_only=False)
    assert (got, rule) == ("run", "model:standing_grant_runs")


async def _built_in(op_id: str) -> EndpointDescriptor:
    """The registered row of a built-in operation."""
    rows = await register_all_descriptors()
    return next(row for row in rows if row.op_id == op_id and row.tenant_id is None)


@pytest.mark.asyncio
async def test_the_role_floor_refuses_a_person_and_no_machine_login() -> None:
    """``targets.register`` needs the Admin role. An Operator asks for it.

    A person is refused (rule ``model:role_floor``), in the web console and
    with a token. An agent login and a service login are not refused for
    the role: their call waits, and the person who approves needs the role.
    """
    row = await _built_in("targets.register")
    for column in ("person", "personal_agent"):
        verdict, reason = await policy_gate(
            operator=_caller(column, "Operator"),
            descriptor=row,
            target=None,
            connector_id="targets-registry-1.x",
            params={},
            decide_only=True,
        )
        assert verdict is PermissionVerdict.DENY, column
        assert reason is not None and "model:role_floor" in reason
        stamp = take_rule()
        assert stamp is not None and stamp.label() == "model:role_floor"
    agent = _caller("service_agent", "Operator").model_copy(
        update={"principal_kind": PrincipalKind.AGENT, "client_id": "agent:cell-helper"}
    )
    for machine in (agent, _caller("service_agent", "Operator")):
        verdict, _ = await policy_gate(
            operator=machine,
            descriptor=row,
            target=None,
            connector_id="targets-registry-1.x",
            params={},
            decide_only=True,
        )
        assert verdict is PermissionVerdict.NEEDS_APPROVAL, machine.principal_kind
        stamp = take_rule()
        assert stamp is not None and stamp.label() == "model:waits_for_person"
    # An Admin passes the floor: the call waits by its level.
    verdict, _ = await policy_gate(
        operator=_caller("person", "Admin"),
        descriptor=row,
        target=None,
        connector_id="targets-registry-1.x",
        params={},
        decide_only=True,
    )
    assert verdict is PermissionVerdict.NEEDS_APPROVAL


def _grant_payload(op_id: str) -> ServiceGrantCreate:
    return ServiceGrantCreate(
        principal_sub=_SERVICE, op_id=op_id, connector_id=_CONNECTOR, reason="test"
    )


@pytest.mark.asyncio
async def test_grant_create_takes_a_dangerous_credential_operation(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    model = await ServicePrincipalGrantService._review(
        TENANT,
        _grant_payload(_CREDENTIAL_READ),
        from_console=False,
        creator_role=TenantRole.OPERATOR,
    )
    assert model is ServicePrincipalGrant


@pytest.mark.asyncio
async def test_grant_create_refuses_a_destructive_operation(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    with pytest.raises(GrantValidationError, match="destructive"):
        await ServicePrincipalGrantService._review(
            TENANT,
            _grant_payload(_op_id("destructive")),
            from_console=True,
            creator_role=TenantRole.TENANT_ADMIN,
        )


@pytest.mark.asyncio
async def test_grant_create_refuses_an_operation_above_the_makers_role() -> None:
    """``targets.register`` needs the Admin role; an Operator may not make a grant for it."""
    await _built_in("targets.register")
    with pytest.raises(GrantRoleFloorError):
        await ServicePrincipalGrantService._review(
            TENANT,
            ServiceGrantCreate(
                principal_sub=_SERVICE,
                op_id="targets.register",
                connector_id="targets-registry-1.x",
                reason="test",
            ),
            from_console=False,
            creator_role=TenantRole.OPERATOR,
        )


def test_the_policy_page_shows_two_fixed_rules() -> None:
    assert set(FIXED_RULES) == {"destructive_waits", "agent_never_approves"}


def test_a_step_is_built_only_with_its_preview_fact() -> None:
    with pytest.raises(TypeError):
        Step(_imported("read"), high_risk=False)


async def _rest_call(client: tuple[Any, Any], op_id: str) -> dict[str, Any]:
    ac, key = client
    token = mint_token(
        key,
        sub=_SERVICE,
        tenant_role=TenantRole.OPERATOR.value,
        tenant_id=str(TENANT),
        principal_kind="service",
        extra_claims={"client_id": f"{_SERVICE}-client"},
    )
    response = await ac.post(
        "/api/v1/operations/call",
        json={"connector_id": _CONNECTOR, "op_id": op_id, "target": "cell-box-01", "params": {}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


async def _row_of(op_id: str) -> AuditLog:
    """The audit row of the call of *op_id*: its approval request, or the row of the run."""
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog))).all()
    found = [r for r in rows if r.path == op_id or (r.payload or {}).get("op_id") == op_id]
    assert found
    return found[-1]


@pytest.mark.asyncio
async def test_the_audit_row_of_a_direct_call_names_the_rule_and_the_caller_kind(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    async with service_client() as client:
        waiting = await _rest_call(client, _op_id("caution"))
        assert waiting["status"] == "awaiting_approval", waiting
        row = await _row_of(_op_id("caution"))
        assert (row.policy_rule, row.caller_kind) == ("model:waits_for_person", "service_agent")

        await _grant(_CREDENTIAL_READ)
        ran = await _rest_call(client, _CREDENTIAL_READ)
        assert ran["status"] == "ok", ran
        row = await _row_of(_CREDENTIAL_READ)
        assert (row.policy_rule, row.caller_kind) == ("model:standing_grant_runs", "service_agent")


@pytest.mark.asyncio
async def test_a_field_of_the_call_never_says_whether_there_is_a_preview(
    box: tuple[dict[str, EndpointDescriptor], Target],
) -> None:
    rows, target = box
    plain = await call_level(TENANT, rows[_op_id("destructive")], target, {})
    claimed = await call_level(
        TENANT,
        rows[_op_id("destructive")],
        target,
        {"has_preview": False, "preview": None, "blast_radius": None},
    )
    assert plain == claimed
    assert plain.level == "destructive"
