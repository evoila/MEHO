# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Policy gate for direct hosted-agent runs: the agent's grants apply (#4237).

A person who starts a hosted agent run directly stays the subject of each
call the run makes, and the run's agent is bound as the actor
(:func:`~meho_backplane.auth.delegation.actor_delegation`). The gate works
out the agent's verdict and the caller's verdict and returns the stricter
one. The caller may be a person, a service account or another agent. These
tests drive :func:`~meho_backplane.operations._validate.policy_gate` directly
with and without the actor bound.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentPermission,
    AuditLog,
    EndpointDescriptor,
    PermissionVerdict,
    ServicePrincipalGrant,
    Tenant,
)
from meho_backplane.operations._validate import policy_gate
from meho_backplane.settings import get_settings

pytestmark = pytest.mark.asyncio

_TENANT = uuid.UUID("42370000-0000-0000-0000-000000000001")
_AGENT = "agent:reader"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _person(*, principal_kind: PrincipalKind = PrincipalKind.USER) -> Operator:
    return Operator(
        sub="alice",
        name="Alice",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=principal_kind,
    )


def _agent_caller(sub: str = "agent:caller") -> Operator:
    """An agent-kind caller: the hosted agent runs on behalf of another agent."""
    return _person(principal_kind=PrincipalKind.AGENT).model_copy(
        update={"sub": sub, "client_id": sub}
    )


def _descriptor(
    op_id: str = "notes.item.read",
    *,
    safety_level: str = "safe",
    requires_approval: bool = False,
) -> Any:
    """A made-up typed operation with no class and no mark: only its level decides."""
    return EndpointDescriptor(
        product="notes",
        version="1.x",
        impl_id="notes",
        op_id=op_id,
        source_kind="typed",
        safety_level=safety_level,
        requires_approval=requires_approval,
        parameter_schema={},
    )


async def _seed_grant(op_pattern: str, verdict: str, principal_sub: str = _AGENT) -> None:
    async with get_sessionmaker()() as session:
        if await session.get(Tenant, _TENANT) is None:
            session.add(Tenant(id=_TENANT, slug="t-4237", name="Tenant 4237"))
            await session.flush()
        session.add(
            AgentPermission(
                tenant_id=_TENANT,
                principal_sub=principal_sub,
                op_pattern=op_pattern,
                verdict=verdict,
                created_by_sub="seed-admin",
            )
        )
        await session.commit()


async def test_without_an_actor_the_person_verdict_is_unchanged() -> None:
    """No run bound: a person's caution op still runs in the web interface (#3980)."""
    await _seed_grant("*", "deny")
    verdict, reason = await policy_gate(
        operator=_person().model_copy(update={"web_session": True}),
        descriptor=_descriptor(safety_level="caution"),
        target=None,
    )
    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert reason is None


async def test_agent_deny_grant_denies_an_op_the_person_may_run() -> None:
    """The agent's deny grant wins over the person's default allow."""
    await _seed_grant("*", "deny")
    with actor_delegation(_AGENT):
        verdict, reason = await policy_gate(
            operator=_person(), descriptor=_descriptor(), target=None
        )
    assert verdict is PermissionVerdict.DENY
    assert reason is not None
    assert "agent agent:reader acting for alice" in reason


@pytest.mark.parametrize("level", ["safe", "caution"])
async def test_an_agent_without_a_grant_is_refused(level: str) -> None:
    """With no grant, the run's agent is refused, as the agent alone is."""
    with actor_delegation(_AGENT):
        verdict, reason = await policy_gate(
            operator=_person(), descriptor=_descriptor(safety_level=level), target=None
        )
    assert verdict is PermissionVerdict.DENY
    assert reason is not None
    assert "agent agent:reader acting for alice: agent_no_grant:" in reason


async def test_a_caution_op_waits_with_an_auto_execute_grant() -> None:
    """A grant lets the agent ask; a caution op then waits for approval."""
    await _seed_grant("notes.item.*", "auto-execute")
    with actor_delegation(_AGENT):
        verdict, _reason = await policy_gate(
            operator=_person(), descriptor=_descriptor(safety_level="caution"), target=None
        )
    assert verdict is PermissionVerdict.NEEDS_APPROVAL


async def test_agent_auto_execute_grant_runs_a_safe_op() -> None:
    """When both may run the op, it runs."""
    await _seed_grant("notes.item.*", "auto-execute")
    with actor_delegation(_AGENT):
        verdict, reason = await policy_gate(
            operator=_person(), descriptor=_descriptor(), target=None
        )
    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert reason is None


async def test_person_requires_approval_still_applies_when_the_agent_may_run() -> None:
    """The person's own approval rule still holds inside a direct run."""
    await _seed_grant("notes.item.*", "auto-execute")
    with actor_delegation(_AGENT):
        verdict, reason = await policy_gate(
            operator=_person(),
            descriptor=_descriptor(requires_approval=True),
            target=None,
        )
    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None
    assert "open_row_floor" in reason  # the approval mark of an operation that leaves out a fact


async def test_grant_for_another_agent_does_not_apply() -> None:
    """Only the run's own agent grants count."""
    await _seed_grant("*", "auto-execute")
    await _seed_grant("*", "deny", principal_sub="agent:other")
    with actor_delegation(_AGENT):
        verdict, _reason = await policy_gate(
            operator=_person(), descriptor=_descriptor(), target=None
        )
    assert verdict is PermissionVerdict.AUTO_EXECUTE


async def test_agent_caller_is_limited_by_the_hosted_agent_grants() -> None:
    """An agent-kind caller that may run the op is still bound by the hosted agent."""
    await _seed_grant("*", "auto-execute", principal_sub="agent:caller")
    await _seed_grant("*", "deny")
    with actor_delegation(_AGENT):
        verdict, reason = await policy_gate(
            operator=_agent_caller(), descriptor=_descriptor(), target=None
        )
    assert verdict is PermissionVerdict.DENY
    assert reason is not None
    assert "agent agent:reader acting for agent:caller" in reason


async def test_agent_caller_own_grants_still_apply_inside_a_direct_run() -> None:
    """The caller's own deny grant holds even when the hosted agent may run the op."""
    await _seed_grant("*", "deny", principal_sub="agent:caller")
    await _seed_grant("vault.kv.*", "auto-execute")
    with actor_delegation(_AGENT):
        verdict, reason = await policy_gate(
            operator=_agent_caller(), descriptor=_descriptor(), target=None
        )
    assert verdict is PermissionVerdict.DENY
    assert reason is not None
    assert "acting for" not in reason


async def test_agent_caller_deny_wins_when_the_hosted_agent_needs_approval() -> None:
    """A denied agent-kind caller is refused, not parked, when the hosted agent needs approval."""
    await _seed_grant("*", "deny", principal_sub="agent:caller")
    await _seed_grant("*", "needs-approval")
    with actor_delegation(_AGENT):
        verdict, reason = await policy_gate(
            operator=_agent_caller(), descriptor=_descriptor(), target=None
        )
    assert verdict is PermissionVerdict.DENY
    assert reason is not None
    assert "acting for" not in reason


async def _decision_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = await session.execute(
            select(AuditLog).where(
                AuditLog.method == "APPROVAL", AuditLog.path == "approval.decision"
            )
        )
        return list(rows.scalars())


@pytest.mark.parametrize(
    ("agent_grant", "level", "expected"),
    [
        ("needs-approval", "safe", PermissionVerdict.NEEDS_APPROVAL),
        ("deny", "caution", PermissionVerdict.DENY),
    ],
    ids=["the-agent-waits", "the-agent-is-refused"],
)
async def test_a_wait_or_a_refusal_of_the_agent_uses_no_standing_grant_of_the_caller(
    agent_grant: str, level: str, expected: PermissionVerdict
) -> None:
    """The run's agent waits or is refused: the caller's live standing grant is not used.

    The caller is a service login that holds a live standing grant for the
    operation. The answer of the run's agent stands, and no grant use is
    recorded.
    """
    await _seed_grant("*", agent_grant)
    async with get_sessionmaker()() as session:
        session.add(
            ServicePrincipalGrant(
                tenant_id=_TENANT,
                principal_sub="alice",
                op_id="notes.item.read",
                connector_id="notes-1.x",
                reason="unattended reads",
                created_by_sub="op-admin",
            )
        )
        await session.commit()

    with actor_delegation(_AGENT):
        verdict, _reason = await policy_gate(
            operator=_person(principal_kind=PrincipalKind.SERVICE),
            descriptor=_descriptor(safety_level=level),
            target=None,
            connector_id="notes-1.x",
        )

    assert verdict is expected
    assert await _decision_rows() == []


async def test_agent_needs_approval_does_not_use_the_person_standing_grant() -> None:
    """A call that waits for approval does not record a standing grant as used."""
    await _seed_grant("*", "auto-execute")
    async with get_sessionmaker()() as session:
        if await session.get(Tenant, _TENANT) is None:
            session.add(Tenant(id=_TENANT, slug="t-4237", name="Tenant 4237"))
            await session.flush()
        session.add(
            ServicePrincipalGrant(
                tenant_id=_TENANT,
                principal_sub="alice",
                op_id="vmware.composite.vm.create",
                connector_id="vmware-rest-9.0",
                reason="unattended build",
                created_by_sub="op-admin",
            )
        )
        await session.commit()
    descriptor = EndpointDescriptor(
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        op_id="vmware.composite.vm.create",
        source_kind="composite",
        safety_level="caution",
        requires_approval=False,
        parameter_schema={},
    )

    with actor_delegation(_AGENT):
        verdict, _reason = await policy_gate(
            operator=_person(principal_kind=PrincipalKind.SERVICE),
            descriptor=descriptor,
            target=None,
            connector_id="vmware-rest-9.0",
        )

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    async with get_sessionmaker()() as session:
        rows = (
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.method == "APPROVAL", AuditLog.path == "approval.decision"
                    )
                )
            )
            .scalars()
            .all()
        )
    assert not [r for r in rows if r.payload.get("decision") == "auto-approved"]
