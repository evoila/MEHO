# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""MEHO starts no unattended work for a tenant whose stored approvals part cannot be read.

Adversary tests. Each one changes ONE thing against the tests of the
change itself, and goes through a real starter of unattended work:

* the Sensor tick (``_run_evaluation``);
* the poll of a satellite runner (``GET /api/v1/checks/assignment``);
* a scheduled agent run (``run_one_tick`` of the scheduler) and the Sensor
  investigator (``_fire_investigation``);
* the backstop: a call of a runner login stores no approval request.

The broken part is a true input: a stored policy row that the model
refuses (``levels: {dangerous: 42}``) or that names a role MEHO does not
know. The tests watch MEHO's own calls with a spy that calls the real
code and gives back its answer; no check of MEHO is replaced.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

import meho_backplane.checks.investigate as investigate
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.checks import runner as sensor_runner
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentRunStatus, AgentRunTrigger, ApprovalRequest, TenantPolicy
from meho_backplane.events.drain import run_one_drain_tick
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.runner import wire
from meho_backplane.scheduler.loop import run_one_tick
from meho_backplane.scheduler.repository import create_cron_trigger
from tests._approve_rule_helpers import CONNECTOR, PARAMS, TENANT, approve_env
from tests._oidc_jwt_helpers import mock_discovery_and_jwks, public_jwks
from tests.cross.test_policy_part_not_readable import _READ_OP, _register
from tests.test_event_matcher import (
    _UPSTREAM_DEF_ID,
    _create_event_trigger,
    _make_invoker,
    _publish_completed_event,
)
from tests.test_runner_checks_count import _sensor
from tests.test_runner_checks_refusals import (
    _FEATURE,
    _KEY,
    _RUNNER_A_ID,
    _evidence,
    _get_assignment,
    _runner_token,
    _seed_runnable_world,
    _seed_sensor,
    client,
    notices,
    switch_on,
)
from tests.test_scheduler import (
    _TENANT_A,
    _create_one_off,
    _make_no_call_invoker,
    _required_settings_env,
    _seed_tenant_and_agent,
    _stub_autonomous_auth,
    _wait_for_agent_runs,
)

# The fixtures this module takes from other modules (the autouse ones of the scheduler tests).
__all__ = ["_required_settings_env", "_stub_autonomous_auth", "client", "notices", "switch_on"]

#: A part the model refuses, and a part with an approver MEHO does not know.
_REFUSED = {"approvals": {"levels": {"dangerous": 42}}}
_UNKNOWN_ROLE_IN_AN_OPERATION = {
    "approvals": {"operations": [{"op": "approvebox.read", "approver": "Overlord"}]}
}


async def _store(document: dict[str, Any], tenant_id: uuid.UUID | None) -> None:
    """Write a stored policy row by hand (``None``: the install's row)."""
    async with get_sessionmaker()() as session, session.begin():
        session.add(TenantPolicy(tenant_id=tenant_id, document=dict(document), set_by_sub="test"))


async def _forget(tenant_id: uuid.UUID | None) -> None:
    """Remove the stored policy row of *tenant_id* again: the part is readable once more."""
    async with get_sessionmaker()() as session, session.begin():
        where = (
            TenantPolicy.tenant_id.is_(None)
            if tenant_id is None
            else TenantPolicy.tenant_id == tenant_id
        )
        await session.execute(delete(TenantPolicy).where(where))


async def _stored_requests() -> int:
    async with get_sessionmaker()() as session:
        return len((await session.execute(select(ApprovalRequest))).scalars().all())


# ---------------------------------------------------------------------------
# The Sensor tick
# ---------------------------------------------------------------------------


@pytest.fixture
def approve_world(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """The approve test world, and a spy on the tick's calls that calls the real dispatch."""
    calls: list[str] = []

    async def _spy(**kwargs: Any) -> Any:
        calls.append(str(kwargs.get("op_id")))
        return await dispatch(**kwargs)

    with approve_env(monkeypatch):
        asyncio.run(_register())
        monkeypatch.setattr(sensor_runner, "dispatch", _spy)
        yield calls


def _snapshot(tenant_id: uuid.UUID = TENANT) -> Any:
    return sensor_runner._SensorSnapshot(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name="sensor-of-the-adversary-test",
        connector_id=CONNECTOR,
        op_id=_READ_OP,
        target=None,
        params=dict(PARAMS),
        assertion={},
        identity_sub="__sensor__",
    )


def _tick() -> Any:
    return asyncio.run(sensor_runner._run_evaluation(_snapshot()))


@pytest.mark.parametrize(
    ("document", "install"),
    [(_REFUSED, True), (_UNKNOWN_ROLE_IN_AN_OPERATION, False)],
    ids=["install-part-broken", "tenant-operation-entry-broken"],
)
def test_a_tick_makes_no_call_while_a_part_cannot_be_read(
    approve_world: list[str], document: dict[str, Any], install: bool
) -> None:
    asyncio.run(_store(document, None if install else TENANT))

    outcome = _tick()

    assert outcome.state == "unknown", outcome
    assert outcome.evidence["reason"] == "stored_policy_not_readable", outcome.evidence
    assert approve_world == []
    assert asyncio.run(_stored_requests()) == 0


def test_a_tick_of_a_tenant_whose_part_is_readable_still_calls(approve_world: list[str]) -> None:
    """No over-blocking: another tenant's broken part does not stop this tenant's tick."""
    asyncio.run(_store(_REFUSED, uuid.uuid4()))

    outcome = _tick()

    assert approve_world == [_READ_OP]
    assert outcome.evidence.get("reason") != "stored_policy_not_readable", outcome.evidence


def test_the_tick_after_the_part_breaks_makes_no_call(approve_world: list[str]) -> None:
    """The first tick calls; the part breaks; the next tick, and a retry, call nothing."""
    _tick()
    assert approve_world == [_READ_OP]
    asyncio.run(_store(_REFUSED, TENANT))

    outcomes = [_tick(), _tick()]

    assert approve_world == [_READ_OP]
    assert {o.evidence["reason"] for o in outcomes} == {"stored_policy_not_readable"}
    assert asyncio.run(_stored_requests()) == 0


def test_the_tick_calls_again_once_the_part_is_readable(approve_world: list[str]) -> None:
    """The control: a Platform Admin's repair (the broken row gone) lets the tick call again."""
    asyncio.run(_store(_REFUSED, TENANT))
    _tick()
    asyncio.run(_forget(TENANT))

    _tick()

    assert approve_world == [_READ_OP]


@pytest.mark.parametrize("install", [False, True], ids=["tenant-part", "install-part"])
def test_a_runner_login_stores_no_request_while_a_part_cannot_be_read(
    approve_world: list[str], install: bool
) -> None:
    """The backstop, also for the install's part."""
    asyncio.run(_store(_REFUSED, None if install else TENANT))
    runner_login = Operator(
        sub="runner-adversary-test",
        tenant_id=TENANT,
        tenant_role=TenantRole.OPERATOR,
        raw_jwt="header.payload.signature",
        principal_kind=PrincipalKind.RUNNER,
    )

    async def _call() -> Any:
        return await dispatch(
            operator=runner_login,
            connector_id=CONNECTOR,
            op_id=_READ_OP,
            target=None,
            params=PARAMS,
        )

    result = asyncio.run(_call())

    assert result.status == "denied", result
    assert asyncio.run(_stored_requests()) == 0


# ---------------------------------------------------------------------------
# The poll of a satellite runner
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on", "notices")
async def test_a_poll_gives_no_item_while_the_install_part_cannot_be_read(
    client: TestClient,
) -> None:
    await _seed_runnable_world()
    sensor_id = await _seed_sensor()
    assert _get_assignment(client).json()["items"] != []
    await _store(_REFUSED, None)

    assert _get_assignment(client).json()["items"] == []
    assert (await _evidence(sensor_id))["why"] == "stored_policy_not_readable"


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on", "notices")
async def test_a_poll_with_the_old_version_gets_the_empty_assignment_not_304(
    client: TestClient,
) -> None:
    """The runner names the version it holds; after the break it must not keep its old items."""
    await _seed_runnable_world()
    sensor_id = await _seed_sensor()
    held = _get_assignment(client).json()
    assert held["items"] != []
    await _store(_REFUSED, (await _sensor(sensor_id)).tenant_id)

    headers = {
        "Authorization": f"Bearer {_runner_token(_KEY, runner_id=_RUNNER_A_ID)}",
        wire.FEATURES_HEADER: _FEATURE,
    }
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(_KEY))
        response = client.get(
            "/api/v1/checks/assignment",
            params={"runner": "runner-a", "known_version": held["assignment_version"]},
            headers=headers,
        )

    assert response.status_code == 200, response.status_code
    assert response.json()["items"] == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on", "notices")
async def test_a_poll_gives_the_items_again_once_the_part_is_readable(
    client: TestClient,
) -> None:
    """The control: the repair brings the work back."""
    await _seed_runnable_world()
    sensor_id = await _seed_sensor()
    tenant_id = (await _sensor(sensor_id)).tenant_id
    await _store(_REFUSED, tenant_id)
    assert _get_assignment(client).json()["items"] == []
    await _forget(tenant_id)

    assert _get_assignment(client).json()["items"] != []


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on", "notices")
async def test_a_poll_of_a_tenant_whose_part_is_readable_still_gets_items(
    client: TestClient,
) -> None:
    """No over-blocking: another tenant's broken part leaves this runner's work alone."""
    await _seed_runnable_world()
    await _seed_sensor()
    await _store(_REFUSED, uuid.uuid4())

    assert _get_assignment(client).json()["items"] != []


# ---------------------------------------------------------------------------
# A scheduled agent run and the Sensor investigator
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_scheduled_start_is_not_started_while_the_install_part_cannot_be_read() -> None:
    agent_id = await _seed_tenant_and_agent()
    await _store(_REFUSED, None)
    await _create_one_off(agent_definition_id=agent_id, run_at=datetime(2026, 1, 1, tzinfo=UTC))

    assert await run_one_tick(invoker=_make_no_call_invoker()) == 1

    [run] = await _wait_for_agent_runs(1, trigger=AgentRunTrigger.SCHEDULED)
    assert run.status == AgentRunStatus.FAILED.value
    assert (run.error or "").startswith("policy_not_readable"), run.error


@pytest.mark.asyncio
async def test_a_cron_start_is_not_started_while_the_tenant_part_cannot_be_read() -> None:
    agent_id = await _seed_tenant_and_agent()
    await _store(_UNKNOWN_ROLE_IN_AN_OPERATION, _TENANT_A)
    async with get_sessionmaker()() as session:
        await create_cron_trigger(
            session,
            tenant_id=_TENANT_A,
            agent_definition_id=agent_id,
            cron_expr="* * * * *",
            inputs={"prompt": "every minute"},
            identity_sub="op-scheduler",
            created_by_sub="seed-admin",
            base=datetime(2026, 1, 1, tzinfo=UTC),
        )
        await session.commit()

    await run_one_tick(invoker=_make_no_call_invoker())

    [run] = await _wait_for_agent_runs(1, trigger=AgentRunTrigger.SCHEDULED)
    assert (run.error or "").startswith("policy_not_readable"), run.error


@pytest.mark.asyncio
async def test_a_scheduled_start_of_a_tenant_whose_part_is_readable_is_started() -> None:
    """No over-blocking: another tenant's broken part does not stop this tenant's run."""
    agent_id = await _seed_tenant_and_agent()
    await _store(_REFUSED, uuid.uuid4())
    await _create_one_off(agent_definition_id=agent_id, run_at=datetime(2026, 1, 1, tzinfo=UTC))

    # A model that answers: the run is started and ends normally.
    await run_one_tick(invoker=_make_invoker())

    [run] = await _wait_for_agent_runs(1, trigger=AgentRunTrigger.SCHEDULED)
    assert run.status == AgentRunStatus.SUCCEEDED.value, (run.status, run.error)


@pytest.mark.asyncio
async def test_an_investigator_is_not_started_while_the_install_part_cannot_be_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _seed_tenant_and_agent()
    await _store(_REFUSED, None)
    monkeypatch.setattr(investigate, "get_agent_invoker", _make_no_call_invoker)

    outcome = await investigate._fire_investigation(
        name="reporter",
        client_id="agent:reporter",
        secret="s",
        work_ref="CHK-1",
        briefing="Look at the failed check.",
        group_key="group-1",
        tenant_id=_TENANT_A,
    )

    assert outcome is not None
    assert outcome.status == AgentRunStatus.FAILED
    assert (outcome.error or "").startswith("policy_not_readable"), outcome.error


@pytest.mark.asyncio
async def test_an_event_start_is_not_started_while_the_tenant_part_cannot_be_read() -> None:
    """A drained event fires its trigger through the same scheduled start."""
    agent_id = await _seed_tenant_and_agent()
    await _store(_REFUSED, _TENANT_A)
    await _create_event_trigger(
        agent_definition_id=agent_id,
        event_filter={"agent_definition_id": str(_UPSTREAM_DEF_ID), "status": "succeeded"},
        inputs={"prompt": "follow up"},
    )
    await _publish_completed_event(status="succeeded")

    assert await run_one_drain_tick(invoker=_make_no_call_invoker()) == 1

    [run] = await _wait_for_agent_runs(1)
    assert (run.error or "").startswith("policy_not_readable"), run.error
