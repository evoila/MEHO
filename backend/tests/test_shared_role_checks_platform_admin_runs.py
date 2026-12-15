# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The stop of a run of another person: a Platform Admin gets the answer of an Admin.

The role check of the stop of a run reads the role every role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`), for
a background operation run and for a hosted agent run.

Each request goes through the real REST route with a signed token.

* A Platform Admin whose group in the tenant is Readers stops the run of
  another person, as an Admin of the tenant does.
* Controls: a Reader who is no Platform Admin is refused. An agent login
  and a service login stop only their own runs, also with the platform
  admin claim. In each control the run goes on.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable, Iterator

import pytest

from meho_backplane.auth.operator import RUN_STOP_RULE
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentRun, OperationRun
from meho_backplane.operations.agent_run import AgentRunStatus, AgentRunTrigger, create_run
from meho_backplane.operations.operation_run import OperationRunOrigin, OperationRunStatus
from tests._hard_to_undo_helpers import TENANT
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests._shared_role_check_logins import MACHINE_LOGINS, Login, rest

_OTHER_PERSON = "person-who-started-the-run"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with doors_env(monkeypatch):
        seed_tenant()
        yield


def _operation_run() -> uuid.UUID:
    """A waiting background operation run that another person started."""

    async def _seed() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            run = OperationRun(
                id=uuid.uuid4(),
                tenant_id=TENANT,
                identity_sub=_OTHER_PERSON,
                origin=OperationRunOrigin.DIRECT.value,
                connector_id="made-up-1.0",
                op_id="made.up.list",
                status=OperationRunStatus.PENDING.value,
            )
            session.add(run)
            return run.id

    return asyncio.run(_seed())


def _agent_run() -> uuid.UUID:
    """A running hosted agent run that another person started."""

    async def _seed() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            run = await create_run(
                session,
                tenant_id=TENANT,
                identity_sub=_OTHER_PERSON,
                trigger=AgentRunTrigger.DIRECT,
                model_tier="standard",
            )
            run.status = AgentRunStatus.RUNNING.value
            return run.id

    return asyncio.run(_seed())


def _status(model: type[OperationRun] | type[AgentRun], run_id: uuid.UUID) -> str:
    async def _read() -> str:
        async with get_sessionmaker()() as session:
            row = await session.get(model, run_id)
            assert row is not None
            return str(row.status)

    return asyncio.run(_read())


#: ``(the kind of run, how the test makes one, its table, its routes, the status it starts in)``.
_RUNS = [
    pytest.param(
        "operation", _operation_run, OperationRun, "operations", "pending", id="operation"
    ),
    pytest.param("agent", _agent_run, AgentRun, "agents", "running", id="agent"),
]
_Run = Callable[[], uuid.UUID]


def _stop(login: Login, routes: str, run_id: uuid.UUID) -> tuple[int, str]:
    response = rest(login, "POST", f"/api/v1/{routes}/runs/{run_id}/cancel")
    body = response.json()
    return int(response.status_code), str(body.get("status") or body.get("detail"))


@pytest.mark.parametrize(("kind", "make", "table", "routes", "started"), _RUNS)
@pytest.mark.parametrize(
    ("group", "platform_admin"), [("Admins", False), ("Readers", True), ("Operators", True)]
)
def test_a_platform_admin_stops_the_run_of_another_person_as_an_admin(
    group: str,
    platform_admin: bool,
    kind: str,
    make: _Run,
    table: type[OperationRun] | type[AgentRun],
    routes: str,
    started: str,
) -> None:
    run_id = make()

    got = _stop(Login(group, platform_admin=platform_admin), routes, run_id)

    assert got == (200, "cancelled")
    assert _status(table, run_id) == "cancelled"


@pytest.mark.parametrize(("kind", "make", "table", "routes", "started"), _RUNS)
def test_a_person_who_is_no_platform_admin_stops_no_run_of_another_person(
    kind: str,
    make: _Run,
    table: type[OperationRun] | type[AgentRun],
    routes: str,
    started: str,
) -> None:
    run_id = make()

    reader = rest(Login("Readers"), "POST", f"/api/v1/{routes}/runs/{run_id}/cancel")
    operator = _stop(Login("Operators"), routes, run_id)

    assert reader.status_code == 403
    assert "insufficient_role" in reader.text
    assert operator == (403, f"{kind}_run_cancel_forbidden: {RUN_STOP_RULE}")
    assert _status(table, run_id) == started


@pytest.mark.parametrize(("kind", "make", "table", "routes", "started"), _RUNS)
@pytest.mark.parametrize("column", MACHINE_LOGINS)
def test_a_machine_login_with_the_platform_admin_claim_stops_no_run_of_another_login(
    column: str,
    kind: str,
    make: _Run,
    table: type[OperationRun] | type[AgentRun],
    routes: str,
    started: str,
) -> None:
    run_id = make()
    reader = Login("Readers", column=column, platform_admin=True)
    operator = Login("Operators", column=column, platform_admin=True)

    as_reader = rest(reader, "POST", f"/api/v1/{routes}/runs/{run_id}/cancel")
    as_operator = _stop(operator, routes, run_id)

    assert as_reader.status_code == 403
    assert "insufficient_role" in as_reader.text
    assert as_operator == (403, f"{kind}_run_cancel_forbidden: {RUN_STOP_RULE}")
    assert _status(table, run_id) == started
