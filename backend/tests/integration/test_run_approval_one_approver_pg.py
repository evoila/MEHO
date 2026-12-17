# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Real-Postgres check: two people approve one pending run at the same moment.

Only one person approves a pending run. Each approve locks the run row
first and reads it again (``RunApprovalService.approve`` in
:mod:`meho_backplane.operations.run_approvals`), so the second approve
waits for the row of the first, then reads it as approved. The approve is
also stored only while the run is still pending
(``_approve_if_still_pending``).

* One request gets ``200`` and the other ``409``.
* The run names the one person who approved it.
* The sign-in of the refused approve is not recorded as used.

SQLite (the unit-suite driver) runs on one connection, so only a real
Postgres can show two updates of the row at the same moment. The test
runs the production app with every middleware, through
``POST /api/v1/service-principals/run-approvals/{id}/approve``.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from httpx import ASGITransport
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.auth.sign_in_use import (
    SIGN_IN_LOCK_SCOPE,
    SignInUse,
    earlier_sign_in_uses,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, EndpointDescriptor, RunApproval
from meho_backplane.main import app
from meho_backplane.operations import approval_queue
from meho_backplane.settings import get_settings
from tests._confirmed_facts import confirmed_facts
from tests._oidc_jwt_helpers import (
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests._people_behind_helpers import give_service_a_known_person

pytestmark = pytest.mark.asyncio

#: A tenant ``pg_engine`` seeds on entry.
_TENANT = uuid.UUID("11111111-1111-1111-1111-111111111111")
_SERVICE_SUB = "svc-sub-one-approver"
_PEOPLE = ("person-approver-one", "person-approver-two")
_OP_ID = "POST:/vcenter/vm"
_BASE = "/api/v1/service-principals/run-approvals"
_BODY: dict[str, Any] = {
    "work_ref": "run-one-approver",
    "entries": [{"connector_id": "vmware-rest-9.0", "op_id": _OP_ID}],
    "reason": "build one VM",
}
_WAIT_SECONDS = 10.0


@pytest.fixture
async def _client(pg_engine: None) -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    """The production app on the Postgres of ``pg_engine`` (``conftest.py``).

    Without Docker that fixture skips the test.
    """
    get_settings.cache_clear()
    clear_jwks_cache()
    key = make_rsa_keypair("kid-run-approval-one-approver")
    with respx.mock(assert_all_called=False) as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as client:
            yield client, key


async def _seed() -> None:
    """The operation the run lists, and a known person behind the service login."""
    async with get_sessionmaker()() as session:
        found = await session.scalar(
            select(EndpointDescriptor.id).where(
                EndpointDescriptor.impl_id == "vmware-rest", EndpointDescriptor.op_id == _OP_ID
            )
        )
        if found is None:
            session.add(
                EndpointDescriptor(
                    product="vmware",
                    version="9.0",
                    impl_id="vmware-rest",
                    op_id=_OP_ID,
                    method="POST",
                    source_kind="ingested",
                    safety_level="caution",
                    requires_approval=False,
                    parameter_schema={},
                    tenant_id=None,
                    **confirmed_facts("POST"),
                )
            )
            await session.commit()
    await give_service_a_known_person(_TENANT, _SERVICE_SUB)


def _service(key: Any) -> dict[str, str]:
    token = mint_token(
        key,
        sub=_SERVICE_SUB,
        tenant_id=str(_TENANT),
        tenant_role=TenantRole.OPERATOR.value,
        principal_kind="service",
    )
    return {"Authorization": f"Bearer {token}"}


def _sign_in(key: Any, sub: str, auth_time: int) -> dict[str, str]:
    """A token of the approval client: the one sign-in of person *sub*."""
    token = mint_token(
        key,
        sub=sub,
        tenant_id=str(_TENANT),
        tenant_role=TenantRole.OPERATOR.value,
        fresh_sign_in=True,
        extra_claims={"auth_time": auth_time},
    )
    return {"Authorization": f"Bearer {token}"}


class _SecondWaitsForTheRow:
    """Hold the first approve at the lock of its sign-in until the other waits for the row.

    The approve takes that lock after it locked the run row and passed its
    checks, and before it writes. So the other approve is waiting for the
    row before the first one stores its approve.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.arrived = 0
        take = approval_queue.take_approval_lock

        async def _take_and_wait(session: AsyncSession, scope: str, key: str) -> None:
            await take(session, scope, key)
            if scope != SIGN_IN_LOCK_SCOPE:
                return
            self.arrived += 1
            if self.arrived == 1:
                await _wait_for_a_row_lock_wait()

        monkeypatch.setattr(approval_queue, "take_approval_lock", _take_and_wait)


async def _approve_rows() -> dict[str, AuditLog]:
    """The audit row of the approve request of each person, by token subject."""
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog))).all()
    approve_rows = [r for r in rows if r.payload.get("op_id") == "run_approval.approve"]
    assert len(approve_rows) == 2
    return {r.operator_sub: r for r in approve_rows}


async def _uses(row: AuditLog, auth_time: int) -> list[SignInUse]:
    """What the sign-in of the approve request *row* is recorded as used for."""
    async with get_sessionmaker()() as session:
        return await earlier_sign_in_uses(
            session,
            sub=row.operator_sub,
            sign_in_key=row.payload["approval_auth"]["sign_in_key"],
            auth_time=auth_time,
        )


async def test_two_approves_of_one_pending_run_at_the_same_time_give_one_200_and_one_409(
    _client: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, key = _client
    await _seed()
    asked = await client.post(_BASE, headers=_service(key), json=_BODY)
    assert asked.status_code == 201, asked.text
    run_approval_id = asked.json()["id"]
    auth_time = int(time.time())
    held = _SecondWaitsForTheRow(monkeypatch)

    answers = await asyncio.wait_for(
        asyncio.gather(
            *(
                client.post(
                    f"{_BASE}/{run_approval_id}/approve", headers=_sign_in(key, sub, auth_time)
                )
                for sub in _PEOPLE
            )
        ),
        2 * _WAIT_SECONDS,
    )

    # The second approve read the run as approved after the wait: it never
    # reached the lock of its sign-in.
    assert held.arrived == 1, "both approves reached the lock of their sign-in"
    by_person = dict(zip(_PEOPLE, answers, strict=True))
    assert sorted(a.status_code for a in answers) == [200, 409], [a.text for a in answers]
    winner = next(sub for sub, answer in by_person.items() if answer.status_code == 200)
    loser = next(sub for sub in _PEOPLE if sub != winner)
    assert by_person[winner].json()["status"] == "approved"
    assert by_person[winner].json()["approved_by_sub"] == winner
    assert "is approved; only a pending one can be approved" in by_person[loser].json()["detail"]
    # The run names the one person who approved it.
    async with get_sessionmaker()() as session:
        row = await session.get(RunApproval, uuid.UUID(run_approval_id))
        assert row is not None
        assert row.approved_by_sub == winner
    # Only the sign-in of the stored approve is recorded as used.
    rows = await _approve_rows()
    assert rows[winner].status_code == 200
    assert rows[loser].status_code == 409
    assert await _uses(rows[winner], auth_time) == [SignInUse("approval")]
    assert await _uses(rows[loser], auth_time) == []


#: Seconds from the request of the run to its deadline in the late case.
_DEADLINE_SECONDS = 2.0


async def _wait_for_a_row_lock_wait() -> None:
    """Return once a statement of the database waits for a row lock."""
    give_up = time.monotonic() + _WAIT_SECONDS
    while time.monotonic() < give_up:
        async with get_sessionmaker()() as session:
            waiting = await session.scalar(
                text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'")
            )
        if waiting:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("no approve waited for the row lock")


async def test_an_approve_that_waits_for_the_row_past_the_deadline_gets_409(
    _client: tuple[httpx.AsyncClient, Any],
) -> None:
    """Another approve holds the row past the deadline and rolls back.

    The approve of the person waits for the row lock. The other approve
    rolls back after the deadline of the run. The waiting approve is
    refused with ``409``, nothing is stored, and its sign-in is not
    recorded as used.
    """
    client, key = _client
    await _seed()
    asked = await client.post(_BASE, headers=_service(key), json=_BODY)
    assert asked.status_code == 201, asked.text
    run_approval_id = uuid.UUID(asked.json()["id"])
    deadline = datetime.now(UTC) + timedelta(seconds=_DEADLINE_SECONDS)
    async with get_sessionmaker()() as session:
        await session.execute(
            update(RunApproval).where(RunApproval.id == run_approval_id).values(expires_at=deadline)
        )
        await session.commit()
    person = _PEOPLE[0]
    auth_time = int(time.time())

    async with get_sessionmaker()() as other:
        # The other approve: it writes the row and holds its lock.
        await other.execute(
            update(RunApproval)
            .where(RunApproval.id == run_approval_id)
            .values(approved_at=datetime.now(UTC), approved_by_sub=_PEOPLE[1])
        )
        approve = asyncio.create_task(
            client.post(
                f"{_BASE}/{run_approval_id}/approve", headers=_sign_in(key, person, auth_time)
            )
        )
        await _wait_for_a_row_lock_wait()
        assert datetime.now(UTC) < deadline, "the approve reached the row after the deadline"
        await asyncio.sleep((deadline - datetime.now(UTC)).total_seconds() + 0.5)
        await other.rollback()
    answer = await asyncio.wait_for(approve, _WAIT_SECONDS)

    assert answer.status_code == 409, answer.text
    assert "is expired; only a pending one can be approved" in answer.json()["detail"]
    async with get_sessionmaker()() as session:
        row = await session.get(RunApproval, run_approval_id)
        assert row is not None
        assert row.approved_at is None
        assert row.approved_by_sub is None
        rows = (await session.scalars(select(AuditLog))).all()
    approve_rows = [r for r in rows if r.payload.get("op_id") == "run_approval.approve"]
    assert [r.status_code for r in approve_rows] == [409]
    assert await _uses(approve_rows[0], auth_time) == []
