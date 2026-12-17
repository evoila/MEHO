# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Real-Postgres check: the entry list changes while a touch approve runs (#6220).

Another transaction changes the entry list of a pending run approval and
holds the row. The passkey touch was made for the old list. The approve
locks the row and reads it again before it checks the approve rule and the
touch, so it waits for the edit, then sees the new list and refuses: the
list is never approved under the old binding.

SQLite (the unit-suite driver) takes no row lock, so only a real Postgres
can show this.
"""

from __future__ import annotations

import asyncio
import time
import uuid

import pytest
from sqlalchemy import select, text, update

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceChallenge, EndpointDescriptor, RunApproval
from meho_backplane.operations.run_approval_schemas import RunApprovalCreate, RunApprovalEntry
from meho_backplane.operations.run_approvals import (
    RunApprovalService,
    RunApprovalTouchRequiredError,
    RunTouchProof,
)
from meho_backplane.settings import get_settings
from tests._confirmed_facts import confirmed_facts
from tests._people_behind_helpers import give_service_a_known_person

from .conftest import pg_engine  # noqa: F401 — pytest-discovered fixture

pytestmark = pytest.mark.asyncio

#: A tenant ``pg_engine`` seeds on entry.
_TENANT = uuid.UUID("11111111-1111-1111-1111-111111111111")
_SERVICE_SUB = "svc-sub-entry-edit"
_CONNECTOR = "vmware-rest-9.0"
_CAUTION_OP = "POST:/vcenter/vm"
_DANGEROUS_OP = "POST:/vcenter/vm/{vm}/power?action=reset"
_WAIT_SECONDS = 10.0


def _operator(sub: str, kind: PrincipalKind) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="<test>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=kind,
    )


async def _seed() -> None:
    """The two operations the list names, and a known person behind the service login."""
    async with get_sessionmaker()() as session:
        for op_id, level in ((_CAUTION_OP, "caution"), (_DANGEROUS_OP, "dangerous")):
            found = await session.scalar(
                select(EndpointDescriptor.id).where(
                    EndpointDescriptor.impl_id == "vmware-rest", EndpointDescriptor.op_id == op_id
                )
            )
            if found is None:
                session.add(
                    EndpointDescriptor(
                        product="vmware",
                        version="9.0",
                        impl_id="vmware-rest",
                        op_id=op_id,
                        method="POST",
                        source_kind="ingested",
                        safety_level=level,
                        requires_approval=False,
                        parameter_schema={},
                        tenant_id=None,
                        **confirmed_facts("POST"),
                    )
                )
        await session.commit()
    await give_service_a_known_person(_TENANT, _SERVICE_SUB)


async def _wait_for_a_row_lock_wait() -> None:
    """Return once a statement of the database waits for a lock."""
    give_up = time.monotonic() + _WAIT_SECONDS
    while time.monotonic() < give_up:
        async with get_sessionmaker()() as session:
            waiting = await session.scalar(
                text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'")
            )
        if waiting:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("the approve did not wait for the row lock")


async def test_an_entry_edit_that_commits_during_the_approve_is_never_approved_under_the_old_list(
    pg_engine: None,  # noqa: F811 — fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "required")
    get_settings.cache_clear()
    await _seed()
    service = RunApprovalService()
    person = _operator("person-approver", PrincipalKind.USER)
    asked = await service.request(
        _operator(_SERVICE_SUB, PrincipalKind.SERVICE),
        RunApprovalCreate(
            work_ref="run-entry-edit",
            entries=[
                RunApprovalEntry(connector_id=_CONNECTOR, op_id=_CAUTION_OP),
                RunApprovalEntry(connector_id=_CONNECTOR, op_id=_DANGEROUS_OP),
            ],
            reason="one run",
        ),
    )
    challenge = await service.start_touch(person, asked.id, channel="web", session_kind="console")
    assert challenge is not None
    proof = RunTouchProof(challenge_id=challenge.id, nonce=challenge.binding_hash)

    async with get_sessionmaker()() as other:
        # The edit: the same entries in another order. It holds the row.
        await other.execute(
            update(RunApproval)
            .where(RunApproval.id == asked.id)
            .values(
                entries=[
                    {"connector_id": _CONNECTOR, "op_id": _DANGEROUS_OP},
                    {"connector_id": _CONNECTOR, "op_id": _CAUTION_OP},
                ]
            )
        )
        approve = asyncio.create_task(service.approve(person, asked.id, touch=proof))
        await _wait_for_a_row_lock_wait()
        await other.commit()

    with pytest.raises(RunApprovalTouchRequiredError) as refused:
        await asyncio.wait_for(approve, _WAIT_SECONDS)

    assert "changed" in refused.value.message
    async with get_sessionmaker()() as session:
        row = await session.get(RunApproval, asked.id)
        assert row is not None
        assert row.approved_at is None
        assert row.approved_by_sub is None
        used = await session.get(ApprovalPresenceChallenge, challenge.id)
        assert used is not None
        assert used.used_at is None
