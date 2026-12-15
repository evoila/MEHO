# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Real-Postgres check: two approve clicks at once on one policy import.

A click locks the request row (``SELECT ... FOR UPDATE``) and keeps the
lock while the import's check (``import_refusal``) opens two more database
sessions: one for the named checks, one to build the plan again. Those
sessions only read. A plain read in Postgres does not wait for a row lock,
so the click does not wait on itself. The second click waits for the lock,
then finds the request decided.

SQLite (the unit-suite driver) turns ``FOR UPDATE`` into a no-op, so only
a real Postgres shows this.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.policy.apply import import_refusal
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.operations import grant_approval
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    ApprovalRequestAlreadyDecidedError,
    approve_request,
    create_pending_request,
)
from meho_backplane.policy.service import build_plan
from tests._people_behind_helpers import give_known_person

# ``pg_engine`` (imported for its side effect of being a discoverable
# fixture) points the process sessionmaker at the testcontainer and seeds
# the two pinned tenant rows this suite scopes to.
from .conftest import pg_engine  # noqa: F401 — pytest-discovered fixture

pytestmark = pytest.mark.asyncio

#: One of the two tenants ``pg_engine`` seeds on entry.
_TENANT: uuid.UUID = uuid.UUID("11111111-1111-1111-1111-111111111111")
#: A fixture op that uses the import's own check, without the rules of who
#: may approve a change of rights.
_OP_ID = "rectest.policy-import"
_FILE = "policy: v1\nclassifications: []\n"


def _docker_socket_present() -> bool:
    """Docker usable when the unix socket (or ``DOCKER_HOST``) is present."""
    return Path("/var/run/docker.sock").exists() or os.environ.get("DOCKER_HOST") is not None


_skip_no_docker = pytest.mark.skipif(
    not _docker_socket_present(),
    reason="Docker socket unavailable in this sandbox; runs in CI where Postgres is provisioned.",
)


def _requester() -> Operator:
    return Operator(
        sub="agent:import-clicks",
        name="Import Clicks Test",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
    )


def _reviewer(sub: str) -> Operator:
    return Operator(
        sub=sub,
        name="Import Clicks Reviewer",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
    )


async def _waiting_import() -> ApprovalRequest:
    """A waiting request whose card is the true plan of a tenant import."""
    async with get_sessionmaker()() as session:
        plan = await build_plan(
            session, scope="tenant", tenant_id=_TENANT, content=_FILE.encode("utf-8")
        )
    params = {
        "scope": "tenant",
        "file": _FILE,
        "file_sha256": plan.file_sha256,
        "based_on": plan.based_on,
    }
    card = {
        "scope": "tenant",
        "file_sha256": plan.file_sha256,
        "based_on": plan.based_on,
        "mistakes": plan.mistakes,
        "diff": plan.diff,
        "no_change": plan.no_change,
    }
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=_requester(),
            connector_id="rectest-1.x",
            op_id=_OP_ID,
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            proposed_effect={
                "safety_level": "caution",
                "registered_level": "caution",
                "preview": card,
            },
        )
        await session.commit()
    return request


@_skip_no_docker
async def test_two_clicks_at_once_end_with_one_approval_and_do_not_wait_on_each_other(
    pg_engine: None,  # noqa: F811 — fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The first click holds the lock while it builds the plan; the second waits and is refused."""
    await give_known_person(_requester())
    request = await _waiting_import()

    checks: list[bool] = []

    async def _slow_first_check(
        card: dict[str, Any], params: dict[str, Any], tenant_id: uuid.UUID, stored: bool
    ) -> str | None:
        checks.append(stored)
        if len(checks) == 1:
            # Hold the row lock a moment, so the other click is sure to wait on it.
            await asyncio.sleep(0.5)
        return await import_refusal(card, params, tenant_id, stored)

    monkeypatch.setitem(grant_approval._NOBODY_APPROVES, _OP_ID, _slow_first_check)

    async def _click(sub: str) -> ApprovalRequest:
        async with get_sessionmaker()() as session:
            approved = await approve_request(session, request.id, operator=_reviewer(sub))
            await session.commit()
        return approved

    outcomes = await asyncio.wait_for(
        asyncio.gather(_click("op-reviewer-1"), _click("op-reviewer-2"), return_exceptions=True),
        timeout=20,
    )

    approved = [o for o in outcomes if isinstance(o, ApprovalRequest)]
    refused = [o for o in outcomes if isinstance(o, ApprovalRequestAlreadyDecidedError)]
    assert (len(approved), len(refused)) == (1, 1), outcomes
    # Only the winner ran the check: the other click found the request decided first.
    assert checks == [True]
    async with get_sessionmaker()() as session:
        (row,) = (
            await session.execute(select(ApprovalRequest).where(ApprovalRequest.id == request.id))
        ).scalars()
    assert row.status == ApprovalRequestStatus.APPROVED.value
    assert row.reviewed_by == approved[0].reviewed_by
