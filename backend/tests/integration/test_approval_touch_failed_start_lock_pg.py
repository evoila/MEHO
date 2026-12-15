# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""PostgreSQL tests: a failed touch start and an approve take turns.

A console session can have two tabs. One tab approves a request while the
other keeps a passkey touch that could not start for the same request. Both
first take the row lock of the approval request, so they run one after the
other:

* a failed start that comes while an approve runs waits until the approve
  has committed, and the approve does not delete it;
* an approve that comes while a failed start is being kept waits for it,
  and then names it on its proof.

On SQLite the lock does nothing, so these tests need a real PostgreSQL.
Without Docker the ``async_pg_url`` fixture skips them; CI runs them.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from meho_backplane.auth.approval_sign_in import ApprovalAuth
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceFailedStart, ApprovalRequest
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import create_pending_request
from meho_backplane.settings import get_settings
from meho_backplane.ui.routes.approvals import touch_attempts
from meho_backplane.ui.routes.approvals.touch_attempts import (
    NOT_STARTED_UNAVAILABLE,
    failed_start_note,
    forget_failed_start,
    note_failed_start,
)

#: One of the two tenants ``pg_engine`` seeds on entry.
_TENANT: uuid.UUID = uuid.UUID("11111111-1111-1111-1111-111111111111")

#: How long a test watches a call that must wait for the lock.
_WATCH_SECONDS = 0.5


@pytest.fixture
def _touch_on(pg_engine: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVAL_PRESENCE_TOUCH", "observe")
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    get_settings.cache_clear()


async def _pending_request() -> uuid.UUID:
    params = {"name": "item-01"}
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=Operator(
                sub="agent-requester",
                name=None,
                email=None,
                raw_jwt="<test>",
                tenant_id=_TENANT,
                tenant_role=TenantRole.OPERATOR,
                principal_kind=PrincipalKind.AGENT,
            ),
            connector_id="example-1.x",
            op_id="example.item.delete",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
        )
        await session.commit()
        request_id: uuid.UUID = request.id
    return request_id


async def _rows(request_id: uuid.UUID) -> list[ApprovalPresenceFailedStart]:
    async with get_sessionmaker()() as session:
        found = await session.execute(
            select(ApprovalPresenceFailedStart).where(
                ApprovalPresenceFailedStart.request_id == request_id
            )
        )
        return list(found.scalars())


def _auth() -> ApprovalAuth:
    return ApprovalAuth(channel="web", method="fresh_sign_in", auth_time=1_700_000_000)


async def _waits(call: Awaitable[object]) -> asyncio.Task[object]:
    """Start *call* and check that it does not end while the lock is held."""
    task = asyncio.ensure_future(call)
    done, _pending = await asyncio.wait({task}, timeout=_WATCH_SECONDS)
    assert not done, "the call did not wait for the lock of the request"
    return task


def _note(session_id: uuid.UUID, request_id: uuid.UUID) -> Awaitable[None]:
    return note_failed_start(
        session_id,
        request_id,
        tenant_id=_TENANT,
        challenge_id=None,
        reason=NOT_STARTED_UNAVAILABLE,
    )


def _forget(session_id: uuid.UUID, request_id: uuid.UUID) -> Awaitable[None]:
    return forget_failed_start(session_id, request_id, tenant_id=_TENANT)


async def test_a_failed_start_during_an_approve_waits_and_is_not_deleted_by_it(
    _touch_on: None,
) -> None:
    """Tab one approves; tab two keeps a failed start before the approve commits."""
    request_id = await _pending_request()
    session_id = uuid.uuid4()
    step = failed_start_note(session_id, request_id, tenant_id=_TENANT)
    assert step is not None

    async with get_sessionmaker()() as approve:
        auth = await step(approve, _auth())
        late = await _waits(_note(session_id, request_id))
        assert await _rows(request_id) == []
        await approve.commit()
    await asyncio.wait_for(late, timeout=10)

    # The approve read no failed start, so it names none and deleted none.
    assert auth.presence_observe is None
    (row,) = await _rows(request_id)
    assert row.reason == NOT_STARTED_UNAVAILABLE


@pytest.mark.parametrize("change", [_note, _forget])
async def test_a_change_of_the_failed_start_waits_for_the_lock_of_the_request(
    _touch_on: None, change: Callable[[uuid.UUID, uuid.UUID], Awaitable[None]]
) -> None:
    request_id = await _pending_request()
    async with get_sessionmaker()() as holder:
        await holder.execute(
            select(ApprovalRequest.id).where(ApprovalRequest.id == request_id).with_for_update()
        )
        waiting = await _waits(change(uuid.uuid4(), request_id))
        await holder.commit()
    await asyncio.wait_for(waiting, timeout=10)


async def test_an_approve_during_a_failed_start_waits_and_then_names_it(
    _touch_on: None,
) -> None:
    """Tab two is keeping a failed start; the approve of tab one comes before its commit."""
    request_id = await _pending_request()
    session_id = uuid.uuid4()
    step = failed_start_note(session_id, request_id, tenant_id=_TENANT)
    assert step is not None

    async with get_sessionmaker()() as approve:
        # The transaction of a failed start, stopped before its commit: it
        # holds the lock of the request and its row is not yet visible.
        async with get_sessionmaker()() as failed_start:
            await touch_attempts._lock_request(failed_start, _TENANT, request_id)
            failed_start.add(
                ApprovalPresenceFailedStart(
                    tenant_id=_TENANT,
                    request_id=request_id,
                    session_mark=touch_attempts._session_mark(session_id),
                    challenge_id=None,
                    reason=NOT_STARTED_UNAVAILABLE,
                    created_at=datetime.now(UTC),
                )
            )
            await failed_start.flush()
            reading = await _waits(step(approve, _auth()))
            await failed_start.commit()
        auth = await asyncio.wait_for(reading, timeout=10)
        await approve.commit()

    assert isinstance(auth, ApprovalAuth)
    assert auth.presence_observe == {"result": NOT_STARTED_UNAVAILABLE}
    assert await _rows(request_id) == []
