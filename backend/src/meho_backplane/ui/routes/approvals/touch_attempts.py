# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Passkey touches of a console approve that could not start.

When the console cannot send a person to Keycloak for the passkey touch,
or does not start the touch because of the limit on started touches, the
touch card offers "Approve without a passkey". The audit row of that
approve says that a touch was tried, and why it did not start. For that,
this module keeps the failed start on the server, for the console session
and the request it belongs to. The browser sends nothing about it.

* :func:`note_failed_start` keeps a failed start.
* :func:`forget_failed_start` drops it, when a later start works.
* :func:`failed_start_note` gives the step that adds it to the proof of
  an approve (``approval_auth.presence_observe`` on the audit row).

The store is the table ``approval_presence_failed_start``
(:class:`~meho_backplane.db.models.ApprovalPresenceFailedStart`), so a
restart of MEHO does not lose a failed start, and every replica reads the
same one. A row holds the request, the challenge, the reason and a keyed
hash of the console session id. It never holds the session id itself: that
id is the value of the session cookie.

An approve in the console deletes the rows of its request: in the
approval window, and in the in-order run of a change ticket. The daily
clean-up of the touch rows
(:func:`~meho_backplane.operations.approval_presence.delete_unused_challenges`)
deletes the rows of every request that no longer waits. With
``APPROVAL_PRESENCE_TOUCH=off`` nothing is kept, nothing is read and
nothing is added to an approve.

Each of the three functions first takes the row lock of the approval
request, the lock an approve takes (:func:`_lock_request`). So a failed
start and an approve of one request run one after the other, also from
two tabs of one console session and on two replicas. An approve never
deletes a failed start that was kept after its own read.
"""

from __future__ import annotations

import hashlib
import hmac
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Final

from sqlalchemy import ColumnElement, delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.approval_sign_in import ApprovalAuth
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceFailedStart, ApprovalRequest
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.session_store import EncryptionKeyMissingError

__all__ = [
    "NOT_STARTED_NOT_CONFIGURED",
    "NOT_STARTED_NOT_COUNTED",
    "NOT_STARTED_RATE_LIMITED",
    "NOT_STARTED_UNAVAILABLE",
    "failed_start_note",
    "forget_failed_start",
    "note_failed_start",
]

#: The touch did not start: Keycloak did not answer, or its answer could not be read.
NOT_STARTED_UNAVAILABLE: Final[str] = "not_started_keycloak_unavailable"

#: The touch did not start: the console has no login client set up.
NOT_STARTED_NOT_CONFIGURED: Final[str] = "not_started_not_configured"

#: The touch did not start: MEHO could not reach the store of the counters,
#: so it could not count the start for the person.
NOT_STARTED_NOT_COUNTED: Final[str] = "not_started_counter_unavailable"

#: The touch did not start: the person is over the limit on started touches.
#: The refusal itself has its own audit row, ``approval.rate_limited``.
NOT_STARTED_RATE_LIMITED: Final[str] = "not_started_rate_limited"

#: Own prefix of the hash, so it never equals the session ref of the logs.
_MARK_DOMAIN: Final[bytes] = b"meho-touch-failed-start-session\x00"


def _session_mark(session_id: uuid.UUID) -> str:
    """The stored stand-in for a console session id: HMAC-SHA256, hex.

    Keyed with the server's ``UI_SESSION_ENCRYPTION_KEY``, so the mark
    cannot be turned back into the id and does not work as a cookie. No
    console session can exist without that key.
    """
    key = get_settings().ui_session_encryption_key.get_secret_value()
    if not key:
        raise EncryptionKeyMissingError(
            "UI_SESSION_ENCRYPTION_KEY is empty; MEHO cannot keep a failed touch start."
        )
    return hmac.new(
        key.encode("utf-8"), _MARK_DOMAIN + str(session_id).encode("ascii"), hashlib.sha256
    ).hexdigest()


def _of_session(
    tenant_id: uuid.UUID, session_id: uuid.UUID, request_id: uuid.UUID
) -> tuple[ColumnElement[bool], ...]:
    """The filter of the rows of one console session and one request, in one tenant."""
    return (
        ApprovalPresenceFailedStart.tenant_id == tenant_id,
        ApprovalPresenceFailedStart.request_id == request_id,
        ApprovalPresenceFailedStart.session_mark == _session_mark(session_id),
    )


async def _lock_request(
    db_session: AsyncSession, tenant_id: uuid.UUID, request_id: uuid.UUID
) -> None:
    """Take the row lock of the approval request, for the open transaction.

    It is the lock an approve, a reject and the expiry take
    (``SELECT ... FOR UPDATE`` on the request row), so the caller waits
    until a running approve of the request has committed or rolled back,
    and an approve waits for the caller. PostgreSQL releases the lock with
    the transaction. On SQLite (the unit tests, one writer) it does nothing.
    """
    await db_session.execute(
        select(ApprovalRequest.id)
        .where(ApprovalRequest.id == request_id, ApprovalRequest.tenant_id == tenant_id)
        .with_for_update()
    )


async def note_failed_start(
    session_id: uuid.UUID,
    request_id: uuid.UUID,
    *,
    tenant_id: uuid.UUID,
    challenge_id: uuid.UUID | None,
    reason: str,
) -> None:
    """Keep that the touch of *challenge_id* could not start, and why (*reason*).

    The new row replaces an older one of the same console session and
    request, in one transaction, under the lock of the request.
    """
    async with get_sessionmaker()() as db_session:
        await _lock_request(db_session, tenant_id, request_id)
        await db_session.execute(
            delete(ApprovalPresenceFailedStart).where(
                *_of_session(tenant_id, session_id, request_id)
            )
        )
        db_session.add(
            ApprovalPresenceFailedStart(
                tenant_id=tenant_id,
                request_id=request_id,
                session_mark=_session_mark(session_id),
                challenge_id=challenge_id,
                reason=reason,
                created_at=datetime.now(UTC),
            )
        )
        await db_session.commit()


async def forget_failed_start(
    session_id: uuid.UUID, request_id: uuid.UUID, *, tenant_id: uuid.UUID
) -> None:
    """Drop the failed start of this session and request, when there is one."""
    async with get_sessionmaker()() as db_session:
        await _lock_request(db_session, tenant_id, request_id)
        await db_session.execute(
            delete(ApprovalPresenceFailedStart).where(
                *_of_session(tenant_id, session_id, request_id)
            )
        )
        await db_session.commit()


def failed_start_note(
    session_id: uuid.UUID, request_id: uuid.UUID, *, tenant_id: uuid.UUID
) -> Callable[[AsyncSession, ApprovalAuth], Awaitable[ApprovalAuth]] | None:
    """The step that adds a failed start to the proof of an approve, or ``None``.

    ``None`` when the switch is off: then nothing is read. Else the step
    runs in the transaction of the approve. It takes the lock of the
    request first, so no failed start can be kept between its read and
    its delete. Then it reads the newest failed start of this console
    session for *request_id* and deletes every failed start of the
    request, which is decided when the approve commits. A refused approve
    rolls back and keeps the rows. With a failed start, the step sets
    ``presence_observe`` to ``{"result": the reason, "challenge_id":
    ...}``; ``challenge_id`` is left out when the start had no challenge.
    It only records: the sign-in check decides.
    """
    if get_settings().approval_presence_touch == "off":
        return None

    async def _add(db_session: AsyncSession, auth: ApprovalAuth) -> ApprovalAuth:
        await _lock_request(db_session, tenant_id, request_id)
        found = await db_session.execute(
            select(ApprovalPresenceFailedStart)
            .where(*_of_session(tenant_id, session_id, request_id))
            .order_by(ApprovalPresenceFailedStart.created_at.desc())
            .limit(1)
        )
        failed = found.scalar_one_or_none()
        presence_observe: dict[str, str] | None = None
        if failed is not None:
            presence_observe = {"result": failed.reason}
            if failed.challenge_id is not None:
                presence_observe["challenge_id"] = str(failed.challenge_id)
        await db_session.execute(
            delete(ApprovalPresenceFailedStart).where(
                ApprovalPresenceFailedStart.tenant_id == tenant_id,
                ApprovalPresenceFailedStart.request_id == request_id,
            )
        )
        if presence_observe is None:
            return auth
        return replace(auth, presence_observe=presence_observe)

    return _add
