# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The passkey touch of a run approval (#6220).

With ``APPROVAL_PRESENCE_TOUCH=required``, a run approval list that holds a
``dangerous`` entry is approved only with a passkey touch made for that
list (:meth:`~meho_backplane.operations.run_approvals.RunApprovalService.approve`).
A list with only ``safe`` and ``caution`` entries keeps the fresh sign-in.

The touch uses the challenge rows of the approval touch
(:mod:`meho_backplane.operations.approval_presence`), with its own binding:

* ``request_ids`` holds one value, ``run_approval:<id>`` (:func:`run_touch_subject`),
  so the row never names an approval request;
* the **card hash** is the hash of the ordered entry list
  (:func:`entry_list_hash`): what the person sees on the list;
* the **binding hash** is SHA-256 over a fixed, versioned encoding
  (:data:`RUN_BINDING_ALGORITHM`) of the tenant, the run approval id, the
  entry list hash and 32 random bytes of the server
  (:func:`compute_run_binding_hash`). Keycloak signs it into the ID token
  of the touch as the ``nonce``.

A touch of an approval request never approves a run approval, and the
other way round: the subject and the algorithm differ, so the binding
check fails. When the entry list changed after the touch started, the
binding built again differs, and the approve is refused (fail closed).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Final

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.approval_sign_in import TouchBinding
from meho_backplane.auth.operator import Operator
from meho_backplane.db.models import ApprovalPresenceChallenge, RunApproval
from meho_backplane.operations.approval_presence import match_code, use_challenge
from meho_backplane.settings import get_settings

__all__ = [
    "RUN_BINDING_ALGORITHM",
    "compute_run_binding_hash",
    "entry_list_hash",
    "open_run_touch",
    "run_touch_binding",
    "run_touch_page",
    "run_touch_subject",
    "start_run_touch",
    "use_run_touch",
]

_log = structlog.get_logger(__name__)

#: The name and version of the binding encoding of a run approval touch.
RUN_BINDING_ALGORITHM: Final[str] = "sha256/meho-run-touch-binding-v1"

#: How many random bytes of the server go into the binding hash.
_SERVER_RANDOM_BYTES: Final[int] = 32


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def run_touch_subject(run_approval_id: uuid.UUID) -> str:
    """The one ``request_ids`` value of the challenge row of a run approval touch."""
    return f"run_approval:{run_approval_id}"


def run_touch_page(run_approval_id: uuid.UUID, challenge_id: uuid.UUID | None = None) -> str:
    """The console page of the run approval, where the person makes the touch.

    With *challenge_id* (the link of the command line), the page shows the
    touch card of that challenge to the person who made it.
    """
    page = f"/ui/run-approvals/{run_approval_id}"
    return page if challenge_id is None else f"{page}?challenge={challenge_id}"


def entry_list_hash(entries: Sequence[Mapping[str, object]]) -> str:
    """SHA-256 (hex) over the entry list, in its stored order.

    A changed, added, removed or moved entry gives another hash.
    """
    return _sha256(_canonical([dict(entry) for entry in entries]))


def compute_run_binding_hash(
    tenant_id: uuid.UUID,
    run_approval_id: uuid.UUID,
    *,
    entries_hash: str,
    server_random: str,
) -> str:
    """SHA-256 (hex) over the fixed encoding :data:`RUN_BINDING_ALGORITHM`."""
    encoding = {
        "algorithm": RUN_BINDING_ALGORITHM,
        "tenant_id": str(tenant_id),
        "run_approval_id": str(run_approval_id),
        "entry_list_hash": entries_hash,
        "server_random": server_random,
    }
    return _sha256(_canonical(encoding))


def run_touch_binding(challenge: ApprovalPresenceChallenge) -> TouchBinding:
    """The ``binding`` block that an approve with this challenge records."""
    return TouchBinding(
        algorithm=RUN_BINDING_ALGORITHM,
        hash=challenge.binding_hash,
        request_ids=tuple(challenge.request_ids),
        card_hash=challenge.card_hash,
        challenge_id=str(challenge.id),
    )


async def start_run_touch(
    session: AsyncSession,
    *,
    operator: Operator,
    row: RunApproval,
    channel: str,
    session_kind: str,
    now: datetime | None = None,
) -> ApprovalPresenceChallenge:
    """Make the challenge row of one touch for the run approval *row* (flushed, not committed).

    The caller checked that *row* is pending, in the operator's tenant, and
    that the operator may approve it.
    """
    created_at = now or datetime.now(UTC)
    server_random = secrets.token_bytes(_SERVER_RANDOM_BYTES).hex()
    entries_hash = entry_list_hash(row.entries)
    binding_hash = compute_run_binding_hash(
        row.tenant_id, row.id, entries_hash=entries_hash, server_random=server_random
    )
    challenge = ApprovalPresenceChallenge(
        id=uuid.uuid4(),
        tenant_id=row.tenant_id,
        approver_sub=operator.sub,
        request_ids=[run_touch_subject(row.id)],
        binding_hash=binding_hash,
        server_random=server_random,
        card_hash=entries_hash,
        match_code=match_code(binding_hash),
        created_at=created_at,
        expires_at=created_at
        + timedelta(seconds=get_settings().approval_presence_touch_valid_seconds),
        channel=channel,
        session_kind=session_kind,
    )
    session.add(challenge)
    await session.flush()
    _log.info(
        "run_approval_touch_started",
        challenge_id=str(challenge.id),
        operator_sub=operator.sub,
        run_approval_id=str(row.id),
        channel=channel,
    )
    return challenge


async def open_run_touch(
    session: AsyncSession,
    challenge_id: uuid.UUID,
    *,
    operator: Operator,
    run_approval_id: uuid.UUID,
    now: datetime | None = None,
) -> ApprovalPresenceChallenge | None:
    """The operator's own unused, live challenge of *run_approval_id*, else ``None``.

    This only reads: :func:`use_run_touch` checks again and marks the row used.
    """
    challenge = await session.get(ApprovalPresenceChallenge, challenge_id)
    if (
        challenge is None
        or challenge.tenant_id != operator.tenant_id
        or challenge.approver_sub != operator.sub
        or list(challenge.request_ids) != [run_touch_subject(run_approval_id)]
        or challenge.used_at is not None
    ):
        return None
    expires_at = challenge.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    return challenge if (now or datetime.now(UTC)) < expires_at else None


async def use_run_touch(
    session: AsyncSession,
    challenge_id: uuid.UUID,
    *,
    operator: Operator,
    nonce: str,
    row: RunApproval,
) -> ApprovalPresenceChallenge:
    """Check the challenge of a touch for the run approval *row* and mark it used (not committed).

    The checks of :func:`~meho_backplane.operations.approval_presence.use_touch`
    (own row, own tenant, unused, not ended, ``nonce`` equal to the binding
    hash), and the binding must still hold: the row names *row*, and the
    entry list read again in this transaction gives the same binding hash.
    Else :class:`~meho_backplane.operations.approval_presence.TouchChallengeError`.
    """

    async def _still_holds(db_session: AsyncSession, challenge: ApprovalPresenceChallenge) -> bool:
        if list(challenge.request_ids) != [run_touch_subject(row.id)]:
            return False
        stored = await db_session.scalar(
            select(RunApproval.entries)
            .where(RunApproval.id == row.id, RunApproval.tenant_id == challenge.tenant_id)
            .execution_options(populate_existing=True)
        )
        if stored is None:
            return False
        entries_hash = entry_list_hash(stored)
        binding_hash = compute_run_binding_hash(
            challenge.tenant_id,
            row.id,
            entries_hash=entries_hash,
            server_random=challenge.server_random,
        )
        return hmac.compare_digest(entries_hash, challenge.card_hash) and hmac.compare_digest(
            binding_hash, challenge.binding_hash
        )

    return await use_challenge(
        session, challenge_id, operator=operator, nonce=nonce, still_holds=_still_holds
    )
