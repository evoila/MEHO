# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The passkey touch of a standing grant change (#6220).

A standing grant is a person's approval given in advance: it lets a
service or an agent run an operation with no approval per call. With
``APPROVAL_PRESENCE_TOUCH=required``, creating, raising (elevate) or
deleting a service grant or an agent grant needs the same proof of a
person as one dangerous approval: a passkey touch.

Only the web console makes the touch (``/ui/grants``). REST and MCP
answer with :class:`GrantTouchRequiredError`, which names that page.

The touch uses the challenge table of the approval touch
(:class:`~meho_backplane.db.models.ApprovalPresenceChallenge`) with an
empty ``request_ids`` list, so an approve can never use it and a grant
change can never use the touch of an approve:

* the **card** is the grant change as the person saw it: for a create,
  the kind (``agent`` or ``service``) and the checked grant fields
  (principal, operation, target, expiry, reason or verdict); for a
  delete, the kind and the grant id (:func:`grant_card`);
* the **card hash** is SHA-256 over the card;
* the **binding hash** is SHA-256 over :data:`GRANT_BINDING_ALGORITHM`,
  the tenant, the card hash and 32 random bytes of the server. MEHO
  sends it to Keycloak as the ``nonce``.

:func:`use_grant_touch` checks the row and marks it used. It refuses a
card that differs from the one of the touch (``grant_changed``), so a
grant change that differs from the shown one fails.

With the switch ``off`` or ``observe`` nothing here runs, and a grant
change works as before.
"""

from __future__ import annotations

import hmac
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal, NoReturn

import structlog
from sqlalchemy import CursorResult, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.approval_sign_in import TouchBinding, TouchPresence, touch_required
from meho_backplane.auth.operator import Operator
from meho_backplane.db.models import ApprovalPresenceChallenge
from meho_backplane.operations.approval_presence import (
    TouchChallengeError,
    TouchRefusal,
    _as_utc,
    _canonical,
    _sha256,
    match_code,
)
from meho_backplane.operations.approval_queue import take_approval_lock
from meho_backplane.settings import get_settings

__all__ = [
    "GRANT_BINDING_ALGORITHM",
    "GRANT_TOUCH_URL",
    "GrantAction",
    "GrantKind",
    "GrantTouchRequiredError",
    "grant_card",
    "grant_touch_audit",
    "grant_touch_required",
    "open_grant_touch",
    "read_grant_card",
    "refuse_grant_change_without_touch",
    "start_grant_touch",
    "use_grant_touch",
]

#: The name and version of the binding hash encoding of a grant touch.
GRANT_BINDING_ALGORITHM: Final[str] = "sha256/meho-grant-touch-binding-v1"

#: The console page where a person changes a standing grant with the touch.
GRANT_TOUCH_URL: Final[str] = "/ui/grants"

#: Same lock scope as the approval touch: one challenge row, one lock.
_LOCK_SCOPE: Final[str] = "approval-presence-touch"

_SERVER_RANDOM_BYTES: Final[int] = 32

GrantKind = Literal["agent", "service"]
GrantAction = Literal["create", "revoke"]


class GrantTouchRequiredError(Exception):
    """A standing grant change needs a passkey touch (``APPROVAL_PRESENCE_TOUCH=required``).

    ``touch_url`` is the console page where the person makes the change
    with the touch. REST answers ``401`` ``touch_required`` with it.
    """

    def __init__(self) -> None:
        self.touch_url = GRANT_TOUCH_URL
        super().__init__(
            "Creating, raising or deleting a standing grant needs a passkey touch. "
            f"Make the change in the web console with your passkey: {self.touch_url}"
        )


def _log() -> Any:
    # Resolved per call so test capture (structlog.testing.capture_logs) works.
    return structlog.get_logger(__name__)


def grant_touch_required() -> bool:
    """Whether a standing grant change needs a passkey touch now."""
    return get_settings().approval_presence_touch == "required"


def refuse_grant_change_without_touch() -> None:
    """The REST gate of a grant create, elevate or delete (a FastAPI dependency).

    With ``APPROVAL_PRESENCE_TOUCH=required`` it answers ``401``
    ``touch_required`` with the console page of the touch: a REST call
    carries no passkey touch. With ``off`` or ``observe`` it lets the call
    through.
    """
    if grant_touch_required():
        exc = GrantTouchRequiredError()
        raise touch_required(message=str(exc), touch_url=exc.touch_url)


def grant_card(
    kind: GrantKind,
    action: GrantAction,
    *,
    fields: dict[str, Any] | None = None,
    grant_id: uuid.UUID | None = None,
) -> str:
    """The canonical text of one grant change, as the person sees it.

    A create carries the checked grant *fields* (the ``model_dump`` of the
    create schema, in JSON mode). A delete carries the *grant_id*. The text
    is the same for the same change, so its hash names the change. An
    unknown *kind* or *action* raises :class:`ValueError`.
    """
    if kind not in ("agent", "service"):
        raise ValueError("a grant card names an agent or a service grant")
    if action not in ("create", "revoke"):
        raise ValueError("a grant card names a create or a revoke")
    if action == "create":
        if fields is None or grant_id is not None:
            raise ValueError("a create names the grant fields and no grant id")
        return _canonical({"kind": kind, "action": action, "grant": fields})
    if grant_id is None or fields is not None:
        raise ValueError("a delete names the grant id and no grant fields")
    return _canonical({"kind": kind, "action": action, "grant_id": str(grant_id)})


def read_grant_card(card: str) -> dict[str, Any]:
    """The grant change of a card made by :func:`grant_card`.

    Text that is not a JSON object raises :class:`ValueError`, also JSON
    nested too deep to read.
    """
    try:
        value = json.loads(card)
    except RecursionError as exc:
        raise ValueError("a grant card is nested too deep") from exc
    if not isinstance(value, dict):
        raise ValueError("a grant card is a JSON object")
    return value


def _binding_hash(tenant_id: uuid.UUID, card_hash: str, server_random: str) -> str:
    return _sha256(
        _canonical(
            {
                "algorithm": GRANT_BINDING_ALGORITHM,
                "tenant_id": str(tenant_id),
                "card_hash": card_hash,
                "server_random": server_random,
            }
        )
    )


async def start_grant_touch(
    session: AsyncSession,
    *,
    operator: Operator,
    card: str,
    session_kind: str,
    now: datetime | None = None,
) -> ApprovalPresenceChallenge:
    """Make the challenge row of the touch of one grant change (flushed, not committed)."""
    created_at = now or datetime.now(UTC)
    server_random = secrets.token_bytes(_SERVER_RANDOM_BYTES).hex()
    card_hash = _sha256(card)
    binding_hash = _binding_hash(operator.tenant_id, card_hash, server_random)
    valid_seconds = get_settings().approval_presence_touch_valid_seconds
    challenge = ApprovalPresenceChallenge(
        id=uuid.uuid4(),
        tenant_id=operator.tenant_id,
        approver_sub=operator.sub,
        request_ids=[],
        binding_hash=binding_hash,
        server_random=server_random,
        card_hash=card_hash,
        match_code=match_code(binding_hash),
        created_at=created_at,
        expires_at=created_at + timedelta(seconds=valid_seconds),
        channel="web",
        session_kind=session_kind,
    )
    session.add(challenge)
    await session.flush()
    _log().info("grant_touch_started", challenge_id=str(challenge.id), operator_sub=operator.sub)
    return challenge


async def open_grant_touch(
    session: AsyncSession,
    challenge_id: uuid.UUID,
    *,
    operator: Operator,
    card: str,
    now: datetime | None = None,
) -> ApprovalPresenceChallenge | None:
    """The operator's own grant challenge for *card*, when it can still be used.

    ``None`` when there is no such row, it belongs to another person or
    tenant, it is the touch of an approve, it names another grant change,
    it was used, or it has ended. This only reads.
    """
    challenge = await session.get(ApprovalPresenceChallenge, challenge_id)
    if (
        challenge is None
        or challenge.tenant_id != operator.tenant_id
        or challenge.approver_sub != operator.sub
        or list(challenge.request_ids) != []
        or not hmac.compare_digest(_sha256(card), challenge.card_hash)
        or challenge.used_at is not None
        or (now or datetime.now(UTC)) >= _as_utc(challenge.expires_at)
    ):
        return None
    return challenge


def _refuse(challenge_id: uuid.UUID, operator: Operator, reason: TouchRefusal) -> NoReturn:
    _log().warning(
        "grant_touch_refused",
        challenge_id=str(challenge_id),
        operator_sub=operator.sub,
        reason=reason,
    )
    raise TouchChallengeError(reason)


async def use_grant_touch(
    session: AsyncSession,
    challenge_id: uuid.UUID,
    *,
    operator: Operator,
    nonce: str,
    card: str,
    now: datetime | None = None,
) -> ApprovalPresenceChallenge:
    """Check a grant challenge row and mark it used; return it (not committed).

    The row must be the operator's own, in their tenant, the touch of a
    grant change (no request ids), unused, not ended, with a binding hash
    equal to *nonce* (the ``nonce`` of the touch's ID token), and *card*
    must be the grant change the person saw. Else
    :class:`~meho_backplane.operations.approval_presence.TouchChallengeError`
    (``grant_changed`` for another card). The mark is a conditional
    ``UPDATE ... WHERE used_at IS NULL`` under the lock of the row, so one
    touch makes one change.
    """
    await take_approval_lock(session, _LOCK_SCOPE, str(challenge_id))
    found = await session.execute(
        select(ApprovalPresenceChallenge)
        .where(ApprovalPresenceChallenge.id == challenge_id)
        .execution_options(populate_existing=True)
    )
    challenge = found.scalar_one_or_none()
    if (
        challenge is None
        or challenge.tenant_id != operator.tenant_id
        or challenge.approver_sub != operator.sub
        or list(challenge.request_ids) != []
    ):
        _refuse(challenge_id, operator, "not_found")
    used_at = now or datetime.now(UTC)
    if challenge.used_at is not None:
        _refuse(challenge_id, operator, "used")
    if used_at >= _as_utc(challenge.expires_at):
        _refuse(challenge_id, operator, "expired")
    if not hmac.compare_digest(nonce.encode(), challenge.binding_hash.encode()):
        _refuse(challenge_id, operator, "nonce_mismatch")
    card_hash = _sha256(card)
    if not hmac.compare_digest(card_hash, challenge.card_hash) or not hmac.compare_digest(
        _binding_hash(challenge.tenant_id, card_hash, challenge.server_random),
        challenge.binding_hash,
    ):
        _refuse(challenge_id, operator, "grant_changed")
    marked = await session.execute(
        update(ApprovalPresenceChallenge)
        .where(
            ApprovalPresenceChallenge.id == challenge_id,
            ApprovalPresenceChallenge.used_at.is_(None),
        )
        .values(used_at=used_at)
        .execution_options(synchronize_session=False)
    )
    if not isinstance(marked, CursorResult) or marked.rowcount != 1:
        _refuse(challenge_id, operator, "used")
    challenge.used_at = used_at
    _log().info("grant_touch_used", challenge_id=str(challenge_id), operator_sub=operator.sub)
    return challenge


def grant_touch_audit(
    challenge: ApprovalPresenceChallenge, presence: TouchPresence
) -> dict[str, Any]:
    """The ``grant_touch`` block of the audit row of a grant change made with the touch."""
    binding = TouchBinding(
        algorithm=GRANT_BINDING_ALGORITHM,
        hash=challenge.binding_hash,
        request_ids=(),
        card_hash=challenge.card_hash,
        challenge_id=str(challenge.id),
    )
    return {
        "method": "passkey_touch",
        "presence": presence.audit_payload(),
        "binding": binding.audit_payload(),
    }
