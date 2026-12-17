# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Approval passkeys: add one (registration) and check a touch (assertion).

A person adds passkeys on the account page. A later step asks for a touch of
one of them right on the approvals page. This module holds both ceremonies;
the ``webauthn`` library checks the browser's answers.

* :func:`begin_registration` / :func:`finish_registration` -- add a passkey.
* :func:`begin_assertion` / :func:`verify_assertion` -- check a touch for
  one approval. The touch counts only for the request whose
  ``binding_hash`` the challenge carries.
* :func:`list_passkeys` / :func:`revoke_passkey` -- the person's passkeys
  in the current tenant, and removing one.

The rules, the same for both ceremonies:

* The rp id is the host of ``BACKPLANE_URL`` and the origin is its scheme,
  host and port. With ``BACKPLANE_URL`` empty or not ``https`` (``http``
  only for ``localhost``), nothing works (:class:`PasskeyNotConfiguredError`).
* The person must unlock the passkey (user verification, the ``UV`` flag).
  A touch without it is refused.
* A challenge is for one person in one tenant and one purpose, runs out
  after :data:`CHALLENGE_TTL` and works once: the first answer that names
  it marks it used, in its own commit, before the signature is checked. A
  second answer with the same challenge is refused, also when the first
  one failed.
* Every lookup names the tenant and the person. A passkey of another
  person or tenant is "not found".
* A signature counter that does not go up (when the device counts) is
  refused: the passkey may have been copied.

Adding and removing a passkey each write one ``audit_log`` row
(``passkey.register``, ``passkey.revoke``) in the same transaction as the
change, so the change never lands without its row. Logs and audit rows name
the person, tenant, passkey id and label, never the credential id, the
public key, a signature or a challenge. Every refusal is a
:class:`PasskeyRefusedError` with one plain sentence that is safe to show.

The routes must hand in a session without an open transaction
(:func:`~meho_backplane.db.engine.get_raw_session`): each step here opens
its own.
"""

from __future__ import annotations

import hashlib
import hmac
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, Final
from urllib.parse import urlsplit

import structlog
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import (
    parse_authentication_credential_json,
    parse_client_data_json,
    parse_registration_credential_json,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from meho_backplane.auth.webauthn_models import WebAuthnChallenge, WebAuthnCredential
from meho_backplane.db.models import AuditEventClass, AuditLog
from meho_backplane.memory.audit import INTERNAL_METHOD
from meho_backplane.request_usage.collector import current_request_id
from meho_backplane.settings import get_settings

__all__ = [
    "CHALLENGE_TTL",
    "MAX_LABEL_LENGTH",
    "MAX_OPEN_CHALLENGES",
    "MAX_PASSKEYS_PER_PERSON",
    "PASSKEY_REGISTER_AUDIT_PATH",
    "PASSKEY_REVOKE_AUDIT_PATH",
    "PURPOSE_APPROVE",
    "PURPOSE_REGISTER",
    "PasskeyError",
    "PasskeyNotConfiguredError",
    "PasskeyNotFoundError",
    "PasskeyRefusedError",
    "PasskeyStoreError",
    "RelyingParty",
    "begin_assertion",
    "begin_registration",
    "finish_registration",
    "list_passkeys",
    "relying_party",
    "revoke_passkey",
    "user_handle",
    "verify_assertion",
]

_log = structlog.get_logger(__name__)

#: How long a challenge works.
CHALLENGE_TTL: Final[timedelta] = timedelta(minutes=5)

#: The most passkeys one person may have in one tenant. Keeps the list
#: short and complete on one page.
MAX_PASSKEYS_PER_PERSON: Final[int] = 20

#: The longest label a person may give a passkey.
MAX_LABEL_LENGTH: Final[int] = 64

#: The most challenges one person may have open in one tenant. A new one
#: drops the oldest, so asking for options again and again stores no more.
MAX_OPEN_CHALLENGES: Final[int] = 5

PURPOSE_REGISTER: Final[str] = "register"
PURPOSE_APPROVE: Final[str] = "approve"

#: The ``path`` of the audit rows.
PASSKEY_REGISTER_AUDIT_PATH: Final[str] = "passkey.register"
PASSKEY_REVOKE_AUDIT_PATH: Final[str] = "passkey.revoke"

_RP_NAME: Final[str] = "MEHO"
_DEFAULT_LABEL: Final[str] = "Passkey"
_KNOWN_TRANSPORTS: Final[frozenset[str]] = frozenset(t.value for t in AuthenticatorTransport)

_NOT_VALID_ANY_MORE = "This passkey step is not valid any more. Start again."
_NOT_ACCEPTED = "MEHO did not accept this passkey answer. Start again."
_STORE_NOT_REACHED = "MEHO could not reach its database just now. Try again."
_DEFAULT_PORTS: Final[dict[str, int]] = {"https": 443, "http": 80}


class PasskeyError(Exception):
    """Base class; ``message`` is one plain sentence that is safe to show."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class PasskeyNotConfiguredError(PasskeyError):
    """``BACKPLANE_URL`` is empty or cannot carry passkeys."""


class PasskeyRefusedError(PasskeyError):
    """The browser's answer, the challenge or the request was refused."""


class PasskeyNotFoundError(PasskeyError):
    """No such passkey for this person in this tenant."""


class PasskeyStoreError(PasskeyError):
    """The database refused a write (also the audit row)."""


@dataclass(frozen=True)
class RelyingParty:
    """The rp id and the one origin the browser's answers must name."""

    rp_id: str
    origin: str


def relying_party() -> RelyingParty:
    """Return the rp id and origin from ``BACKPLANE_URL``, or raise.

    ``https`` is required; ``http`` only for ``localhost`` (browsers allow
    passkeys there). A path, user or query in the URL is ignored, and so
    is the default port (the browser leaves it out of the origin it sends).
    """
    raw = get_settings().backplane_url.strip()
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        host, port, parts = "", None, urlsplit("")
    scheme = parts.scheme.lower()
    if not host or scheme not in ("https", "http") or (scheme == "http" and host != "localhost"):
        raise PasskeyNotConfiguredError(
            "Passkeys need BACKPLANE_URL set to the https address of this console."
        )
    if port == _DEFAULT_PORTS[scheme]:
        port = None
    origin = f"{scheme}://{host}" if port is None else f"{scheme}://{host}:{port}"
    return RelyingParty(rp_id=host, origin=origin)


def user_handle(tenant_id: uuid.UUID, user_sub: str) -> bytes:
    """Return the WebAuthn user handle of a person in a tenant.

    A hash, so the device never stores the login id. It differs per tenant,
    so a passkey added in one tenant never replaces one of another tenant
    on the same device.
    """
    return hashlib.sha256(
        b"meho-passkey-user\x00" + tenant_id.bytes + user_sub.encode("utf-8")
    ).digest()


def _now() -> datetime:
    return datetime.now(UTC)


def _store_failed(
    event: str, *, user_sub: str, tenant_id: uuid.UUID, message: str = _STORE_NOT_REACHED
) -> PasskeyStoreError:
    """Log a database failure with safe fields only; return the error to raise.

    Raise it ``from None``: the database error text can hold the bound
    values (a challenge, a credential id).
    """
    _log.warning(event, operator_sub=user_sub, tenant_id=str(tenant_id))
    return PasskeyStoreError(message)


def _aware(value: datetime) -> datetime:
    """SQLite returns times without a zone; they are UTC."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _clean_label(raw: str) -> str:
    """Return the label without control characters, or refuse it."""
    label = " ".join(raw.split())
    if any(not ch.isprintable() for ch in label):
        raise PasskeyRefusedError("The passkey name has characters MEHO cannot show.")
    if len(label) > MAX_LABEL_LENGTH:
        raise PasskeyRefusedError(
            f"The passkey name is too long. Use at most {MAX_LABEL_LENGTH} characters."
        )
    return label or _DEFAULT_LABEL


def _active(tenant_id: uuid.UUID, user_sub: str) -> Any:
    return (
        (WebAuthnCredential.tenant_id == tenant_id)
        & (WebAuthnCredential.user_sub == user_sub)
        & WebAuthnCredential.revoked_at.is_(None)
    )


async def _active_credentials(
    db: AsyncSession, *, tenant_id: uuid.UUID, user_sub: str
) -> list[WebAuthnCredential]:
    result = await db.execute(
        select(WebAuthnCredential)
        .where(_active(tenant_id, user_sub))
        .order_by(WebAuthnCredential.created_at, WebAuthnCredential.id)
    )
    return list(result.scalars())


def _descriptors(rows: list[WebAuthnCredential]) -> list[PublicKeyCredentialDescriptor]:
    return [
        PublicKeyCredentialDescriptor(
            id=row.credential_id,
            transports=[
                AuthenticatorTransport(t) for t in row.transports if t in _KNOWN_TRANSPORTS
            ],
        )
        for row in rows
    ]


async def _store_challenge(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    user_sub: str,
    purpose: str,
    challenge: bytes,
    binding_hash: str | None,
) -> None:
    """Store a new challenge; drop the person's used, old and surplus ones."""
    now = _now()
    mine = (WebAuthnChallenge.tenant_id == tenant_id) & (WebAuthnChallenge.user_sub == user_sub)
    await db.execute(
        delete(WebAuthnChallenge).where(
            mine
            & (WebAuthnChallenge.consumed_at.is_not(None) | (WebAuthnChallenge.expires_at < now))
        )
    )
    newest = (
        select(WebAuthnChallenge.id)
        .where(mine)
        .order_by(WebAuthnChallenge.created_at.desc(), WebAuthnChallenge.id.desc())
        .limit(MAX_OPEN_CHALLENGES - 1)
    )
    await db.execute(delete(WebAuthnChallenge).where(mine & WebAuthnChallenge.id.not_in(newest)))
    db.add(
        WebAuthnChallenge(
            tenant_id=tenant_id,
            user_sub=user_sub,
            purpose=purpose,
            challenge_bytes=challenge,
            binding_hash=binding_hash,
            created_at=now,
            expires_at=now + CHALLENGE_TTL,
        )
    )


async def _consume_challenge(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    user_sub: str,
    purpose: str,
    client_data_json: bytes,
) -> tuple[bytes, str | None]:
    """Mark the challenge the answer names as used, and commit; return it.

    One ``UPDATE ... WHERE consumed_at IS NULL``, so of two answers with
    the same challenge only one finds it. Refuses an unknown, used, expired
    or other person's challenge. Returns the challenge and its binding hash.
    """
    try:
        challenge = parse_client_data_json(client_data_json).challenge
    except (WebAuthnException, ValueError, TypeError, KeyError, AttributeError):
        raise PasskeyRefusedError(_NOT_ACCEPTED) from None
    now = _now()
    try:
        async with db.begin():
            row = (
                await db.execute(
                    update(WebAuthnChallenge)
                    .where(
                        (WebAuthnChallenge.challenge_bytes == challenge)
                        & (WebAuthnChallenge.tenant_id == tenant_id)
                        & (WebAuthnChallenge.user_sub == user_sub)
                        & (WebAuthnChallenge.purpose == purpose)
                        & WebAuthnChallenge.consumed_at.is_(None)
                    )
                    .values(consumed_at=now)
                    .returning(WebAuthnChallenge.expires_at, WebAuthnChallenge.binding_hash)
                )
            ).one_or_none()
    except SQLAlchemyError:
        raise _store_failed(
            "passkey_challenge_store_failed", user_sub=user_sub, tenant_id=tenant_id
        ) from None
    if row is None or _aware(row.expires_at) <= now:
        _log.info(
            "passkey_challenge_refused",
            operator_sub=user_sub,
            tenant_id=str(tenant_id),
            purpose=purpose,
            reason="unknown_or_used" if row is None else "expired",
        )
        raise PasskeyRefusedError(_NOT_VALID_ANY_MORE)
    return challenge, row.binding_hash


def _audit_row(
    *,
    path: str,
    tenant_id: uuid.UUID,
    user_sub: str,
    started: float,
    payload: dict[str, Any],
) -> AuditLog:
    return AuditLog(
        event_class=AuditEventClass.SECURITY_EVENT,
        audit_query=False,
        occurred_at=_now(),
        operator_sub=user_sub,
        tenant_id=tenant_id,
        method=INTERNAL_METHOD,
        path=path,
        status_code=200,
        request_id=current_request_id(),
        duration_ms=Decimal(str(round((time.monotonic() - started) * 1000, 2))),
        payload=payload,
    )


async def begin_registration(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    user_sub: str,
    user_name: str,
) -> str:
    """Store a ``register`` challenge; return the creation options as JSON.

    The options ask for user verification and list the person's passkeys in
    this tenant, so the same device is not added twice.
    """
    rp = relying_party()
    try:
        async with db.begin():
            rows = await _active_credentials(db, tenant_id=tenant_id, user_sub=user_sub)
            if len(rows) >= MAX_PASSKEYS_PER_PERSON:
                raise PasskeyRefusedError(
                    f"You have {MAX_PASSKEYS_PER_PERSON} passkeys. "
                    "Remove one before you add another."
                )
            options = generate_registration_options(
                rp_id=rp.rp_id,
                rp_name=_RP_NAME,
                user_id=user_handle(tenant_id, user_sub),
                user_name=user_name or user_sub,
                timeout=int(CHALLENGE_TTL.total_seconds() * 1000),
                attestation=AttestationConveyancePreference.NONE,
                authenticator_selection=AuthenticatorSelectionCriteria(
                    resident_key=ResidentKeyRequirement.PREFERRED,
                    user_verification=UserVerificationRequirement.REQUIRED,
                ),
                exclude_credentials=_descriptors(rows),
            )
            await _store_challenge(
                db,
                tenant_id=tenant_id,
                user_sub=user_sub,
                purpose=PURPOSE_REGISTER,
                challenge=options.challenge,
                binding_hash=None,
            )
    except SQLAlchemyError:
        raise _store_failed(
            "passkey_register_options_store_failed", user_sub=user_sub, tenant_id=tenant_id
        ) from None
    return options_to_json(options)


async def finish_registration(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    user_sub: str,
    credential_json: str,
    label: str,
) -> WebAuthnCredential:
    """Check the browser's answer and store the passkey with its audit row.

    Refuses a malformed answer, an unknown, used or expired challenge, a
    wrong origin or rp id, an answer without user verification, and a
    credential id MEHO already has (for anyone, in any tenant).
    """
    started = time.monotonic()
    rp = relying_party()
    clean_label = _clean_label(label)
    try:
        credential = parse_registration_credential_json(credential_json)
    except (WebAuthnException, ValueError, TypeError, KeyError, AttributeError):
        raise PasskeyRefusedError(_NOT_ACCEPTED) from None
    challenge, _ = await _consume_challenge(
        db,
        tenant_id=tenant_id,
        user_sub=user_sub,
        purpose=PURPOSE_REGISTER,
        client_data_json=credential.response.client_data_json,
    )
    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=rp.rp_id,
            expected_origin=rp.origin,
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, TypeError, KeyError, AttributeError) as exc:
        _log.info(
            "passkey_register_refused",
            operator_sub=user_sub,
            tenant_id=str(tenant_id),
            reason=type(exc).__name__,
        )
        raise PasskeyRefusedError(_NOT_ACCEPTED) from None
    transports = sorted(
        {t.value for t in (credential.response.transports or [])} & _KNOWN_TRANSPORTS
    )
    row = WebAuthnCredential(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        user_sub=user_sub,
        credential_id=verified.credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
        transports=transports,
        label=clean_label,
        aaguid=verified.aaguid or None,
        created_at=_now(),
    )
    try:
        async with db.begin():
            count = await db.scalar(
                select(func.count())
                .select_from(WebAuthnCredential)
                .where(_active(tenant_id, user_sub))
            )
            if (count or 0) >= MAX_PASSKEYS_PER_PERSON:
                raise PasskeyRefusedError(
                    f"You have {MAX_PASSKEYS_PER_PERSON} passkeys. "
                    "Remove one before you add another."
                )
            db.add(row)
            await db.flush()
            db.add(
                _audit_row(
                    path=PASSKEY_REGISTER_AUDIT_PATH,
                    tenant_id=tenant_id,
                    user_sub=user_sub,
                    started=started,
                    payload={"passkey_id": str(row.id), "label": row.label, "aaguid": row.aaguid},
                )
            )
    except IntegrityError:
        _log.info(
            "passkey_register_refused",
            operator_sub=user_sub,
            tenant_id=str(tenant_id),
            reason="credential_id_taken",
        )
        raise PasskeyRefusedError("MEHO has this passkey already.") from None
    except SQLAlchemyError:
        raise _store_failed(
            "passkey_register_store_failed",
            user_sub=user_sub,
            tenant_id=tenant_id,
            message="MEHO could not store the passkey just now. Try again.",
        ) from None
    _log.info(
        "passkey_registered",
        operator_sub=user_sub,
        tenant_id=str(tenant_id),
        passkey_id=str(row.id),
    )
    return row


async def list_passkeys(
    db: AsyncSession, *, tenant_id: uuid.UUID, user_sub: str
) -> list[WebAuthnCredential]:
    """Return the person's passkeys in this tenant, oldest first (all of them)."""
    try:
        async with db.begin():
            return await _active_credentials(db, tenant_id=tenant_id, user_sub=user_sub)
    except SQLAlchemyError:
        raise _store_failed("passkey_list_failed", user_sub=user_sub, tenant_id=tenant_id) from None


async def revoke_passkey(
    db: AsyncSession, *, tenant_id: uuid.UUID, user_sub: str, passkey_id: uuid.UUID
) -> WebAuthnCredential:
    """Mark one of the person's passkeys in this tenant removed, with its audit row.

    Any other id (another person's, another tenant's, already removed)
    raises :class:`PasskeyNotFoundError`.
    """
    started = time.monotonic()
    try:
        async with db.begin():
            row = await db.scalar(
                select(WebAuthnCredential)
                .where(_active(tenant_id, user_sub) & (WebAuthnCredential.id == passkey_id))
                .with_for_update()
            )
            if row is None:
                raise PasskeyNotFoundError("No such passkey.")
            row.revoked_at = _now()
            db.add(
                _audit_row(
                    path=PASSKEY_REVOKE_AUDIT_PATH,
                    tenant_id=tenant_id,
                    user_sub=user_sub,
                    started=started,
                    payload={"passkey_id": str(row.id), "label": row.label, "aaguid": row.aaguid},
                )
            )
    except SQLAlchemyError:
        raise _store_failed(
            "passkey_revoke_store_failed",
            user_sub=user_sub,
            tenant_id=tenant_id,
            message="MEHO could not remove the passkey just now. Try again.",
        ) from None
    _log.info(
        "passkey_revoked",
        operator_sub=user_sub,
        tenant_id=str(tenant_id),
        passkey_id=str(passkey_id),
    )
    return row


async def begin_assertion(
    db: AsyncSession, *, tenant_id: uuid.UUID, user_sub: str, binding_hash: str
) -> str:
    """Store an ``approve`` challenge bound to *binding_hash*; return the options as JSON.

    The options allow only the person's passkeys in this tenant and ask for
    user verification. A person with no passkey is refused.
    """
    if not binding_hash:
        raise PasskeyRefusedError("A passkey touch must name the request it approves.")
    rp = relying_party()
    try:
        async with db.begin():
            rows = await _active_credentials(db, tenant_id=tenant_id, user_sub=user_sub)
            if not rows:
                raise PasskeyRefusedError("You have no passkey. Add one on your account page.")
            options = generate_authentication_options(
                rp_id=rp.rp_id,
                timeout=int(CHALLENGE_TTL.total_seconds() * 1000),
                allow_credentials=_descriptors(rows),
                user_verification=UserVerificationRequirement.REQUIRED,
            )
            await _store_challenge(
                db,
                tenant_id=tenant_id,
                user_sub=user_sub,
                purpose=PURPOSE_APPROVE,
                challenge=options.challenge,
                binding_hash=binding_hash,
            )
    except SQLAlchemyError:
        raise _store_failed(
            "passkey_touch_options_store_failed", user_sub=user_sub, tenant_id=tenant_id
        ) from None
    return options_to_json(options)


async def verify_assertion(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    user_sub: str,
    credential_json: str,
    binding_hash: str,
) -> WebAuthnCredential:
    """Check a passkey touch for the request named by *binding_hash*.

    Refuses a malformed answer, an unknown, used or expired challenge, a
    challenge for another request, a passkey that is not the person's in
    this tenant (or was removed), a wrong origin or rp id, a bad signature,
    a touch without user verification and a counter that did not go up.
    On success the new counter and the use time are stored.
    """
    rp = relying_party()
    try:
        credential = parse_authentication_credential_json(credential_json)
    except (WebAuthnException, ValueError, TypeError, KeyError, AttributeError):
        raise PasskeyRefusedError(_NOT_ACCEPTED) from None
    challenge, bound_to = await _consume_challenge(
        db,
        tenant_id=tenant_id,
        user_sub=user_sub,
        purpose=PURPOSE_APPROVE,
        client_data_json=credential.response.client_data_json,
    )
    if not binding_hash or not hmac.compare_digest(
        (bound_to or "").encode("utf-8"), binding_hash.encode("utf-8")
    ):
        _log.info(
            "passkey_assertion_refused",
            operator_sub=user_sub,
            tenant_id=str(tenant_id),
            reason="other_request",
        )
        raise PasskeyRefusedError(_NOT_VALID_ANY_MORE)
    try:
        async with db.begin():
            row = await db.scalar(
                select(WebAuthnCredential)
                .where(
                    _active(tenant_id, user_sub)
                    & (WebAuthnCredential.credential_id == credential.raw_id)
                )
                .with_for_update()
            )
            if row is None:
                _log.info(
                    "passkey_assertion_refused",
                    operator_sub=user_sub,
                    tenant_id=str(tenant_id),
                    reason="unknown_passkey",
                )
                raise PasskeyRefusedError(_NOT_ACCEPTED)
            try:
                verified = verify_authentication_response(
                    credential=credential,
                    expected_challenge=challenge,
                    expected_rp_id=rp.rp_id,
                    expected_origin=rp.origin,
                    credential_public_key=row.public_key,
                    credential_current_sign_count=row.sign_count,
                    require_user_verification=True,
                )
            except (WebAuthnException, ValueError, TypeError, KeyError, AttributeError) as exc:
                _log.info(
                    "passkey_assertion_refused",
                    operator_sub=user_sub,
                    tenant_id=str(tenant_id),
                    passkey_id=str(row.id),
                    reason=type(exc).__name__,
                )
                raise PasskeyRefusedError(_NOT_ACCEPTED) from None
            row.sign_count = verified.new_sign_count
            row.last_used_at = _now()
    except SQLAlchemyError:
        raise _store_failed(
            "passkey_assertion_store_failed",
            user_sub=user_sub,
            tenant_id=tenant_id,
            message="MEHO could not check the passkey just now. Try again.",
        ) from None
    return row
