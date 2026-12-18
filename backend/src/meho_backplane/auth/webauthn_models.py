# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``webauthn_credentials`` and ``webauthn_challenges`` tables (migration ``0212``)."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    DateTime,
    Index,
    LargeBinary,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models import Base

__all__ = ["WebAuthnChallenge", "WebAuthnCredential"]

_JSON = JSON().with_variant(JSONB(), "postgresql")


class WebAuthnCredential(Base):
    """One approval passkey of one person in one tenant.

    Only public data: the credential id, the COSE public key, the signature
    counter and what the browser said about the device. ``revoked_at`` is set
    when the person removes the passkey; a removed passkey never signs in
    again. ``credential_id`` is unique over every tenant and person.
    """

    __tablename__ = "webauthn_credentials"
    __table_args__ = (
        UniqueConstraint("credential_id", name="webauthn_credentials_credential_id_key"),
        CheckConstraint("sign_count >= 0", name="ck_webauthn_credentials_sign_count"),
        Index("webauthn_credentials_tenant_id_idx", "tenant_id"),
        Index("webauthn_credentials_user_sub_idx", "user_sub"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    user_sub: Mapped[str] = mapped_column(Text, nullable=False)
    credential_id: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sign_count: Mapped[int] = mapped_column(BigInteger, nullable=False)
    transports: Mapped[list[str]] = mapped_column(_JSON, nullable=False)
    label: Mapped[str] = mapped_column(Text, nullable=False)
    aaguid: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class WebAuthnChallenge(Base):
    """One random challenge MEHO handed out; it works once, until ``expires_at``.

    ``purpose`` is ``register`` (add a passkey) or ``approve`` (approve one
    request). An ``approve`` challenge carries ``binding_hash``, the hash of
    what the approver saw, so the touch counts only for that request.
    """

    __tablename__ = "webauthn_challenges"
    __table_args__ = (
        UniqueConstraint("challenge_bytes", name="webauthn_challenges_challenge_bytes_key"),
        CheckConstraint(
            "purpose IN ('register', 'approve')", name="ck_webauthn_challenges_purpose"
        ),
        CheckConstraint(
            "purpose <> 'approve' OR binding_hash IS NOT NULL",
            name="ck_webauthn_challenges_approve_binding",
        ),
        Index("webauthn_challenges_tenant_user_idx", "tenant_id", "user_sub"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    user_sub: Mapped[str] = mapped_column(Text, nullable=False)
    purpose: Mapped[str] = mapped_column(Text, nullable=False)
    challenge_bytes: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    binding_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
