# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``ui_pending_flows`` table (migration ``0213``)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Index, LargeBinary, Text
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models import Base

__all__ = ["UIPendingFlow"]


class UIPendingFlow(Base):
    """One unfinished console sign-in or passkey touch, until its callback.

    ``state_hash`` is the SHA-256 (hex) of the OAuth ``state``, so the
    table never holds a ``state`` a reader could replay. ``payload`` is
    the Fernet-encrypted JSON of the flow (PKCE ``code_verifier``,
    browser binding, return path, and the touch data); it is encrypted
    with ``UI_SESSION_ENCRYPTION_KEY``, the key of the session tokens.
    ``created_at`` is when the flow started; the flow ends
    ``AUTHORIZATION_FLOW_TTL_SECONDS`` later.

    Storage only: :mod:`meho_backplane.ui.auth.verifier_store` owns the
    rules (one-time take, expiry, size limit).
    """

    __tablename__ = "ui_pending_flows"
    __table_args__ = (Index("ui_pending_flows_created_at_idx", "created_at"),)

    state_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
