# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Instance-wide state rows: sandbox mode, embedding state, operation
catalog state, and instance settings revisions.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import sqlalchemy as sa
from sqlalchemy import (
    Boolean,
    DateTime,
    Index,
    Integer,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import _PORTABLE_JSON, Base

__all__ = [
    "EmbeddingState",
    "InstanceSettingsRevision",
    "OperationCatalogState",
    "SandboxModeState",
]


class SandboxModeState(Base):
    """The stored sandbox mode: exactly one row, fixed for the database (#4622).

    An older release wrote the row at its first start and checked it at
    every start. MEHO no longer reads or writes it: sandbox mode is gone,
    and test mode (:mod:`meho_backplane.yolo_mode`) stores nothing. The
    table stays, because a database step only adds.
    """

    __tablename__ = "sandbox_mode_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    sandbox_mode: Mapped[bool] = mapped_column(Boolean, nullable=False)
    stored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (sa.CheckConstraint("id = 1", name="ck_sandbox_mode_state_single_row"),)


class EmbeddingState(Base):
    """Which embedding model made the stored vectors: exactly one row.

    The migration writes the model the install runs at upgrade time. MEHO
    compares the row with ``RETRIEVAL_EMBEDDING_MODEL`` at every start and
    logs ``embedding_model_mismatch`` when they differ. The command
    ``python -m meho_backplane.retrieval.reembed`` updates the row after it
    has embedded every stored vector again.
    """

    __tablename__ = "embedding_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    model: Mapped[str] = mapped_column(Text, nullable=False)
    dimension: Mapped[int] = mapped_column(Integer, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (sa.CheckConstraint("id = 1", name="ck_embedding_state_single_row"),)


class OperationCatalogState(Base):
    """Which release last wrote the built-in operation rows: one row (#5019).

    Written by :func:`~meho_backplane.operations.typed_register.run_typed_op_registrars`
    in the same transaction as the typed and composite
    :class:`EndpointDescriptor` rows, so it changes only when those rows
    change. ``written_by_release`` is the commit hash of the build
    (``GIT_SHA``, as ``GET /version`` reports it). A pod compares it with
    its own release to notice rows written by another release.
    """

    __tablename__ = "operation_catalog_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    written_by_release: Mapped[str] = mapped_column(Text, nullable=False)
    written_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (sa.CheckConstraint("id = 1", name="ck_operation_catalog_state_single_row"),)


class InstanceSettingsRevision(Base):
    """One applied settings-file import (``POST /api/v1/settings/import``).

    Append-only: the service only INSERTs, and on PostgreSQL migration
    ``0136`` installs a ``BEFORE UPDATE OR DELETE`` trigger that refuses any
    mutation (a copy of the ``audit_log`` trigger from ``0100``). An import
    that changes nothing writes no row.

    ``spec_before`` / ``spec_after`` hold the ``spec`` of the tenants the
    import touched, in the export's shape; the diff is worked out on read
    (see :mod:`meho_backplane.instance_settings.diff`). ``audit_id`` is the
    import request's ``audit_log`` id; the ``tenant_convention_history``
    rows the import wrote link to it by ``request_id``. ``actor_sub`` is
    always the human operator (machine principals cannot import).
    """

    __tablename__ = "instance_settings_revision"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    ts: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    actor_sub: Mapped[str] = mapped_column(Text, nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    file_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    api_version: Mapped[str] = mapped_column(Text, nullable=False)
    exported_from: Mapped[dict[str, object] | None] = mapped_column(_PORTABLE_JSON, nullable=True)
    spec_before: Mapped[dict[str, object]] = mapped_column(_PORTABLE_JSON, nullable=False)
    spec_after: Mapped[dict[str, object]] = mapped_column(_PORTABLE_JSON, nullable=False)
    summary: Mapped[dict[str, object]] = mapped_column(_PORTABLE_JSON, nullable=False)

    __table_args__ = (Index("instance_settings_revision_ts_idx", "ts"),)
