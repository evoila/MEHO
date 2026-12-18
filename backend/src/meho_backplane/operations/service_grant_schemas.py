# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Pydantic v2 shapes for the service-principal standing-grant surface (#3151).

Three shapes for the operator-only REST surface
(:mod:`meho_backplane.api.v1.service_grants`):

* :class:`ServiceGrantCreate` — body for creating a grant. Creating a
  grant IS the operator's upfront approval, so ``reason`` is **required**;
  ``op_id`` and ``connector_id`` are exact (no glob). The target scope is an
  explicit list of target ids, or an empty list for an op that has no
  target. No wildcard and no pattern names a target.
* :class:`ServiceGrantRead` — row shape every accessor returns.
* :class:`ServiceGrantListResponse` — list-endpoint envelope; create
  returns it too, one grant per named target.

All shapes set ``extra="forbid"`` so an unknown field is a 422 at the
boundary rather than a silent no-op — the same strictness the agent-grant
schemas apply.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

__all__ = [
    "MAX_GRANT_TARGETS",
    "ServiceGrantCreate",
    "ServiceGrantListResponse",
    "ServiceGrantRead",
]

#: The most targets one create request may name.
MAX_GRANT_TARGETS = 50


class ServiceGrantCreate(BaseModel):
    """Body for creating a standing scoped auto-approval grant.

    ``extra="forbid"`` rejects unknown fields with 422, so the removed
    ``target_id``, ``target_product`` and ``target_name_pattern`` fields
    are refused too. ``op_id`` and ``connector_id`` name one exact operation
    on one exact connector, with deliberately **no wildcards**.
    ``target_ids`` is an explicit list of target ids. MEHO checks each
    target by itself and stores one grant per target, so a call is covered
    only on a target the list names. An empty list makes one grant for an
    op that has no target; it never means "any target".
    """

    model_config = ConfigDict(extra="forbid")

    principal_sub: str = Field(
        min_length=1,
        max_length=512,
        description="JWT sub of the service principal the grant authorises (no wildcard).",
    )
    op_id: str = Field(
        min_length=1,
        max_length=512,
        description="Exact operation id, no glob (e.g. 'POST:/repos/{owner}/{repo}/issues').",
    )
    connector_id: str = Field(
        min_length=1,
        max_length=256,
        description="Exact '<impl_id>-<version>' connector id, e.g. 'gh-rest-3'.",
    )
    target_ids: list[UUID] = Field(
        default_factory=list,
        max_length=MAX_GRANT_TARGETS,
        description=(
            "The ids of the targets the grant covers, each named on its own. "
            "MEHO stores one grant per target. An empty list makes one grant "
            "for an op that has no target; it never means any target."
        ),
    )
    reason: str = Field(
        min_length=1,
        max_length=2048,
        description="Operator's upfront justification (creating the grant is the review).",
    )
    expires_at: datetime | None = Field(
        default=None,
        description="Optional UTC expiry; null = standing (permanent) grant; must be future.",
    )

    @field_validator("target_ids")
    @classmethod
    def _reject_repeated_targets(cls, value: list[UUID]) -> list[UUID]:
        """Refuse a list that names one target twice."""
        repeated = sorted({str(item) for item in value if value.count(item) > 1})
        if repeated:
            raise ValueError(f"target_ids names a target more than once: {', '.join(repeated)}")
        return value


class ServiceGrantRead(BaseModel):
    """Row shape every accessor returns.

    ``from_attributes=True`` allows direct construction from an ORM row.
    Exposes ``revoked_at`` / ``revoked_by_sub`` / ``revoked_reason`` so
    callers can tell a live grant from a revoked one in the history, and why
    it was revoked.

    ``orphaned`` / ``orphan_remediation`` are filled in by the service when
    it reads the grant (see
    :func:`~meho_backplane.operations.service_grants.classify_orphaned_grants`);
    building the shape straight from an ORM row leaves them at the
    not-orphaned default.
    """

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    principal_sub: str
    op_id: str
    connector_id: str
    # The one target this grant covers; null for an op that has no target.
    target_id: UUID | None
    reason: str
    created_by_sub: str
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    revoked_by_sub: str | None
    revoked_reason: str | None
    # Read-time classification (#3430), not a stored column. True when the
    # grant is not revoked and its ``target_id`` no longer points at a live
    # target (the target was deleted, or registered again under a new id),
    # or when it is a row of an older release that names its targets by a
    # product or a name pattern. Such a grant can never match a dispatch.
    # MEHO never revokes it by itself; ``orphan_remediation`` tells the
    # operator what to do.
    orphaned: bool = False
    orphan_remediation: str | None = None
    # Always False: MEHO makes and lists no delete grant. The field stays
    # so the answer keeps its shape.
    delete_grant: bool = False


class ServiceGrantListResponse(BaseModel):
    """Response envelope for ``GET`` and ``POST /api/v1/service-principals/grants``."""

    model_config = ConfigDict(frozen=True)

    grants: list[ServiceGrantRead]
