# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The tables of a shadow run of the policy evaluator.

A shadow run of an earlier release
compared the evaluator's answer with the answer in force. The evaluator is
gone, and MEHO runs none any more. These two tables
keep what an earlier release found, so the result outlives the log and a restart:

* :class:`PolicyShadowCount`: per tenant, hour, kind and caller, how many
  answers were compared, how many differed and how many compares failed.
* :class:`PolicyShadowDifference`: one row per difference. It holds no
  parameter value and no secret.

:mod:`meho_backplane.policy.shadow_results` reads them and removes old rows.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, Index, Integer, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models import Base

__all__ = ["PolicyShadowCount", "PolicyShadowDifference"]


class PolicyShadowCount(Base):
    """The counts of one hour of a shadow run, for one tenant, kind and caller.

    ``kind`` is ``call`` or ``approval``. ``hour`` is the start of the hour
    in UTC. ``caller_sub`` is the login that asked, so a machine login reads
    only the counts of its own calls, as in the audit log.
    """

    __tablename__ = "policy_shadow_counts"

    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True)
    hour: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    kind: Mapped[str] = mapped_column(Text, primary_key=True)
    caller_sub: Mapped[str] = mapped_column(Text, primary_key=True)
    compared: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    differed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class PolicyShadowDifference(Base):
    """One answer where the policy evaluator and the answer in force differ.

    ``today_answer`` is the answer in force and ``shadow_answer`` the
    evaluator's: ``run``, ``wait`` or ``deny`` for a call, ``may_approve``
    or ``may_not_approve`` for an approval. ``shadow_rule`` is the
    evaluator's rule as ``<source>:<rule id>``. ``caller_kind`` is the kind
    of login (``user``, ``agent``, ``service``, ``runner``).
    """

    __tablename__ = "policy_shadow_differences"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    caller_sub: Mapped[str] = mapped_column(Text, nullable=False)
    caller_kind: Mapped[str] = mapped_column(Text, nullable=False)
    connector_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    today_answer: Mapped[str] = mapped_column(Text, nullable=False)
    shadow_answer: Mapped[str] = mapped_column(Text, nullable=False)
    shadow_rule: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index(
            "policy_shadow_differences_tenant_time_idx",
            "tenant_id",
            "occurred_at",
            postgresql_using="btree",
        ),
    )
