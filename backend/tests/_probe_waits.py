# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Make ``targets.probe`` wait for a person again, as an admin can.

``targets.probe`` is ``safe`` with no approval. Tests of the approved run of
an operation that names its target in its params still need a probe that
waits, so they store the raise an admin makes with ``meho connector edit-op
targets-registry-1.x targets.probe --safety caution``: install-wide, level
``caution``.
"""

from __future__ import annotations

from meho_backplane.connectors.targets.probe import TARGETS_PROBE_OP_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import OperationPolicyOverride
from meho_backplane.operations import reset_dispatcher_caches

__all__ = ["make_the_probe_wait"]


async def make_the_probe_wait() -> None:
    """Store an install-wide raise of ``targets.probe`` to ``caution``."""
    async with get_sessionmaker()() as session:
        session.add(
            OperationPolicyOverride(
                tenant_id=None,
                product="targets",
                version="1.x",
                impl_id="targets-registry",
                op_id=TARGETS_PROBE_OP_ID,
                safety_level="caution",
                set_by_sub="admin-raises-the-probe",
            )
        )
        await session.commit()
    reset_dispatcher_caches()
