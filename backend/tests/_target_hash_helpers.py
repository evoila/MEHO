# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The hash a real wait writes for a stand-in target.

A request on a target records the hash of that target's connection settings
when it waits for approval (``target_hash``), and every run after the
approval compares it. The wait reads the target's stored row. A test whose
target is an in-memory stand-in, not a stored row, gives its request the
hash a wait on a stored target with the same settings writes:
:func:`record_target_hash`.
"""

from __future__ import annotations

import uuid
from typing import Any

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations.approval_resume_checks import target_hash_of

__all__ = ["record_target_hash"]


async def record_target_hash(request_id: uuid.UUID, target: Any) -> ApprovalRequest:
    """Give request *request_id* the hash of the stand-in *target*; return it as stored."""
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        row.target_hash = target_hash_of(target)
        await session.commit()
        stored = await session.get(ApprovalRequest, request_id)
    assert stored is not None
    return stored
