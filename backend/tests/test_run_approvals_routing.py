# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A routing entry of a stored policy file does not change who approves a run approval.

A run approval lists many operations. The one approve rule decides who may
approve the list. The ``routing`` section of a policy file is only stored.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
import structlog

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import TenantPolicy
from meho_backplane.operations.run_approval_schemas import RunApprovalCreate, RunApprovalEntry
from meho_backplane.operations.run_approvals import RunApprovalService
from tests.test_run_approvals import (
    _CONNECTOR,
    _RUN,
    _WRITE_OP,
    _approver,
    _descriptors,  # noqa: F401 -- autouse fixture: the operations the lists name
    _known_person_behind,  # noqa: F401 -- autouse fixture: a known person behind the login
    _operator,
    _settings_env,  # noqa: F401 -- autouse fixture: pins the env these tests need
)

#: Every caution change goes to the admins.
_CAUTION_TO_ADMINS: dict[str, Any] = {
    "classifications": [],
    "routing": [{"match": {"risk": "caution"}, "approvers": ["Admins"]}],
}


async def _store_policy(document: dict[str, Any]) -> None:
    async with get_sessionmaker()() as session:
        session.add(TenantPolicy(tenant_id=None, document=document, set_by_sub="fixture"))
        await session.commit()


async def _request_list() -> uuid.UUID:
    read = await RunApprovalService().request(
        _operator(),
        RunApprovalCreate(
            work_ref=_RUN,
            entries=[RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP)],
            reason="one change",
        ),
    )
    return read.id


@pytest.mark.asyncio
async def test_a_stored_routing_entry_keeps_todays_rule() -> None:
    await _store_policy(_CAUTION_TO_ADMINS)
    approval_id = await _request_list()

    read = await RunApprovalService().approve(_approver(role=TenantRole.OPERATOR), approval_id)

    assert read.status == "approved"
    assert "audit_approver_routing" not in structlog.contextvars.get_contextvars()
