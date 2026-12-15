# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The install's routing for steps, the import and the export.

MEHO stores the ``routing`` section of a policy file as data:

* An override row that gives the operation a category changes nothing for
  a direct call or a step: neither request stores group kinds.
* The import of a tenant's file with a routing entry wider than the
  install's gives no warning.
* ``meho policy export`` of a tenant marks no routing entry.
"""

from __future__ import annotations

import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    OperationPolicyOverride,
    TenantPolicy,
)
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.policy.service import build_plan, export_policy
from tests.test_policy_routing_classified import (
    _CALL,
    _CONNECTOR,
    _FIX,
    _OP,
    _TENANT,
    _known_person_behind,  # noqa: F401 -- autouse fixture: a known person behind the login
    _register,
    _service,
    _settings_env,  # noqa: F401 -- autouse fixture: the env these tests need
    embedding,  # noqa: F401 -- fixture
)

_ALL = ["Operators", "Admins"]
_STORAGE_TO_ADMINS: dict[str, Any] = {
    "classifications": [],
    "routing": [{"match": {"category": "storage"}, "approvers": ["Admins"]}],
}
_NETWORK_TO_ADMINS: dict[str, Any] = {
    "classifications": [],
    "routing": [{"match": {"category": "network"}, "approvers": ["Admins"]}],
}


async def _store(document: dict[str, Any], tenant_id: uuid.UUID | None = None) -> None:
    async with get_sessionmaker()() as session:
        session.add(TenantPolicy(tenant_id=tenant_id, document=document, set_by_sub="fixture"))
        await session.commit()


async def _rows() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        result = await session.execute(
            select(ApprovalRequest)
            .where(ApprovalRequest.op_id == _OP)
            .order_by(ApprovalRequest.created_at)
        )
        return list(result.scalars().all())


async def _direct_and_step() -> tuple[ApprovalRequest, ApprovalRequest]:
    """The same operation, once called and once as a step; both wait for approval."""
    call = await call_operation(_service(), _CALL)
    assert call["status"] == "awaiting_approval", call
    gate = await enforce_subop_policy(
        operator=_service(),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="caution",
        requires_approval=False,
        target=None,
        params={},
    )
    assert gate is not None
    assert gate.status == "awaiting_approval", gate
    direct, step = await _rows()
    return direct, step


def _routing(row: ApprovalRequest) -> tuple[Any, ...]:
    return (
        row.approver_roles,
        row.approver_rule,
        row.approver_category,
        row.approver_install_category,
    )


# ---------------------------------------------------------------------------
# An override row with a category changes nothing for a call or a step
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_override_changes_nothing_for_a_step(
    embedding: AsyncMock,  # noqa: F811 -- the fixture imported above
) -> None:
    await _register(embedding)
    await _store(_STORAGE_TO_ADMINS)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            OperationPolicyOverride(
                tenant_id=None, op_id=_OP, category="storage", set_by_sub="admin-a", **_FIX
            )
        )

    direct, step = await _direct_and_step()

    assert _routing(direct) == (None, None, None, None)
    assert _routing(step) == (None, None, None, None)


# ---------------------------------------------------------------------------
# Import and export
# ---------------------------------------------------------------------------


def _tenant(*routes: dict[str, Any]) -> dict[str, Any]:
    return {"classifications": [], "routing": list(routes)}


@pytest.mark.asyncio
async def test_the_import_plan_of_a_tenant_has_no_warning() -> None:
    await _store(_NETWORK_TO_ADMINS)
    content = (
        b"policy: v1\n"
        b"routing:\n"
        b"  - {match: {category: network}, approvers: [Admins]}\n"
        b"  - {match: {risk: caution}, approvers: [Operators, Admins]}\n"
    )
    async with get_sessionmaker()() as session:
        plan = await build_plan(session, scope="tenant", tenant_id=_TENANT, content=content)

    assert plan.mistakes == []
    assert plan.warnings == []


_WIDER = _tenant({"match": {"category": "network"}, "approvers": _ALL})


@pytest.mark.asyncio
async def test_the_export_marks_nothing() -> None:
    await _store(_NETWORK_TO_ADMINS)
    await _store(_WIDER, _TENANT)

    async with get_sessionmaker()() as session:
        text = await export_policy(session, scope="tenant", tenant_id=_TENANT)

    assert "Has no effect" not in text
    assert "routing:\n- match:\n    category: network\n" in text
