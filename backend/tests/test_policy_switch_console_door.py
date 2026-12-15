# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An Admin's own change of rights in the web console waits like every other call.

The call goes through the console's own route, ``POST /ui/operations/call``,
with a console session that holds a fresh second sign-in. ``policy.apply`` is
inside MEHO, so its level in force is ``destructive``: the call waits for a
person, with and without an entry for the operation under
``approvals.operations`` of the stored policy file. Nothing is stored until a
person approves the request.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors.policy.apply import (
    POLICY_APPLY_OP_ID,
    register_policy_apply_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, TenantPolicy
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.policy.service import build_plan
from tests import test_ui_operations as ui
from tests.test_ui_operations import _bff_env, _wait_for_the_answer  # noqa: F401

_CONNECTOR = "policy-registry-1.x"
_FILE = "policy: v1\ndescription: Network team\n"
_INSTALL_WITH_RULE = (
    "policy: v1\napprovals:\n  operations:\n"
    f"    - {{op_id: {POLICY_APPLY_OP_ID}, approver: Admin}}\n"
)


def _embedding() -> AsyncMock:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    return embedding


async def _set_up(*, with_rule: bool) -> dict[str, Any]:
    """Register ``policy.apply``, store the install's file, and plan the import."""
    await register_policy_apply_operation(embedding_service=_embedding())
    async with get_sessionmaker()() as session, session.begin():
        if with_rule:
            parsed = parse_policy_file(_INSTALL_WITH_RULE.encode())
            assert parsed.model is not None, parsed.mistakes
            session.add(
                TenantPolicy(tenant_id=None, document=document_of(parsed.model), set_by_sub="admin")
            )
    async with get_sessionmaker()() as session:
        plan = await build_plan(
            session, scope="tenant", tenant_id=ui._TENANT_A, content=_FILE.encode()
        )
    return {
        "scope": "tenant",
        "file": _FILE,
        "file_sha256": plan.file_sha256,
        "based_on": plan.based_on,
    }


async def _state() -> tuple[list[ApprovalRequest], list[TenantPolicy], list[AuditLog]]:
    async with get_sessionmaker()() as session:
        requests = list((await session.scalars(select(ApprovalRequest))).all())
        policies = list(
            (
                await session.scalars(
                    select(TenantPolicy).where(TenantPolicy.tenant_id == ui._TENANT_A)
                )
            ).all()
        )
        rows = list((await session.scalars(select(AuditLog))).all())
    return requests, policies, rows


@pytest.mark.parametrize("with_rule", [False, True], ids=["no-operation-rule", "operation-rule"])
def test_an_admins_own_policy_import_in_the_console_waits(with_rule: bool) -> None:
    ui._seed_tenant(ui._TENANT_A, "acme")
    params = asyncio.run(_set_up(with_rule=with_rule))
    client, mock, csrf = ui._client_with_role_and_csrf(
        tenant_id=ui._TENANT_A,
        operator_sub=ui._OP_ADMIN,
        role=TenantRole.TENANT_ADMIN,
        second_sign_in_age=0,
    )
    with mock:
        response = client.post(
            "/ui/operations/call",
            headers=ui._csrf_headers(csrf),
            data={
                "connector_id": _CONNECTOR,
                "op_id": POLICY_APPLY_OP_ID,
                "target": "",
                "params": json.dumps(params),
            },
        )
    assert response.status_code == 200, response.text
    assert 'data-run-status="awaiting_approval"' in response.text

    requests, policies, rows = asyncio.run(_state())
    (request,) = requests
    assert (request.op_id, request.status) == (POLICY_APPLY_OP_ID, "pending")
    assert request.principal_sub == ui._OP_ADMIN
    # The card holds the level in force; the operation's own row is ``dangerous``.
    effect = request.proposed_effect or {}
    assert (effect["safety_level"], effect["registered_level"]) == ("destructive", "dangerous")
    assert policies == []
    rules = {row.policy_rule for row in rows if (row.payload or {}).get("op_id") == request.op_id}
    assert rules == {"model:destructive_waits"}
