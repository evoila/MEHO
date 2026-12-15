# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A platform admin with a lower group in the tenant approves, and the approved change runs.

A tenant Admin asks with a token for an import of the tenant's policy
file. It waits. A platform admin whose role group in the tenant is
Operator approves it with a click in the web console. The approve and the
run after it read the same role: the highest one. So the import runs, and
the stored policy of the tenant is the imported file. Nothing of the run
is replaced.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.policy.apply import POLICY_APPLY_OP_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.policy.document import file_sha256
from meho_backplane.policy.service import build_plan

from . import _install_limits_helpers as h
from ._agent_rules_helpers import FILE_NO_RULES, stored_tenant
from ._install_limits_helpers import (
    client_fixture,
    embedding_fixture,
    switch_on_fixture,
)
from ._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
from ._targets_helpers import (
    _empty_connector_registry,
    _isolated_jwks_cache,
    _settings_env,
)

__all__ = [
    "_empty_connector_registry",
    "_isolated_jwks_cache",
    "_settings_env",
    "client_fixture",
    "embedding_fixture",
    "switch_on_fixture",
]


def _tenant_admin_with_a_token() -> Operator:
    """The person who asks: an Admin of the tenant, no platform admin, with a token."""
    return Operator(
        sub="tenant-admin-a",
        tenant_id=h.TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        raw_jwt="<test-raw-jwt>",
    )


async def _ask_for_a_tenant_import(embedding: AsyncMock) -> ApprovalRequest:
    await h.setup_ops(embedding)
    async with get_sessionmaker()() as session:
        plan = await build_plan(
            session,
            scope="tenant",
            tenant_id=h.TENANT,
            content=FILE_NO_RULES.encode(),
            custom_policy=True,
        )
    asked = await dispatch(
        operator=_tenant_admin_with_a_token(),
        connector_id=h.CONNECTOR,
        op_id=POLICY_APPLY_OP_ID,
        target=None,
        params={
            "scope": "tenant",
            "file": FILE_NO_RULES,
            "file_sha256": file_sha256(FILE_NO_RULES.encode()),
            "based_on": plan.based_on,
        },
    )
    assert asked.status == "awaiting_approval", asked
    (request,) = await h.requests()
    return request


async def _click(client: TestClient, request: ApprovalRequest, **who: Any) -> Any:
    key = make_rsa_keypair("kid-platform-admin-run")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        return await h.console_approve(client, key, request.id, **who)


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_a_platform_admin_in_the_operator_group_approves_a_policy_import_and_it_runs(
    client: TestClient, embedding: AsyncMock
) -> None:
    request = await _ask_for_a_tenant_import(embedding)
    assert await stored_tenant() is None

    response = await _click(
        client, request, sub="platform-b", platform_admin=True, tenant_role=TenantRole.OPERATOR
    )

    assert response.status_code == 200, response.text
    (decided,) = await h.requests()
    assert decided.status == "approved"
    assert decided.reviewed_by == "platform-b"
    assert decided.resume_result is not None
    assert decided.resume_result["status"] == "ok", decided.resume_result
    stored = await stored_tenant()
    assert stored is not None
    assert stored["description"] == "an unrelated edit"


@pytest.mark.asyncio
@pytest.mark.usefixtures("switch_on")
async def test_an_operator_who_is_no_platform_admin_may_not_approve_the_same_import(
    client: TestClient, embedding: AsyncMock
) -> None:
    request = await _ask_for_a_tenant_import(embedding)

    await _click(
        client, request, sub="operator-b", platform_admin=False, tenant_role=TenantRole.OPERATOR
    )

    assert [row.id for row in await h.pending_requests()] == [request.id]
    assert await stored_tenant() is None
