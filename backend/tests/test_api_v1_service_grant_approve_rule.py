# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""REST: a person who may not approve the calls a grant covers gets 403.

With ``approvals.levels.dangerous: Admin`` stored for the tenant, an
Operator who asks for a standing grant gets 403 ``approval_group_required``
and no grant is written. An Admin makes the same grant. The operation is
not loaded, so it counts as ``dangerous``, the highest level a grant covers.
"""

from __future__ import annotations

from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ServicePrincipalGrant, TenantPolicy
from meho_backplane.policy.document import document_of, parse_policy_file
from tests._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
from tests.test_api_v1_service_grants import (
    _BASE,
    _TENANT_A,
    _settings_env,  # noqa: F401 — pytest-discovered autouse fixture
    _token,
    client,  # noqa: F401 — pytest-discovered fixture
)

_OP_ID = "vmware.composite.vm.create"
_BODY: dict[str, Any] = {
    "principal_sub": "svc:deploy-bot",
    "op_id": _OP_ID,
    "connector_id": "vmware-rest-9.0",
    "reason": "unattended build",
}


async def _store_admin_for_dangerous() -> None:
    text = "policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n"
    parsed = parse_policy_file(text.encode())
    assert parsed.model is not None, parsed.mistakes
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(tenant_id=_TENANT_A, document=document_of(parsed.model), set_by_sub="a")
        )


def _create(client: TestClient, role: TenantRole) -> Any:  # noqa: F811
    key = make_rsa_keypair("kid-approve-rule")
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=role)}"}
        return client.post(_BASE, headers=headers, json=_BODY)


async def _grant_ops() -> list[str]:
    async with get_sessionmaker()() as session:
        return sorted((await session.scalars(select(ServicePrincipalGrant.op_id))).all())


@pytest.mark.asyncio
async def test_an_operator_gets_403_when_the_policy_asks_for_an_admin(
    client: TestClient,  # noqa: F811
) -> None:
    await _store_admin_for_dangerous()

    response = _create(client, TenantRole.OPERATOR)

    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail.startswith("approval_group_required: "), detail
    assert "an Admin or a Platform Admin" in detail
    assert await _grant_ops() == []


@pytest.mark.asyncio
async def test_an_admin_makes_the_grant_when_the_policy_asks_for_an_admin(
    client: TestClient,  # noqa: F811
) -> None:
    await _store_admin_for_dangerous()

    response = _create(client, TenantRole.TENANT_ADMIN)

    assert response.status_code == 201, response.text
    assert await _grant_ops() == [_OP_ID]
