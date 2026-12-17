# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Web console: who may make a standing grant follows the one approve rule.

With ``approvals.levels.dangerous: Platform Admin`` stored for the tenant,
an Admin who fills in the service grant form gets the form back with the
reason, and no grant is written. A Platform Admin makes the same grant. The
operation is not loaded, so every level a grant covers counts.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from html import unescape

import pytest
from sqlalchemy import select

import tests.test_ui_agent_grants as agent_grants_test
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ServicePrincipalGrant, TenantPolicy
from meho_backplane.policy.document import document_of, parse_policy_file
from tests._oidc_jwt_helpers import mint_token
from tests.test_ui_agent_grants import (
    _OP_A,
    _TENANT_A,
    _authenticated_client,
    _csrf_headers,
    _make_keypair_and_jwks,
    _seed_session_sync,
    _seed_tenant,
)

_OP_ID = "vmware.composite.vm.create"
_FORM = {
    "kind": "service",
    "principal_sub": "service:deploy-bot",
    "op": _OP_ID,
    "connector_id": "vmware-rest-9.0",
    "target_id": "",
    "target_product": "",
    "target_name_pattern": "",
    "reason": "unattended build",
    "expires_at": "",
}


@pytest.fixture(autouse=True)
def _ui_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from agent_grants_test._bff_env.__wrapped__(monkeypatch)


def _store_platform_admin_for_dangerous() -> None:
    text = "policy: v1\napprovals:\n  levels:\n    dangerous: Platform Admin\n"
    parsed = parse_policy_file(text.encode())
    assert parsed.model is not None, parsed.mistakes

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                TenantPolicy(
                    tenant_id=_TENANT_A, document=document_of(parsed.model), set_by_sub="a"
                )
            )

    asyncio.run(_do())


def _post_form(*, platform_admin: bool) -> tuple[int, str]:
    keypair, jwks = _make_keypair_and_jwks()
    token = mint_token(
        keypair,
        sub=_OP_A,
        tenant_id=str(_TENANT_A),
        tenant_role=TenantRole.TENANT_ADMIN.value,
        platform_admin=platform_admin,
    )
    session_id = _seed_session_sync(tenant_id=_TENANT_A, access_token=token, operator_sub=_OP_A)
    client, mock, csrf = _authenticated_client(session_id=session_id, jwks=jwks, with_csrf=True)
    try:
        response = client.post("/ui/grants/create", data=_FORM, headers=_csrf_headers(csrf))
    finally:
        mock.stop()
    return response.status_code, unescape(response.text)


def _grant_ops() -> list[str]:
    async def _do() -> list[str]:
        async with get_sessionmaker()() as session:
            return sorted((await session.scalars(select(ServicePrincipalGrant.op_id))).all())

    return asyncio.run(_do())


def test_an_admin_gets_the_form_back_when_the_policy_asks_for_a_platform_admin() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _store_platform_admin_for_dangerous()

    status, page = _post_form(platform_admin=False)

    assert status == 422, page
    assert "only a person who may approve each of them may make it: a Platform Admin" in page
    assert "rule approve:stricter_level" in page
    assert _grant_ops() == []


def test_a_platform_admin_makes_the_grant_when_the_policy_asks_for_one() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _store_platform_admin_for_dangerous()

    status, page = _post_form(platform_admin=True)

    assert status == 204, page
    assert _grant_ops() == [_OP_ID]
