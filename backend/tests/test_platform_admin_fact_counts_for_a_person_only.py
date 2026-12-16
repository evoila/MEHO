# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The platform admin fact counts for a person only.

The token reader sets ``Operator.platform_admin`` only for a person. An agent
login, a service login and a runner login keep the rights of their own role in
their own tenant, whatever their token says. Each test signs real tokens and
sends them through the real REST routes and the real MCP door.

* An ingest job of another tenant: a person with the claim reads it. A service
  login with the claim gets "not found" by REST and by MCP. An agent login
  holds the role Operator at most, so its case reads the job by MCP.
* Two other gates that read the flag: the settings export and the list of
  platform admins. A person with the claim and the role Operator passes; an
  agent or service login with the claim and the role Operator is refused.
* A runner login reaches only the routes of its runner, so its case reads
  the login that the token check builds: with the claim and the realm role,
  it holds no fact.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.auth.jwt import clear_jwks_cache, verify_jwt_for_audience
from meho_backplane.auth.operator import PrincipalKind
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Tenant
from meho_backplane.main import app as main_app
from meho_backplane.operations.ingest.jobs import get_job_registry
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    public_jwks,
)
from ._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_jwks

_BACKPLANE_URL = "https://meho.test"
_MCP_AUDIENCE = f"{_BACKPLANE_URL}/mcp"
_JOB_TENANT = uuid.UUID("aaaaaaaa-0a0a-4a0a-8a0a-aaaaaaaaaaaa")
_CALLER_TENANT = uuid.UUID("bbbbbbbb-0b0b-4b0b-8b0b-bbbbbbbbbbbb")
#: The runner of a runner login: a runner login always names its runner.
_RUNNER_ID = uuid.UUID("cccccccc-0c0c-4c0c-8c0c-cccccccccccc")

#: The made-up signing key of every login of this file.
_KEY = make_rsa_keypair("kid-platform-admin-person-only")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", _BACKPLANE_URL)
    monkeypatch.setenv("MCP_RESOURCE_URI", "")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    clear_jwks_cache()
    get_settings.cache_clear()


#: The realm role that gives the platform admin fact when JWT_PLATFORM_ADMIN_ROLE_NAME names it.
_ROLE = "made-up-platform-admin-role"


def _login(
    kind: str | None,
    role: str,
    *,
    claim: bool,
    audience: str = AUDIENCE,
    realm_role: bool = False,
) -> str:
    """A signed login in the caller's tenant; *kind* ``None`` is a person."""
    return mint_token(
        _KEY,
        sub=f"caller-{kind or 'person'}-{'claim' if claim else 'none'}",
        tenant_id=str(_CALLER_TENANT),
        tenant_role=role,
        principal_kind=kind,
        platform_admin=True if claim else None,
        scopes=["mcp:admin"],
        audience=audience,
        runner_id=str(_RUNNER_ID) if kind == "runner" else None,
        extra_claims={"realm_access": {"roles": [_ROLE]}} if realm_role else None,
    )


def _get(path: str, signed_login: str) -> tuple[int, Any]:
    with respx.mock(assert_all_called=False) as router:
        _mock_jwks(router, public_jwks(_KEY))
        response = TestClient(main_app).get(
            path, headers={"Authorization": f"Bearer {signed_login}"}
        )
    try:
        return response.status_code, response.json()
    except ValueError:
        return response.status_code, response.text


def _mcp_job_status(signed_login: str, job_id: uuid.UUID) -> dict[str, Any]:
    with respx.mock(assert_all_called=False) as router:
        _mock_jwks(router, public_jwks(_KEY))
        response = TestClient(main_app).post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "meho_connector_ingest_status",
                    "arguments": {"job_id": str(job_id)},
                },
            },
            headers={"Authorization": f"Bearer {signed_login}"},
        )
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


async def _tenants() -> None:
    async with get_sessionmaker()() as session:
        for tenant_id, slug in (
            (_JOB_TENANT, "job-tenant"),
            (_CALLER_TENANT, "caller-tenant"),
        ):
            if await session.get(Tenant, tenant_id) is None:
                session.add(
                    Tenant(id=tenant_id, slug=slug, name=slug, created_at=datetime.now(UTC))
                )
        await session.commit()


@pytest.fixture
async def job_of_another_tenant() -> uuid.UUID:
    """A running ingest job of the job tenant, made through the real registry."""
    await _tenants()
    job = await get_job_registry().create(
        operator_sub="person-of-the-job-tenant",
        tenant_id=_JOB_TENANT,
        catalog_entry=None,
        product="made-up",
        version="1.x",
        impl_id="made-up",
        spec_uris=[],
    )
    return job.job_id


def _mcp_found(body: dict[str, Any]) -> bool:
    return "result" in body and json.loads(body["result"]["content"][0]["text"])["job_id"]


async def test_a_person_with_the_claim_reads_the_job(
    job_of_another_tenant: uuid.UUID,
) -> None:
    status, answer = _get(
        f"/api/v1/connectors/ingest/jobs/{job_of_another_tenant}",
        _login(None, "operator", claim=True),
    )
    mcp = _mcp_job_status(
        _login(None, "operator", claim=True, audience=_MCP_AUDIENCE),
        job_of_another_tenant,
    )

    assert status == 200, answer
    assert answer["job_id"] == str(job_of_another_tenant)
    assert _mcp_found(mcp)


@pytest.mark.parametrize("claim", [True, False])
async def test_a_service_login_never_reads_the_job_of_another_tenant(
    job_of_another_tenant: uuid.UUID, claim: bool
) -> None:
    status, answer = _get(
        f"/api/v1/connectors/ingest/jobs/{job_of_another_tenant}",
        _login("service", "tenant_admin", claim=claim),
    )
    mcp = _mcp_job_status(
        _login("service", "tenant_admin", claim=claim, audience=_MCP_AUDIENCE),
        job_of_another_tenant,
    )

    assert (status, answer["detail"]) == (404, "ingest_job_not_found")
    assert "result" not in mcp, mcp
    assert mcp["error"]["message"] == "ingest_job_not_found"


@pytest.mark.parametrize("claim", [True, False])
async def test_an_agent_login_never_reads_the_job_of_another_tenant_by_mcp(
    job_of_another_tenant: uuid.UUID, claim: bool
) -> None:
    """An agent login holds the role Operator at most, so MCP is the door that reads the job."""
    mcp = _mcp_job_status(
        _login("agent", "operator", claim=claim, audience=_MCP_AUDIENCE),
        job_of_another_tenant,
    )

    assert "result" not in mcp, mcp
    assert mcp["error"]["message"] == "ingest_job_not_found"


@pytest.mark.parametrize("path", ["/api/v1/settings/export", "/api/v1/tenants/platform-admins"])
@pytest.mark.parametrize("kind", ["agent", "service"])
async def test_a_machine_login_with_the_claim_keeps_the_rights_of_its_role(
    path: str, kind: str
) -> None:
    """An operator machine login with the claim does not pass an admin or platform admin gate."""
    await _tenants()

    status, answer = _get(path, _login(kind, "operator", claim=True))

    assert (status, answer["detail"]) == (403, "insufficient_role")


@pytest.mark.parametrize("path", ["/api/v1/settings/export", "/api/v1/tenants/platform-admins"])
async def test_a_person_with_the_claim_passes_the_same_gate(path: str) -> None:
    await _tenants()

    status, answer = _get(path, _login(None, "operator", claim=True))

    assert status == 200, answer


@pytest.mark.parametrize(("kind", "found"), [(None, True), ("agent", False), ("service", False)])
async def test_the_realm_role_source_counts_for_a_person_only(
    monkeypatch: pytest.MonkeyPatch,
    job_of_another_tenant: uuid.UUID,
    kind: str | None,
    found: bool,
) -> None:
    """The second source of the fact, a realm role, gives it to a person only."""
    monkeypatch.setenv("JWT_PLATFORM_ADMIN_ROLE_NAME", _ROLE)
    get_settings.cache_clear()
    signed_login = _login(kind, "operator", claim=False, audience=_MCP_AUDIENCE, realm_role=True)

    mcp = _mcp_job_status(signed_login, job_of_another_tenant)

    assert bool(_mcp_found(mcp)) is found, mcp


@pytest.mark.parametrize(
    ("kind", "found"), [(None, True), ("runner", False)], ids=["person", "runner"]
)
async def test_a_runner_login_never_holds_the_fact(
    monkeypatch: pytest.MonkeyPatch, kind: str | None, found: bool
) -> None:
    """The token check gives a runner login no fact, from the claim or from the realm role.

    A runner login reaches only the routes of its runner, so the case reads
    the login that the token check builds.
    """
    monkeypatch.setenv("JWT_PLATFORM_ADMIN_ROLE_NAME", _ROLE)
    get_settings.cache_clear()
    await _tenants()
    signed_login = _login(kind, "operator", claim=True, realm_role=True)

    with respx.mock(assert_all_called=False) as router:
        _mock_jwks(router, public_jwks(_KEY))
        login = await verify_jwt_for_audience(f"Bearer {signed_login}", expected_audience=AUDIENCE)

    assert login.principal_kind is (PrincipalKind(kind) if kind else PrincipalKind.USER)
    assert login.platform_admin is found
