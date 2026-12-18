# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``GET /api/v1/targets/discover`` follows agent grants and service read scopes.

A discovery calls the vendor system through each connector's
``list_candidates``. MEHO checks the caller's rights first:

* an agent needs a grant that lets it run ``targets.discover`` at once.
  No grant, a ``deny`` grant, a ``needs-approval`` grant, a grant for
  another target, or a grant in another tenant: 403, no connector runs;
* a service login with a read scope: 403 ``read_scope_denied`` when the
  scope does not cover the seed target, or, with no seed, when the scope
  has no "no target" entry;
* a person is not limited by grant rows or a read scope.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from typing import Any, ClassVar

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from meho_backplane.api.v1.targets import router as targets_router
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import CandidateHint
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission, Target, Tenant
from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE
from meho_backplane.operations.service_read_scope_schemas import (
    ReadScopeEntry,
    ServiceReadScopeSet,
)
from meho_backplane.operations.service_read_scopes import ServiceReadScopeService
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE, ISSUER, make_rsa_keypair, mint_token
from ._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from ._oidc_jwt_helpers import public_jwks as _public_jwks

_TENANT = uuid.UUID("11111111-1111-1111-1111-111111111111")
_OTHER_TENANT = uuid.UUID("22222222-2222-2222-2222-222222222222")
_AGENT = "agent-discover-bot"
_SERVICE = "svc:discover-bot"
_PERSON = "op-alice"
_PRODUCT = "rightsp"


class _CountingConnector(Connector):
    """A connector whose ``list_candidates`` counts its calls."""

    product = _PRODUCT
    calls: ClassVar[int] = 0

    async def fingerprint(self, target: Any) -> Any:  # pragma: no cover - unused
        raise NotImplementedError

    async def probe(self, target: Any) -> Any:  # pragma: no cover - unused
        raise NotImplementedError

    async def execute(
        self, target: Any, op_id: str, params: dict[str, Any]
    ) -> Any:  # pragma: no cover - unused
        raise NotImplementedError

    async def list_candidates(
        self, seed_target: Any | None = None, operator: Any | None = None
    ) -> list[CandidateHint]:
        type(self).calls += 1
        return [CandidateHint(name="peer-1", host="10.0.0.9", evidence={}, confidence="high")]


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    clear_registry()
    _CONNECTOR_INSTANCE_CACHE.clear()
    _CountingConnector.calls = 0
    register_connector_v2(
        product=_PRODUCT, version="1.0", impl_id="rightsp-a", cls=_CountingConnector
    )
    yield
    clear_registry()
    _CONNECTOR_INSTANCE_CACHE.clear()
    get_settings.cache_clear()
    clear_jwks_cache()


async def _ensure_tenant(tenant_id: uuid.UUID) -> None:
    async with get_sessionmaker()() as session:
        if await session.get(Tenant, tenant_id) is None:
            session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", name="Test tenant"))
            await session.commit()


async def _register_target(name: str, tenant_id: uuid.UUID = _TENANT) -> Target:
    await _ensure_tenant(tenant_id)
    async with get_sessionmaker()() as session:
        target = Target(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            name=name,
            aliases=[],
            product=_PRODUCT,
            host=f"{name}.example.test",
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        session.expunge(target)
    return target


async def _grant(
    verdict: str,
    *,
    op_pattern: str = "targets.discover",
    target_scope: str = "*",
    tenant_id: uuid.UUID = _TENANT,
) -> None:
    await _ensure_tenant(tenant_id)
    async with get_sessionmaker()() as session:
        session.add(
            AgentPermission(
                tenant_id=tenant_id,
                principal_sub=_AGENT,
                op_pattern=op_pattern,
                target_scope=target_scope,
                verdict=verdict,
                created_by_sub="op-admin",
            )
        )
        await session.commit()


async def _scope(*entries: ReadScopeEntry) -> None:
    await ServiceReadScopeService().set(
        _TENANT, _SERVICE, "op-admin", ServiceReadScopeSet(entries=list(entries))
    )


def _discover(*, sub: str, kind: str | None, seed: str | None = None) -> Any:
    app = FastAPI()
    app.include_router(targets_router)
    key = make_rsa_keypair(f"kid-{sub}")
    token = mint_token(
        key,
        sub=sub,
        tenant_id=str(_TENANT),
        tenant_role=TenantRole.OPERATOR.value,
        principal_kind=kind,
    )
    url = f"/api/v1/targets/discover?product={_PRODUCT}"
    if seed is not None:
        url += f"&seed_target={seed}"
    with respx.mock(assert_all_called=False) as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        return TestClient(app).get(url, headers={"Authorization": f"Bearer {token}"})


def _assert_refused(response: Any, code: str) -> None:
    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail["error"] == code
    assert detail["message"]
    assert _CountingConnector.calls == 0


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------


def test_an_agent_with_no_grant_is_refused() -> None:
    response = _discover(sub=_AGENT, kind="agent")

    _assert_refused(response, "agent_no_grant")
    assert "targets.discover" in response.json()["detail"]["message"]


def test_an_agent_with_a_deny_grant_is_refused() -> None:
    asyncio.run(_grant("deny"))

    _assert_refused(_discover(sub=_AGENT, kind="agent"), "agent_grant_denied")


def test_an_agent_whose_grant_needs_approval_is_refused() -> None:
    asyncio.run(_grant("needs-approval"))

    response = _discover(sub=_AGENT, kind="agent")

    _assert_refused(response, "agent_grant_denied")
    assert "cannot wait for approval" in response.json()["detail"]["message"]


def test_an_agent_grant_for_another_op_does_not_cover_discover() -> None:
    asyncio.run(_grant("auto-execute", op_pattern="topology.refresh"))

    _assert_refused(_discover(sub=_AGENT, kind="agent"), "agent_no_grant")


def test_an_agent_grant_in_another_tenant_does_not_apply() -> None:
    asyncio.run(_grant("auto-execute", tenant_id=_OTHER_TENANT))

    _assert_refused(_discover(sub=_AGENT, kind="agent"), "agent_no_grant")


def test_an_agent_grant_for_another_target_does_not_cover_the_seed() -> None:
    asyncio.run(_register_target("seed-a"))
    other = asyncio.run(_register_target("seed-b"))
    asyncio.run(_grant("auto-execute", target_scope=str(other.id)))

    _assert_refused(_discover(sub=_AGENT, kind="agent", seed="seed-a"), "agent_no_grant")


def test_an_agent_with_an_auto_execute_grant_discovers() -> None:
    asyncio.run(_grant("auto-execute"))

    response = _discover(sub=_AGENT, kind="agent")

    assert response.status_code == 200, response.text
    assert [c["name"] for c in response.json()["discovered"]] == ["peer-1"]
    assert _CountingConnector.calls == 1


def test_an_agent_grant_for_the_seed_target_discovers_from_it() -> None:
    seed = asyncio.run(_register_target("seed-a"))
    asyncio.run(_grant("auto-execute", target_scope=str(seed.id)))

    response = _discover(sub=_AGENT, kind="agent", seed="seed-a")

    assert response.status_code == 200, response.text
    assert _CountingConnector.calls == 1


def test_a_seed_in_another_tenant_is_not_found_before_any_check() -> None:
    asyncio.run(_register_target("foreign-seed", tenant_id=_OTHER_TENANT))
    asyncio.run(_grant("auto-execute"))

    response = _discover(sub=_AGENT, kind="agent", seed="foreign-seed")

    assert response.status_code == 404, response.text
    assert _CountingConnector.calls == 0


# ---------------------------------------------------------------------------
# Service logins
# ---------------------------------------------------------------------------


def test_a_service_login_seeded_outside_its_scope_is_refused() -> None:
    inside = asyncio.run(_register_target("inside"))
    asyncio.run(_register_target("outside"))
    asyncio.run(_scope(ReadScopeEntry(target_id=inside.id)))

    response = _discover(sub=_SERVICE, kind="service", seed="outside")

    _assert_refused(response, "read_scope_denied")
    assert response.json()["detail"]["message"].startswith("read_scope_denied:")


def test_a_service_login_seeded_inside_its_scope_discovers() -> None:
    inside = asyncio.run(_register_target("inside"))
    asyncio.run(_scope(ReadScopeEntry(target_id=inside.id)))

    response = _discover(sub=_SERVICE, kind="service", seed="inside")

    assert response.status_code == 200, response.text
    assert _CountingConnector.calls == 1


def test_a_service_login_without_a_seed_needs_the_no_target_entry() -> None:
    inside = asyncio.run(_register_target("inside"))
    asyncio.run(_scope(ReadScopeEntry(target_id=inside.id)))

    _assert_refused(_discover(sub=_SERVICE, kind="service"), "read_scope_denied")


def test_a_service_login_with_the_no_target_entry_discovers_without_a_seed() -> None:
    asyncio.run(_scope(ReadScopeEntry(no_target=True)))

    response = _discover(sub=_SERVICE, kind="service")

    assert response.status_code == 200, response.text
    assert _CountingConnector.calls == 1


def test_a_service_login_without_a_scope_discovers() -> None:
    response = _discover(sub=_SERVICE, kind="service")

    assert response.status_code == 200, response.text
    assert _CountingConnector.calls == 1


# ---------------------------------------------------------------------------
# People
# ---------------------------------------------------------------------------


def test_a_person_is_not_limited_by_grant_rows() -> None:
    asyncio.run(_grant("deny"))

    response = _discover(sub=_AGENT, kind=None)

    assert response.status_code == 200, response.text
    assert _CountingConnector.calls == 1
