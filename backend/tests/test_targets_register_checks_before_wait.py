# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``targets.register`` refuses a call that would fail after approval, before it waits.

A person's token call of ``targets.register`` waits for approval. Before
this check, a call with a private IP address that is not on the allowlist,
or a Keycloak target with no managed realm, waited, was approved, and only
then failed. Now the call is refused at once: no approval request, no
target, and a text that names the field, never the sent value.

* **Address** -- an IP address in ``host`` or ``fqdn`` that is not public
  and not on ``MEHO_TARGET_SSRF_ALLOWLIST`` is refused. An address on the
  allowlist (also one listed with its port) waits as before. A host name is
  not looked up before the wait; the approved call screens it.
* **extras** -- a Keycloak target needs ``extras.managed_realm`` as a plain
  realm name, and a Vault target's ``extras.vault_mount`` must be a plain
  mount path.
* **Second tenant** -- a refused call of one tenant writes no request in
  any tenant, and the same call of another tenant is refused the same way.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.targets.ops import (
    TARGETS_REGISTER_OP_ID,
    TARGETS_REGISTRY_CONNECTOR_ID,
    register_targets_registry_operations,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, Tenant
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._validate import params_check_errors
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import DEFAULT_TENANT_ID
from ._oidc_jwt_helpers import ISSUER as _ISSUER

_TENANT_A = uuid.UUID(DEFAULT_TENANT_ID)
_TENANT_B = uuid.uuid4()
_ALLOWLIST = "MEHO_TARGET_SSRF_ALLOWLIST"
_MADE_UP_SECRET = "made-up-secret-7f3a"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    # The suite allows private ranges by default; these tests start with none.
    monkeypatch.delenv(_ALLOWLIST, raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


@pytest_asyncio.fixture(autouse=True)
async def _registered(_settings_env: None) -> AsyncIterator[None]:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await register_targets_registry_operations(embedding_service=embedding)
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=_TENANT_A, slug="tenant-a", name="Tenant A"))
        session.add(Tenant(id=_TENANT_B, slug="tenant-b", name="Tenant B"))
    yield


def _person(tenant_id: uuid.UUID = _TENANT_A) -> Operator:
    """A tenant admin with a token: every ``targets.register`` call waits."""
    return Operator(
        sub=f"person-{tenant_id}",
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
    )


async def _register(params: dict[str, Any], tenant_id: uuid.UUID = _TENANT_A) -> Any:
    return await dispatch(
        operator=_person(tenant_id),
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_REGISTER_OP_ID,
        target=None,
        params=params,
    )


async def _requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(ApprovalRequest))).scalars())


async def _targets() -> list[TargetORM]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(TargetORM))).scalars())


def _target(**fields: Any) -> dict[str, Any]:
    return {"name": "new-target", "product": "rke2", "host": "8.8.8.8", **fields}


async def _assert_refused_before_wait(result: Any, path: str, *hidden: str) -> None:
    assert result.status == "error", result
    assert result.extras["error_code"] == "invalid_params"
    (problem,) = result.extras["validation_errors"]
    assert problem["path"] == path
    assert problem["validator"] == "params_check"
    assert "Nothing was stored" in problem["remediation"]
    text = repr(result.extras) + str(result.error)
    for value in hidden:
        assert value not in text
    assert await _requests() == []
    assert await _targets() == []


@pytest.mark.parametrize(
    ("fields", "path", "shown"),
    [
        ({"host": "10.20.30.40"}, "host", "10.20.30.40"),
        ({"host": "10.20.30.40:6443"}, "host", "10.20.30.40"),
        ({"host": "[::1]"}, "host", "::1"),
        ({"host": "127.0.0.1"}, "host", "127.0.0.1"),
        ({"fqdn": "169.254.169.254"}, "fqdn", "169.254.169.254"),
        ({"host": "0.0.0.0"}, "host", "0.0.0.0"),
    ],
    ids=[
        "private",
        "private-with-port",
        "ipv6-loopback",
        "loopback",
        "metadata-fqdn",
        "unspecified",
    ],
)
async def test_an_address_that_is_not_public_is_refused_before_the_wait(
    fields: dict[str, Any], path: str, shown: str
) -> None:
    result = await _register(_target(**fields))

    await _assert_refused_before_wait(result, path, shown)
    (problem,) = result.extras["validation_errors"]
    assert _ALLOWLIST in problem["expected"]


async def test_an_address_on_the_allowlist_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(_ALLOWLIST, "10.0.0.0/8")

    result = await _register(_target(host="10.20.30.40"))

    assert result.status == "awaiting_approval", result
    assert len(await _requests()) == 1


async def test_an_allowlist_entry_with_a_port_admits_only_that_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(_ALLOWLIST, "10.20.30.40:6443")

    refused = await _register(_target(host="10.20.30.40", port=22))
    await _assert_refused_before_wait(refused, "host", "10.20.30.40")

    waits = await _register(_target(host="10.20.30.40", port=6443))
    assert waits.status == "awaiting_approval", waits


async def test_a_host_name_is_not_looked_up_before_the_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_lookup(host: str) -> list[Any]:
        raise AssertionError(f"DNS lookup before the wait: {host}")

    monkeypatch.setattr("meho_backplane.targets.ssrf_guard._resolve_addrs", _no_lookup)

    result = await _register(_target(host="node-01.example.com", fqdn="node-01.example.com"))

    assert result.status == "awaiting_approval", result


async def test_a_broken_allowlist_setting_is_refused_not_waited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(_ALLOWLIST, "10.0.0.0/33")

    result = await _register(_target(host="10.20.30.40"))

    await _assert_refused_before_wait(result, "host", "10.20.30.40")
    (problem,) = result.extras["validation_errors"]
    assert "setting is not valid" in problem["expected"]


@pytest.mark.parametrize(
    "extras",
    [
        None,
        {},
        {"managed_realm": ""},
        {"managed_realm": "   "},
        {"managed_realm": 42},
        {"admin_realm": "master"},
    ],
    ids=[
        "no-extras",
        "empty-extras",
        "empty-realm",
        "blank-realm",
        "wrong-type",
        "only-admin-realm",
    ],
)
async def test_a_keycloak_target_without_a_managed_realm_is_refused_before_the_wait(
    extras: dict[str, Any] | None,
) -> None:
    fields = _target(product="keycloak")
    if extras is not None:
        fields["extras"] = extras

    result = await _register(fields)

    await _assert_refused_before_wait(result, "extras.managed_realm")


@pytest.mark.parametrize(
    "extras",
    [
        {"managed_realm": f"{_MADE_UP_SECRET}/x"},
        {"managed_realm": "team", "admin_realm": f"{_MADE_UP_SECRET}?x"},
    ],
    ids=["slash", "bad-admin-realm"],
)
async def test_a_keycloak_realm_that_is_not_a_plain_name_is_refused_without_its_value(
    extras: dict[str, Any],
) -> None:
    result = await _register(_target(product="keycloak", extras=extras))

    await _assert_refused_before_wait(result, "extras", _MADE_UP_SECRET)


async def test_a_keycloak_target_with_a_managed_realm_waits() -> None:
    result = await _register(_target(product="keycloak", extras={"managed_realm": "team"}))

    assert result.status == "awaiting_approval", result


@pytest.mark.parametrize(
    "mount", [f"../{_MADE_UP_SECRET}", f"{_MADE_UP_SECRET}?x=1"], ids=["dot-dot", "query"]
)
async def test_a_vault_login_mount_that_is_not_plain_is_refused_before_the_wait(
    mount: str,
) -> None:
    result = await _register(_target(product="vault", extras={"vault_mount": mount}))

    await _assert_refused_before_wait(result, "extras.vault_mount", _MADE_UP_SECRET)


async def test_another_product_needs_no_realm() -> None:
    result = await _register(_target(extras={"vault_mount": "../x"}))

    assert result.status == "awaiting_approval", result


async def test_a_refusal_in_one_tenant_writes_nothing_in_any_tenant() -> None:
    refused_a = await _register(_target(host="10.20.30.40"), _TENANT_A)
    refused_b = await _register(_target(host="10.20.30.40"), _TENANT_B)

    await _assert_refused_before_wait(refused_a, "host")
    await _assert_refused_before_wait(refused_b, "host")

    waits_b = await _register(_target(), _TENANT_B)
    assert waits_b.status == "awaiting_approval", waits_b
    (request,) = await _requests()
    assert request.tenant_id == _TENANT_B


def test_the_preview_runs_the_same_check() -> None:
    """``preview_operation`` reads the same registered check."""
    (problem,) = params_check_errors(TARGETS_REGISTER_OP_ID, _target(host="192.168.1.10"))
    assert problem["path"] == "host"
    assert params_check_errors(TARGETS_REGISTER_OP_ID, _target()) == []
