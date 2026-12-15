# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Per-target Vault role/auth-mount resolution (#3274).

Pins the ``Target``-side contract frozen with the lab
(a consumer repository / PR ``#2815``): a vault target advertising
``extras["vault_role"]`` (optionally ``extras["vault_mount"]``) selects that
role at login; anything else falls through to the settings-global role +
mount byte-for-byte. The live ``vault-teardown`` target ships
``version=null`` / ``secret_ref=null``, so the resolver is exercised against
that exact shape.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import hvac.exceptions
import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.vault import VaultClientError, VaultRoleDeniedError, plain_login_mount
from meho_backplane.connectors.schemas import AuthModel
from meho_backplane.connectors.vault.target_auth import (
    VaultTargetAuth,
    resolve_vault_target_auth,
    vault_client_for_target,
)
from meho_backplane.settings import get_settings
from meho_backplane.targets.schemas import Target

from ._vault_fakes import install_fake_client, install_fake_vault


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var the Settings model reads (cached per-process)."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    monkeypatch.delenv("VAULT_CHECK_RUNNER_ROLE", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _make_vault_target(**overrides: Any) -> Target:
    """Build a ``Target`` in the live ``vault-teardown`` shape.

    ``product="vault"``, ``version=None`` (resolves via the connector's
    wildcard registration), ``secret_ref=None`` (JWT-federated — no stored
    per-target credential). ``extras`` is the only per-target auth carrier.
    """
    defaults: dict[str, Any] = {
        "id": uuid.uuid4(),
        "tenant_id": uuid.uuid4(),
        "name": "vault-teardown",
        "aliases": [],
        "product": "vault",
        "version": None,
        "host": "vault.example.test",
        "port": 8200,
        "fqdn": "vault.example.test",
        "secret_ref": None,
        "auth_model": AuthModel.SHARED_SERVICE_ACCOUNT,
        "vpn_required": True,
        "extras": {},
        "notes": None,
        "fingerprint": None,
        "preferred_impl_id": None,
        "created_at": datetime.now(UTC),
        "updated_at": datetime.now(UTC),
    }
    defaults.update(overrides)
    return Target(**defaults)


def _make_operator(jwt: str = "op-jwt") -> Operator:
    return Operator(
        sub="op-1",
        name=None,
        email=None,
        raw_jwt=jwt,
        tenant_id=uuid.UUID("00000000-0000-0000-0000-00000000a0a0"),
        tenant_role=TenantRole.OPERATOR,
    )


# ---------------------------------------------------------------------------
# resolve_vault_target_auth
# ---------------------------------------------------------------------------


def test_resolve_none_target_is_no_override() -> None:
    """A ``None`` target (connector-id-routed call) selects no override."""
    assert resolve_vault_target_auth(None) == VaultTargetAuth(None, None)


def test_resolve_role_only() -> None:
    """``extras["vault_role"]`` alone selects the role; mount stays settings-global."""
    target = _make_vault_target(extras={"vault_role": "meho-teardown"})
    assert resolve_vault_target_auth(target) == VaultTargetAuth("meho-teardown", None)


def test_resolve_role_and_mount_live_teardown_shape() -> None:
    """The live ``vault-teardown`` shape resolves both role and auth mount.

    version=None, secret_ref=None, extras carry role ``meho-teardown`` on the
    ``jwt-meho`` auth mount — the exact registered target this ships for.
    """
    target = _make_vault_target(
        version=None,
        secret_ref=None,
        extras={"vault_role": "meho-teardown", "vault_mount": "jwt-meho"},
    )
    assert resolve_vault_target_auth(target) == VaultTargetAuth("meho-teardown", "jwt-meho")


def test_resolve_non_vault_product_ignores_role() -> None:
    """The product gate: a non-vault target's stray ``vault_role`` is ignored."""
    target = _make_vault_target(product="vsphere", extras={"vault_role": "meho-teardown"})
    assert resolve_vault_target_auth(target) == VaultTargetAuth(None, None)


@pytest.mark.parametrize("role_value", ["", "   ", 123, None, {"nested": "x"}])
def test_resolve_blank_or_non_string_role_is_no_override(role_value: Any) -> None:
    """Blank / whitespace / non-string ``vault_role`` normalises to no override.

    An empty string does not *name* a role (it is not a denial, just no
    selection) — matching the blank-``VAULT_CHECK_RUNNER_ROLE`` normalisation.
    """
    target = _make_vault_target(extras={"vault_role": role_value})
    assert resolve_vault_target_auth(target) == VaultTargetAuth(None, None)


def test_resolve_no_extras_keys_is_no_override() -> None:
    """A vault target with empty extras keeps today's settings-global login."""
    assert resolve_vault_target_auth(_make_vault_target()) == VaultTargetAuth(None, None)


def test_resolve_duck_typed_target_without_extras_is_no_override() -> None:
    """A duck-typed target lacking ``extras`` (or with ``extras=None``) is safe.

    The handlers receive ``target: Any``; the dispatcher/resolver contract
    admits a minimal descriptor (e.g. the integration suite's ``_VaultTarget``
    stub) that carries no ``extras`` attribute, and an ORM row can present
    ``extras=None``. Either must resolve to no override rather than raising
    ``AttributeError`` — the login then falls back to the settings-global role.
    """

    class _NoExtrasTarget:
        product = "vault"

    class _NullExtrasTarget:
        product = "vault"
        extras = None

    assert resolve_vault_target_auth(_NoExtrasTarget()) == VaultTargetAuth(None, None)  # type: ignore[arg-type]
    assert resolve_vault_target_auth(_NullExtrasTarget()) == VaultTargetAuth(None, None)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# vault_client_for_target — resolution threaded into the login
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_vault_client_for_target_threads_role_and_mount(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A teardown target logs in under its role on its auth mount."""
    get_settings.cache_clear()
    fake = install_fake_vault(monkeypatch)
    target = _make_vault_target(
        extras={"vault_role": "meho-teardown", "vault_mount": "jwt-meho"},
    )

    async with vault_client_for_target(_make_operator(jwt="op-jwt"), target):
        pass

    assert fake.auth.jwt.login_calls == [
        {"role": "meho-teardown", "jwt": "op-jwt", "path": "jwt-meho"},
    ]


@pytest.mark.asyncio
async def test_vault_client_for_target_none_target_uses_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``None`` target keeps the settings-global role + mount byte-for-byte."""
    get_settings.cache_clear()
    fake = install_fake_vault(monkeypatch)

    async with vault_client_for_target(_make_operator(jwt="op-jwt"), None):
        pass

    assert fake.auth.jwt.login_calls == [
        {"role": "meho-mcp", "jwt": "op-jwt", "path": "jwt"},
    ]


@pytest.mark.asyncio
async def test_kv_delete_dispatches_under_target_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC1: a governed ``vault.kv.delete`` runs under the target's role.

    Drives the real handler end-to-end — resolution → login — proving the
    governed teardown's soft-delete authenticates as ``meho-teardown`` on the
    ``jwt-meho`` mount, not the shared ``meho-mcp`` identity.
    """
    from meho_backplane.connectors.vault.ops import vault_kv_delete

    # Disable the orthogonal tenant-scope guard (#1643, its own tests) so this
    # test isolates the role-selection contract, not the path allow-list.
    monkeypatch.setenv("VAULT_KV_TENANT_SCOPE_PREFIX", "")
    get_settings.cache_clear()
    fake = install_fake_vault(monkeypatch)
    target = _make_vault_target(
        extras={"vault_role": "meho-teardown", "vault_mount": "jwt-meho"},
    )

    result = await vault_kv_delete(
        _make_operator(jwt="op-jwt"),
        target,
        {"path": "meho/scratch", "versions": [1]},
    )

    assert result == {"deleted_versions": [1]}
    assert fake.auth.jwt.login_calls == [
        {"role": "meho-teardown", "jwt": "op-jwt", "path": "jwt-meho"},
    ]


@pytest.mark.asyncio
async def test_write_preflight_runs_under_target_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AC3: the park-time capability preflight probes under the resolved role.

    So the approval banner reflects the role that will actually execute the
    write, not the settings-global ``meho-mcp`` identity.
    """
    from meho_backplane.connectors.vault.ops import vault_kv_write_capability_preflight

    get_settings.cache_clear()
    fake = install_fake_vault(monkeypatch)
    fake.sys.capabilities_by_path = {"secret/data/meho/x": ["create", "update"]}
    target = _make_vault_target(
        extras={"vault_role": "meho-teardown", "vault_mount": "jwt-meho"},
    )

    result = await vault_kv_write_capability_preflight(
        _make_operator(jwt="op-jwt"),
        "vault.kv.put",
        {"path": "meho/x"},
        target=target,
    )

    assert result is not None
    assert result["will_be_denied"] is False
    assert fake.auth.jwt.login_calls == [
        {"role": "meho-teardown", "jwt": "op-jwt", "path": "jwt-meho"},
    ]


# ---------------------------------------------------------------------------
# Policy, identity and token groups log in under the target's role (#4970)
# ---------------------------------------------------------------------------


async def _run_policy_write(operator: Operator, target: Target | None) -> dict[str, Any]:
    from meho_backplane.connectors.vault.ops_sys_policy import vault_sys_policy_write

    return await vault_sys_policy_write(
        operator, target, {"name": "meho-token-issuer", "policy": 'path "x" {}'}
    )


async def _run_identity_group_write(operator: Operator, target: Target | None) -> dict[str, Any]:
    from meho_backplane.connectors.vault.ops_identity import vault_identity_group_write

    return await vault_identity_group_write(operator, target, {"name": "ops-admins"})


async def _run_token_lookup_accessor(operator: Operator, target: Target | None) -> dict[str, Any]:
    from meho_backplane.connectors.vault.ops_token import vault_token_lookup_accessor

    return await vault_token_lookup_accessor(operator, target, {"accessor": "acc-1"})


_TARGET_ROLE_HANDLERS = pytest.mark.parametrize(
    "run_handler",
    [_run_policy_write, _run_identity_group_write, _run_token_lookup_accessor],
    ids=["vault.sys.policy.write", "vault.identity.group.write", "vault.token.lookup_accessor"],
)


@_TARGET_ROLE_HANDLERS
@pytest.mark.asyncio
async def test_target_role_ops_log_in_under_target_role(
    monkeypatch: pytest.MonkeyPatch,
    run_handler: Any,
) -> None:
    """A target with ``extras["vault_role"]`` logs in under that role and mount."""
    get_settings.cache_clear()
    fake = install_fake_vault(monkeypatch)
    fake.auth.token.lookup_accessor_payload = {"data": {"accessor": "acc-1"}}
    target = _make_vault_target(
        extras={"vault_role": "meho-identity-admin", "vault_mount": "jwt-meho"},
    )

    await run_handler(_make_operator(jwt="op-jwt"), target)

    assert fake.auth.jwt.login_calls == [
        {"role": "meho-identity-admin", "jwt": "op-jwt", "path": "jwt-meho"},
    ]


@_TARGET_ROLE_HANDLERS
@pytest.mark.parametrize("with_target", [True, False], ids=["target-without-role", "no-target"])
@pytest.mark.asyncio
async def test_target_role_ops_without_target_role_use_settings_role(
    monkeypatch: pytest.MonkeyPatch,
    run_handler: Any,
    with_target: bool,
) -> None:
    """A target without ``vault_role``, or no target, keeps the deployment-wide role."""
    get_settings.cache_clear()
    fake = install_fake_vault(monkeypatch)
    fake.auth.token.lookup_accessor_payload = {"data": {"accessor": "acc-1"}}
    target = _make_vault_target() if with_target else None

    await run_handler(_make_operator(jwt="op-jwt"), target)

    assert fake.auth.jwt.login_calls == [
        {"role": "meho-mcp", "jwt": "op-jwt", "path": "jwt"},
    ]


@_TARGET_ROLE_HANDLERS
@pytest.mark.asyncio
async def test_target_role_ops_refused_target_role_fails_without_fallback(
    monkeypatch: pytest.MonkeyPatch,
    run_handler: Any,
) -> None:
    """When Vault refuses the target's role, the call fails and never retries.

    The single login call, pinned to the target's role, proves there is no
    second login under the deployment-wide ``meho-mcp`` role.
    """
    get_settings.cache_clear()
    fake = install_fake_client(monkeypatch, login_exc=hvac.exceptions.Forbidden("role denied"))
    target = _make_vault_target(extras={"vault_role": "meho-identity-admin"})

    with pytest.raises(VaultRoleDeniedError):
        await run_handler(_make_operator(jwt="op-jwt"), target)

    assert fake.auth.jwt.login_calls == [
        {"role": "meho-identity-admin", "jwt": "op-jwt", "path": "jwt"},
    ]


# ---------------------------------------------------------------------------
# The login mount is checked again before a login
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mount",
    ["../../sys/policy", "jwt/../../sys", "a//b", "jwt?x=1", "jwt%2F..", "jwt\\.."],
    ids=["dot-dot", "inner-dot-dot", "empty-part", "question-mark", "percent", "backslash"],
)
async def test_stored_mount_that_is_not_plain_sends_no_login(
    monkeypatch: pytest.MonkeyPatch, mount: str
) -> None:
    """A target stored with such a mount fails with a clear text; Vault gets no login."""
    get_settings.cache_clear()
    fake = install_fake_vault(monkeypatch)
    target = _make_vault_target(extras={"vault_role": "meho-teardown", "vault_mount": mount})

    with pytest.raises(VaultClientError, match="must be a plain mount path") as exc:
        async with vault_client_for_target(_make_operator(), target):
            pass

    assert exc.value.kind == "login_mount_invalid"
    assert "MEHO sent no login" in str(exc.value)
    assert fake.auth.jwt.login_calls == []


@pytest.mark.asyncio
async def test_handler_on_stored_bad_mount_sends_no_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    get_settings.cache_clear()
    fake = install_fake_vault(monkeypatch)
    target = _make_vault_target(extras={"vault_role": "r", "vault_mount": "../../sys"})

    with pytest.raises(VaultClientError, match="must be a plain mount path"):
        await _run_policy_write(_make_operator(), target)

    assert fake.auth.jwt.login_calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mount", "sent"),
    [("jwt", "jwt"), ("team-a/jwt", "team-a/jwt"), ("/team-a/jwt/", "team-a/jwt")],
    ids=["plain", "nested", "outer-slashes"],
)
async def test_plain_mount_logs_in(monkeypatch: pytest.MonkeyPatch, mount: str, sent: str) -> None:
    get_settings.cache_clear()
    fake = install_fake_vault(monkeypatch)
    target = _make_vault_target(extras={"vault_role": "meho-teardown", "vault_mount": mount})

    async with vault_client_for_target(_make_operator(jwt="op-jwt"), target):
        pass

    assert fake.auth.jwt.login_calls == [
        {"role": "meho-teardown", "jwt": "op-jwt", "path": sent},
    ]


@pytest.mark.asyncio
async def test_install_mount_that_is_not_plain_sends_no_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The install setting gets the same check at login, for a target without a mount."""
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt/../../sys")
    get_settings.cache_clear()
    fake = install_fake_vault(monkeypatch)

    with pytest.raises(VaultClientError, match="VAULT_OIDC_MOUNT_PATH"):
        async with vault_client_for_target(_make_operator(), None):
            pass

    assert fake.auth.jwt.login_calls == []


@pytest.mark.parametrize("mount", ["jwt", "team-a/jwt"])
def test_plain_login_mount_passes_install_default(mount: str) -> None:
    assert plain_login_mount(mount) == mount


@pytest.mark.parametrize("mount", ["..", "jwt/..", "jwt?", ""])
def test_plain_login_mount_refuses_install_value(mount: str) -> None:
    """The start check of ``VAULT_OIDC_MOUNT_PATH`` refuses such a value."""
    with pytest.raises(VaultClientError, match="must be a plain mount path"):
        plain_login_mount(mount)


# The start steps that run before the install login mount check. Each one
# needs a database, a network or env vars this file does not set.
_START_STEPS_BEFORE_MOUNT_CHECK = (
    "configure_logging",
    "register_probe",
    "get_engine",
    "get_broadcast_client",
    "_eager_import_connectors",
    "load_catalog",
    "validate_catalog_registry_coverage",
    "validate_shipped_artifacts",
    "_wire_ingest_llm_client",
    "set_default_reducer",
    "configure_result_read_admission",
    "eager_import_mcp_modules",
    "_assert_mcp_resource_uri_configured",
    "_advise_vault_tenant_scope_unenforced",
)
_ASYNC_START_STEPS_BEFORE_MOUNT_CHECK = (
    "stamp_catalog_profiled_connectors",
    "restore_ingested_profiled_connectors",
)


@pytest.mark.asyncio
async def test_start_stops_when_install_mount_is_not_plain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MEHO stops at start with the mount rule's error for a bad install login mount."""
    from unittest.mock import AsyncMock, MagicMock

    from meho_backplane import main
    from meho_backplane.connectors.kubernetes import short_path_warning

    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt/../sys")
    get_settings.cache_clear()
    for name in _START_STEPS_BEFORE_MOUNT_CHECK:
        monkeypatch.setattr(main, name, MagicMock())
    for name in _ASYNC_START_STEPS_BEFORE_MOUNT_CHECK:
        monkeypatch.setattr(main, name, AsyncMock())
    monkeypatch.setattr(short_path_warning, "warn_stored_short_kubernetes_paths", AsyncMock())
    next_step = MagicMock()
    monkeypatch.setattr(main, "warn_if_model_unpriced", next_step)

    with pytest.raises(VaultClientError, match="must be a plain mount path") as caught:
        await main._run_lifespan_startup()

    assert caught.value.kind == "login_mount_invalid"
    assert "VAULT_OIDC_MOUNT_PATH" in str(caught.value)
    next_step.assert_not_called()
