# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the seven domain parts of :class:`meho_backplane.settings.Settings`.

:class:`Settings` joins seven domain classes, and :func:`get_settings`
joins the seven env readers. These tests check that the join is whole:
each field belongs to one domain class and is read by that domain's
reader, the flat API still works, and a bad or missing value still stops
the start.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from meho_backplane._settings.agent_surface import AgentSurfaceSettings, agent_surface_env
from meho_backplane._settings.approvals import ApprovalSettings, approval_env
from meho_backplane._settings.credentials import CredentialSettings, credential_env
from meho_backplane._settings.identity import IdentitySettings, identity_env
from meho_backplane._settings.limits import LimitSettings, limit_env
from meho_backplane._settings.runtime import RuntimeSettings, runtime_env
from meho_backplane._settings.storage import StorageSettings, storage_env
from meho_backplane.settings import Settings, get_settings

_DOMAINS: list[tuple[type[BaseModel], Callable[[], dict[str, Any]]]] = [
    (IdentitySettings, identity_env),
    (CredentialSettings, credential_env),
    (StorageSettings, storage_env),
    (LimitSettings, limit_env),
    (ApprovalSettings, approval_env),
    (RuntimeSettings, runtime_env),
    (AgentSurfaceSettings, agent_surface_env),
]

#: Fields read by no env reader: set only in code.
_NOT_READ_FROM_ENV = {"approval_reveal_fetch_window_seconds"}


@pytest.fixture
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_settings_is_made_of_the_seven_domain_classes() -> None:
    assert set(Settings.__bases__) == {cls for cls, _ in _DOMAINS}


def test_each_field_belongs_to_exactly_one_domain_class() -> None:
    seen: dict[str, str] = {}
    for cls, _ in _DOMAINS:
        for name in cls.model_fields:
            assert name not in seen, f"{name} is in {seen.get(name)} and {cls.__name__}"
            seen[name] = cls.__name__
    assert set(seen) == set(Settings.model_fields)


@pytest.mark.usefixtures("_env")
@pytest.mark.parametrize(("cls", "reader"), _DOMAINS, ids=lambda x: getattr(x, "__name__", ""))
def test_each_reader_reads_only_the_fields_of_its_class(
    cls: type[BaseModel], reader: Callable[[], dict[str, Any]]
) -> None:
    read = set(reader())
    assert read <= set(cls.model_fields), read - set(cls.model_fields)
    assert set(cls.model_fields) - read <= _NOT_READ_FROM_ENV


@pytest.mark.usefixtures("_env")
def test_get_settings_still_gives_one_flat_model() -> None:
    settings = get_settings()
    assert isinstance(settings, Settings)
    assert get_settings() is settings
    assert str(settings.keycloak_issuer_url).startswith("https://keycloak.test/")
    assert settings.database_url == "sqlite+aiosqlite:///:memory:"
    assert settings.vault_oidc_role == "meho-mcp"
    assert settings.keycloak_discovery_base == "https://keycloak.test/realms/meho"


def test_a_missing_required_setting_still_stops_the_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("KEYCLOAK_ISSUER_URL", raising=False)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    get_settings.cache_clear()
    with pytest.raises(KeyError, match="KEYCLOAK_ISSUER_URL"):
        get_settings()
    get_settings.cache_clear()


@pytest.mark.usefixtures("_env")
@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("DATABASE_URL", "postgresql://db/meho"),  # storage validator
        ("AGENT_MODEL_BACKEND", "nope"),  # runtime validator
        ("APPROVAL_PRESENCE_TOUCH", "maybe"),  # approvals validator
        ("VAULT_KV_TENANT_SCOPE_PREFIX", "secret/tenants/"),  # credentials validator
        ("MCP_CONNECTOR_PROFILES", "{not json"),  # agent surface validator
        ("RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES", "1"),  # limits validator
    ],
)
def test_a_domain_validator_still_runs_on_the_flat_model(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises((ValidationError, ValueError)):
        get_settings()


@pytest.mark.usefixtures("_env")
def test_a_check_across_two_fields_still_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Retiring wrapper audit rows needs request usage on; both live in storage."""
    monkeypatch.setenv("AUDIT_WRAPPER_ROWS_RETIRED", "true")
    monkeypatch.delenv("REQUEST_USAGE_RETENTION_DAYS", raising=False)
    with pytest.raises(ValidationError, match="REQUEST_USAGE_RETENTION_DAYS"):
        get_settings()


#: Env vars that carry a secret. Each value must stay out of repr and str.
_SECRET_ENV_VARS = [
    "KEYCLOAK_ADMIN_CLIENT_SECRET",
    "VAULT_SCHEDULER_TOKEN",
    "MAIL_SMTP_PASSWORD",
    "CORPUS_SERVICE_TOKEN",
    "SATELLITE_WRITE_SIGNING_KEY",
    "APPROVAL_HANDOFF_ENCRYPTION_KEY",
    "PARAMS_HASH_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "BROADCAST_REDIS_PASSWORD",
    "RESULT_CACHE_REDIS_PASSWORD",
]


@pytest.mark.usefixtures("_env")
@pytest.mark.parametrize("env_var", _SECRET_ENV_VARS)
def test_a_made_up_secret_stays_out_of_the_repr(
    monkeypatch: pytest.MonkeyPatch, env_var: str
) -> None:
    secret = "made-up-secret-7f3a9c"
    # The result-cache password is read only when its own URL is set.
    monkeypatch.setenv("RESULT_CACHE_REDIS_URL", "redis://result-cache:6379")
    monkeypatch.setenv(env_var, secret)
    settings = get_settings()
    # The value was read, so a missing secret in repr is not a vacuous pass.
    assert secret in str(settings.model_dump())
    assert secret not in repr(settings)
    assert secret not in str(settings)
